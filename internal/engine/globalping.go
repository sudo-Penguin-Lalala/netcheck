package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	defaultAPIBase     = "https://api.globalping.io/v1"
	pollTimeout        = 35 * time.Second
	measurementTimeout = 50 * time.Second
	maxUpstreamBytes   = 2 * 1024 * 1024
)

var (
	initialPollIntervals = []time.Duration{
		200 * time.Millisecond,
		300 * time.Millisecond,
		500 * time.Millisecond,
		750 * time.Millisecond,
	}
	defaultPollInterval = 1000 * time.Millisecond

	validLocations = map[string]struct{}{
		"WORLD": {},
		"NA":    {},
		"EU":    {},
		"AS":    {},
		"SA":    {},
		"AF":    {},
		"OC":    {},
	}
)

type GlobalpingError struct {
	StatusCode int    `json:"status"`
	Code       string `json:"error"`
	Message    string `json:"message"`
}

func (e *GlobalpingError) Error() string {
	return fmt.Sprintf("[%d %s] %s", e.StatusCode, e.Code, e.Message)
}

type Location struct {
	Magic     string `json:"magic,omitempty"`
	Continent string `json:"continent,omitempty"`
}

var continentCodes = map[string]struct{}{
	"NA": {},
	"EU": {},
	"AS": {},
	"SA": {},
	"AF": {},
	"OC": {},
}

func NormalizeLocation(loc string) string {
	upper := strings.ToUpper(strings.TrimSpace(loc))
	if _, ok := validLocations[upper]; ok && upper != "WORLD" {
		return upper
	}
	return "world"
}

// BuildLocations constructs the Globalping probe location filter.
func BuildLocations(loc string) []Location {
	code := NormalizeLocation(loc)
	if code == "world" {
		return nil
	}
	if _, ok := continentCodes[code]; ok {
		return []Location{{Continent: code}}
	}
	return []Location{{Magic: code}}
}

// ValidateHTTPSBaseURL validates an upstream base URL, allowing plaintext http
// only for localhost or loopback IP addresses and rejecting credentials,
// query strings, and fragments. Empty raw returns defaultURL.
func ValidateHTTPSBaseURL(raw, defaultURL string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return defaultURL, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("base URL must be a plain https URL without credentials, query, or fragment")
	}
	host := u.Hostname()
	isLoopback := strings.EqualFold(host, "localhost")
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
		isLoopback = true
	}
	if u.Scheme == "https" || (u.Scheme == "http" && isLoopback) {
		return raw, nil
	}
	return "", errors.New("base URL must use https (http allowed only for loopback)")
}

func validateAPIBase(raw string) (string, error) {
	base, err := ValidateHTTPSBaseURL(raw, defaultAPIBase)
	if err != nil {
		return "", fmt.Errorf("GLOBALPING_API: %w", err)
	}
	return base, nil
}

func getAPIBase() (string, error) {
	return validateAPIBase(os.Getenv("GLOBALPING_API"))
}

var errInvalidAPIBase = &GlobalpingError{StatusCode: http.StatusBadGateway, Code: "upstream_failure", Message: "Globalping API base URL is misconfigured"}

func getGlobalpingToken() string {
	return strings.TrimSpace(os.Getenv("GLOBALPING_TOKEN"))
}

func applyGlobalpingHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	if token := getGlobalpingToken(); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func SubmitMeasurement(ctx context.Context, payload any) (string, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal payload: %w", err)
	}

	base, err := getAPIBase()
	if err != nil {
		log.Printf("[ERROR] %v", err)
		return "", errInvalidAPIBase
	}
	reqURL := base + "/measurements"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", fmt.Errorf("create request: %w", err)
	}
	applyGlobalpingHeaders(req)

	resp, err := GetHTTPClient().Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return "", err
		}
		log.Printf("[ERROR] Globalping SubmitMeasurement failed: %s", SanitizeLogMessage(err.Error()))
		return "", &GlobalpingError{
			StatusCode: http.StatusBadGateway,
			Code:       "upstream_failure",
			Message:    "Globalping upstream connection failed",
		}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBytes))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return "", err
		}
		return "", &GlobalpingError{
			StatusCode: http.StatusBadGateway,
			Code:       "upstream_failure",
			Message:    "Failed to read Globalping response body",
		}
	}

	if resp.StatusCode == http.StatusAccepted {
		var submitRes struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(respBytes, &submitRes); err != nil || submitRes.ID == "" {
			return "", &GlobalpingError{
				StatusCode: http.StatusBadGateway,
				Code:       "upstream_failure",
				Message:    "Globalping accepted but returned invalid measurement ID",
			}
		}
		return submitRes.ID, nil
	}

	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity {
		log.Printf("[WARN] Globalping rejected measurement (HTTP %d): %s", resp.StatusCode, SanitizeLogMessage(string(respBytes)))
		return "", &GlobalpingError{
			StatusCode: http.StatusBadRequest,
			Code:       "bad_input",
			Message:    "Invalid target or measurement options",
		}
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		return "", &GlobalpingError{
			StatusCode: http.StatusTooManyRequests,
			Code:       "upstream_rate_limited",
			Message:    "Globalping rate limit reached; try again later",
		}
	}

	return "", &GlobalpingError{
		StatusCode: http.StatusBadGateway,
		Code:       "upstream_failure",
		Message:    fmt.Sprintf("Globalping error (HTTP %d)", resp.StatusCode),
	}
}

func pollContextErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return context.DeadlineExceeded
}

func PollMeasurement(ctx context.Context, mid string) ([]byte, error) {
	base, err := getAPIBase()
	if err != nil {
		log.Printf("[ERROR] %v", err)
		return nil, errInvalidAPIBase
	}
	reqURL := fmt.Sprintf("%s/measurements/%s", base, url.PathEscape(mid))
	client := GetHTTPClient()

	deadline := time.Now().Add(pollTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	pollCount := 0

	for {
		if time.Now().After(deadline) {
			return nil, pollContextErr(ctx)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, fmt.Errorf("create poll request: %w", err)
		}
		applyGlobalpingHeaders(req)

		resp, err := client.Do(req)
		if err != nil {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(getInterval(pollCount)):
				pollCount++
				continue
			}
		}

		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBytes))
		resp.Body.Close()

		if readErr != nil {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(getInterval(pollCount)):
				pollCount++
				continue
			}
		}

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout {
			waitDur := getInterval(pollCount)
			if resp.StatusCode == http.StatusTooManyRequests {
				if ra, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && ra > 0 {
					ra = min(ra, 5)
					waitDur = time.Duration(ra) * time.Second
				}
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(waitDur):
				pollCount++
				continue
			}
		}

		if resp.StatusCode != http.StatusOK {
			return nil, &GlobalpingError{
				StatusCode: http.StatusBadGateway,
				Code:       "upstream_failure",
				Message:    fmt.Sprintf("Poll returned HTTP %d", resp.StatusCode),
			}
		}

		var statusObj struct {
			Status  string `json:"status"`
			Results []struct {
				Result struct {
					RawOutput string `json:"rawOutput"`
				} `json:"result"`
			} `json:"results"`
		}

		if err := json.Unmarshal(respBytes, &statusObj); err != nil {
			return nil, &GlobalpingError{
				StatusCode: http.StatusBadGateway,
				Code:       "upstream_failure",
				Message:    "Globalping returned malformed JSON during poll",
			}
		}

		switch statusObj.Status {
		case "finished":
			return respBytes, nil
		case "failed", "offline", "error":
			if len(statusObj.Results) > 0 && statusObj.Results[0].Result.RawOutput != "" {
				log.Printf("[WARN] Globalping measurement %s: %s", statusObj.Status, SanitizeLogMessage(statusObj.Results[0].Result.RawOutput))
			}
			return nil, &GlobalpingError{
				StatusCode: http.StatusBadGateway,
				Code:       "upstream_failure",
				Message:    fmt.Sprintf("Globalping measurement %s", statusObj.Status),
			}
		}

		interval := getInterval(pollCount)
		pollCount++

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
	}
}

func getInterval(count int) time.Duration {
	if count < len(initialPollIntervals) {
		return initialPollIntervals[count]
	}
	return defaultPollInterval
}

// TruncateUTF8 truncates s to at most maxBytes without splitting a multi-byte UTF-8 rune.
func TruncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	return s[:cut]
}

// measurementSem bounds concurrent Globalping measurements. Non-blocking:
// excess callers get an instant 429 instead of queueing goroutines and
// burning upstream quota. Local tools do not pass through here.
var measurementSem = make(chan struct{}, 6)

func RunMeasurement(ctx context.Context, payload any) ([]byte, error) {
	select {
	case measurementSem <- struct{}{}:
		defer func() { <-measurementSem }()
	default:
		return nil, &GlobalpingError{
			StatusCode: http.StatusTooManyRequests,
			Code:       "rate_limited",
			Message:    "Too many probes already running; try again in a few seconds",
		}
	}
	ctx, cancel := context.WithTimeout(ctx, measurementTimeout)
	defer cancel()
	mid, err := SubmitMeasurement(ctx, payload)
	if err != nil {
		return nil, err
	}
	return PollMeasurement(ctx, mid)
}

// Log redaction patterns. Upstream bodies/raw output are attacker-influenced
// (target banners, echoed URLs); anything secret-shaped must not reach logs.
var (
	logBearerRe = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[^\s"',;\])}]+`)
	// Bare or JSON secret assignments: token=, "api_key": "...", secret: ...
	// Short keywords (auth/otp/sig/code) match only as a whole name or a
	// [-_]-delimited component, so author= stays readable (status_code=
	// is redacted too: fail-closed beats one diagnostic field).
	logSecretAssignRe = regexp.MustCompile(`(?i)("[^"]*(?:token|secret|password|passwd|api[-_]?key|access[-_]?key|private[-_]?key|session|cookie|authorization|signature)[^"]*"|"[^"]*[-_](?:auth|otp|sig|code)"|"(?:auth|otp|sig|code)(?:[-_][^"]*)?"|\b[\w-]*(?:token|secret|password|passwd|api[-_]?key|access[-_]?key|private[-_]?key|session|cookie|authorization|signature)[\w-]*|\b[\w-]*[-_](?:auth|otp|sig|code)\b|\b(?:auth|otp|sig|code)(?:[-_][\w-]*)?\b|\bkey)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s"',;&\])}]+)`)
	// Path segment after a sensitive keyword: /reset/<token>, /api/key/<...>
	logSecretPathRe = regexp.MustCompile(`(?i)(/(?:[a-z]+[-_])?(?:reset|verify|confirm|invite|token|secret|password|passwd|api[-_]?key|access[-_]?key|private[-_]?key|session|auth|otp|code|key|credential|signature|sig)(?:[-_][a-z]+)?/+)[^/\s"'<>)\]}]+`)
	// Long opaque path segment (reset/verify links, signed URLs): /p/<32+ chars>
	logLongPathSegRe = regexp.MustCompile(`/[A-Za-z0-9_-]{24,}`)
)

// SanitizeLogMessage strips secrets before logging: control characters
// (log injection), Authorization Bearer/Basic values, bare token=/key=/
// secret= assignments (incl. auth/otp/sig/signature/code), secret path
// segments, every query string/fragment,
// and URL userinfo. Truncates. Upstream bodies/raw output must pass through
// this before logging; never log them verbatim.
func SanitizeLogMessage(msg string) string {
	// Bound regex work on huge attacker-influenced bodies; output is
	// truncated to 200 bytes below anyway.
	msg = TruncateUTF8(msg, 4096)
	msg = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, msg)
	msg = logBearerRe.ReplaceAllString(msg, "$1 ***")
	msg = logSecretAssignRe.ReplaceAllString(msg, "$1$2***")
	msg = logSecretPathRe.ReplaceAllString(msg, "$1***")
	msg = logLongPathSegRe.ReplaceAllString(msg, "/***")
	for _, sep := range []byte{'?', '#'} {
		for offset := 0; offset < len(msg); {
			idx := strings.IndexByte(msg[offset:], sep)
			if idx == -1 {
				break
			}
			idx += offset
			end := idx + 1
			for end < len(msg) && !strings.ContainsRune(" \t\r\n\"')]", rune(msg[end])) {
				end++
			}
			msg = msg[:idx+1] + "***" + msg[end:]
			offset = idx + 4
		}
	}
	for offset := 0; offset < len(msg); {
		i := strings.Index(msg[offset:], "://")
		if i == -1 {
			break
		}
		i += offset
		rest := msg[i+3:]
		end := strings.IndexAny(rest, "/?# \t\r\n\"'()<>}]")
		authority := rest
		if end != -1 {
			authority = rest[:end]
		}
		at := strings.LastIndexByte(authority, '@')
		if at == -1 {
			offset = i + 3
			continue
		}
		msg = msg[:i+3] + "***" + msg[i+3+at:]
		offset = i + 7
	}
	return TruncateUTF8(msg, 200)
}
