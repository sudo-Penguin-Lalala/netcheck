package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/sudo-Penguin-Lalala/netcheck/internal/engine"
	"github.com/sudo-Penguin-Lalala/netcheck/internal/middleware"
)

const maxConcurrentRemotePerClient = 2

var (
	remoteInFlightMu sync.Mutex
	remoteInFlight   = make(map[string]int)
)

func runRemoteMeasurement(r *http.Request, payload any) ([]byte, error) {
	key := ""
	if r != nil {
		key = middleware.ClientBucketKey(r)
	}
	if key != "" {
		remoteInFlightMu.Lock()
		if remoteInFlight[key] >= maxConcurrentRemotePerClient {
			remoteInFlightMu.Unlock()
			return nil, &engine.GlobalpingError{
				StatusCode: http.StatusTooManyRequests,
				Code:       "rate_limited",
				Message:    "per-client concurrent probe limit exceeded",
			}
		}
		remoteInFlight[key]++
		remoteInFlightMu.Unlock()
		defer func() {
			remoteInFlightMu.Lock()
			if remoteInFlight[key] <= 1 {
				delete(remoteInFlight, key)
			} else {
				remoteInFlight[key]--
			}
			remoteInFlightMu.Unlock()
		}()
	}
	return engine.RunMeasurement(r.Context(), payload)
}

var statusToCode = map[int]string{
	http.StatusBadRequest:            "bad_input",
	http.StatusUnauthorized:          "unauthorized",
	http.StatusForbidden:             "forbidden",
	http.StatusNotFound:              "not_found",
	http.StatusMethodNotAllowed:      "method_not_allowed",
	http.StatusRequestEntityTooLarge: "payload_too_large",
	http.StatusUnsupportedMediaType:  "unsupported_media_type",
	http.StatusTooManyRequests:       "rate_limited",
	http.StatusInternalServerError:   "internal_error",
	http.StatusBadGateway:            "upstream_failure",
	http.StatusGatewayTimeout:        "timeout",
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		JSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			JSONError(w, http.StatusRequestEntityTooLarge, "Request body exceeds allowed size limit")
			return false
		}
		JSONError(w, http.StatusBadRequest, "Invalid JSON request body")
		return false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		JSONError(w, http.StatusBadRequest, "Invalid JSON request body: trailing data")
		return false
	}
	return true
}

func JSONError(w http.ResponseWriter, status int, msg string) {
	code, ok := statusToCode[status]
	if !ok {
		code = "error"
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": msg,
	})
}

var ErrInvalidTarget = errors.New("invalid target: must be a valid IPv4, IPv6, or FQDN")

func HandleError(w http.ResponseWriter, err error) {
	if gpErr, ok := errors.AsType[*engine.GlobalpingError](err); ok {
		// Never forward upstream message verbatim: it can echo target/query secrets.
		log.Printf("[WARN] Globalping error %d %s: %s", gpErr.StatusCode, gpErr.Code, sanitizeLogMessage(gpErr.Message))
		status, code, msg := gpErr.StatusCode, gpErr.Code, "Upstream probe failed"
		switch gpErr.Code {
		case "bad_input":
			status, msg = http.StatusBadRequest, "Invalid target or measurement options"
		case "rate_limited", "upstream_rate_limited":
			status, msg = http.StatusTooManyRequests, "Too many probes already running; try again in a few seconds"
		case "timeout":
			status, msg = http.StatusGatewayTimeout, "Probe timed out"
		default:
			status, code = http.StatusBadGateway, "upstream_failure"
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "message": msg})
		return
	}

	if errors.Is(err, engine.ErrRestrictedIP) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "private_blocked",
			"message": "Target blocked by active target policy. Private/internal targets are blocked in public mode and on remote probes; loopback and metadata endpoints are always blocked.",
		})
		return
	}

	if errors.Is(err, ErrInvalidTarget) {
		JSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if errors.Is(err, context.DeadlineExceeded) {
		JSONError(w, http.StatusGatewayTimeout, "Probe timed out")
		return
	}

	if _, ok := errors.AsType[*net.DNSError](err); ok {
		JSONError(w, http.StatusBadGateway, "DNS resolution failed for target")
		return
	}

	if _, ok := errors.AsType[*net.OpError](err); ok {
		if !errors.Is(err, context.Canceled) {
			log.Printf("[ERROR] Upstream network error: %s", sanitizeLogMessage(err.Error()))
		}
		JSONError(w, http.StatusBadGateway, "Upstream diagnostic connection failed")
		return
	}

	if _, ok := errors.AsType[*url.Error](err); ok {
		if !errors.Is(err, context.Canceled) {
			log.Printf("[ERROR] Upstream URL error: %s", sanitizeLogMessage(err.Error()))
		}
		JSONError(w, http.StatusBadGateway, "Upstream diagnostic request failed")
		return
	}

	if !errors.Is(err, context.Canceled) {
		log.Printf("[ERROR] Upstream diagnostic error: %s", sanitizeLogMessage(err.Error()))
	}
	JSONError(w, http.StatusBadGateway, "Upstream diagnostic request failed")
}

// sanitizeLogMessage delegates to engine.SanitizeLogMessage.
func sanitizeLogMessage(msg string) string {
	return engine.SanitizeLogMessage(msg)
}

func isValidHostname(host string) bool {
	return validateDomainName(host, false)
}

func isValidDNSName(host string) bool {
	return validateDomainName(host, true)
}

func validateDomainName(host string, allowUnderscore bool) bool {
	host = strings.TrimSpace(host)
	host = strings.TrimSuffix(host, ".") // one trailing root dot is valid FQDN form
	if len(host) == 0 || len(host) > 253 || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) == 0 {
		return false
	}

	// RFC 1123: TLD cannot be all-numeric
	lastLabel := labels[len(labels)-1]
	isAllNumeric := true
	for _, ch := range lastLabel {
		if ch < '0' || ch > '9' {
			isAllNumeric = false
			break
		}
	}
	if isAllNumeric {
		return false
	}

	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
			if !(isAlphaNum || ch == '-' || (allowUnderscore && ch == '_')) {
				return false
			}
		}
	}
	return true
}

func normalizeTarget(target string) string {
	target = strings.TrimSpace(target)
	if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]") {
		target = target[1 : len(target)-1]
	}
	target = strings.ReplaceAll(target, "%25", "%")
	if !strings.Contains(target, ":") {
		target = strings.TrimSuffix(target, ".") // one trailing root dot
	}
	return target
}

func isValidHostOrIP(s string) bool {
	s = normalizeTarget(s)
	if s == "" {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, ok := engine.ParseLooseIPv4(s); ok {
		return true
	}
	return isValidHostname(s)
}

// checkRemoteTargetSecurity validates a target for remote Globalping probes:
// private/internal targets are rejected even in homelab mode (see engine.IsSafeRemoteTarget).
func checkRemoteTargetSecurity(ctx context.Context, target string) (string, error) {
	target = normalizeTarget(target)
	if strings.Contains(target, "%") {
		return "", ErrInvalidTarget // zone IDs never leave for remote probes
	}
	if !isValidHostOrIP(target) {
		return "", ErrInvalidTarget
	}
	if err := engine.IsSafeRemoteTarget(ctx, target); err != nil {
		return "", err
	}
	return target, nil
}

var errInvalidPort = errors.New("Port must be an integer between 1 and 65535")

// parseHostPortTarget canonicalizes a host tool target. An embedded port
// (host:port, [v6]:port, or URL paste) wins over the separate port field;
// the field is only a fallback, then defaultPort. Bare IPv6 is never split.
// Invalid embedded ports reject instead of silently falling back.
func parseHostPortTarget(raw string, fieldPort, defaultPort int) (string, int, error) {
	raw = strings.TrimSpace(raw)
	lower := strings.ToLower(raw)
	if raw == "" || strings.HasPrefix(raw, "//") ||
		strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "file:") || strings.HasPrefix(lower, "ftp:") {
		return "", 0, ErrInvalidTarget
	}

	effective := func(embedded string) (int, error) {
		if embedded != "" {
			p, err := strconv.Atoi(embedded)
			if err != nil || p < 1 || p > 65535 {
				return 0, errInvalidPort
			}
			return p, nil
		}
		p := fieldPort
		if p == 0 {
			p = defaultPort
		}
		if p < 1 || p > 65535 {
			return 0, errInvalidPort
		}
		return p, nil
	}
	finish := func(host, embedded string) (string, int, error) {
		host = strings.ToLower(strings.TrimSpace(host))
		host = strings.ReplaceAll(host, "%25", "%")
		if strings.Contains(host, "%") {
			return "", 0, ErrInvalidTarget // reject zone IDs
		}
		if !strings.Contains(host, ":") {
			host = strings.TrimSuffix(host, ".")
		}
		if looseIP, ok := engine.ParseLooseIPv4(host); ok {
			host = looseIP.WithZone("").Unmap().String()
		}
		if !isValidHostOrIP(host) {
			return "", 0, ErrInvalidTarget
		}
		port, err := effective(embedded)
		if err != nil {
			return "", 0, err
		}
		return host, port, nil
	}

	if strings.Contains(raw, "://") {
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			return "", 0, ErrInvalidTarget
		}
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Host == "" || parsed.User != nil {
			return "", 0, ErrInvalidTarget
		}
		return finish(parsed.Hostname(), parsed.Port())
	}
	if strings.Contains(raw, "@") {
		return "", 0, ErrInvalidTarget
	}
	if idx := strings.Index(raw, "/"); idx != -1 {
		raw = raw[:idx]
	}
	// Bare IPv6 (incl. zone) before SplitHostPort, else ::1 misparses.
	// Also before the trailing-colon check: 2002:7f00:1:: is a valid host.
	if _, err := netip.ParseAddr(strings.ReplaceAll(raw, "%25", "%")); err == nil {
		return finish(raw, "")
	}
	if strings.HasSuffix(raw, ":") {
		return "", 0, errInvalidPort
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		return finish(raw[1:len(raw)-1], "")
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		return finish(h, p)
	}
	if strings.Contains(raw, ":") {
		return "", 0, ErrInvalidTarget
	}
	return finish(raw, "")
}

// redactRawQuery replaces every query value with ***, preserving key order,
// duplicates, and encoding. A part without a literal '=' may itself be a
// bare secret token, and a key containing an encoded separator (%3D/%26)
// may hide a key=value pair from naive parsers; both are redacted whole.
func redactRawQuery(raw string) string {
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		k, _, ok := strings.Cut(part, "=")
		lowerKey := strings.ToLower(k)
		if !ok || strings.Contains(lowerKey, "%3d") || strings.Contains(lowerKey, "%26") {
			parts[i] = "***"
			continue
		}
		parts[i] = k + "=***"
	}
	return strings.Join(parts, "&")
}

func redactedURL(u *url.URL) string {
	clone := *u
	clone.User = nil
	clone.Fragment = ""
	clone.RawFragment = ""
	clone.RawQuery = redactRawQuery(clone.RawQuery)
	return clone.String()
}

// redactLocation redacts a redirect target for display; unparseable values
// fail closed by dropping everything from '?' or '#'.
func redactLocation(loc string) string {
	if parsed, err := url.Parse(loc); err == nil {
		return redactedURL(parsed)
	}
	if idx := strings.IndexAny(loc, "?#"); idx != -1 {
		return loc[:idx]
	}
	return loc
}

type baseTargetRequest struct {
	Host     string `json:"host"`
	Target   string `json:"target"`
	Location string `json:"location"`
}

func (b *baseTargetRequest) getTarget() string {
	t := strings.TrimSpace(b.Host)
	if t == "" {
		t = strings.TrimSpace(b.Target)
	}
	return strings.ToLower(t)
}

func toInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		if n > math.MaxInt || n < math.MinInt {
			return 0
		}
		return int(n)
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n > float64(math.MaxInt) || n < float64(math.MinInt) {
			return 0
		}
		return int(n)
	case string:
		i, _ := strconv.Atoi(n)
		return i
	default:
		return 0
	}
}

func toFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0.0
		}
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case string:
		f, err := strconv.ParseFloat(n, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0.0
		}
		return f
	default:
		return 0.0
	}
}

// numericValue reports whether v is a genuine JSON number (or numeric string).
func numericValue(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	default:
		return 0, false
	}
}
