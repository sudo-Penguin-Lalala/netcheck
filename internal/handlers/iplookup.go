package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"golang.org/x/sync/singleflight"

	"github.com/sudo-Penguin-Lalala/netcheck/internal/engine"
	"github.com/sudo-Penguin-Lalala/netcheck/internal/middleware"
)

var (
	geoSingleflight     singleflight.Group
	ipLookupCache       = expirable.NewLRU[string, map[string]any](2048, nil, 15*time.Minute)
	geoIPClientFunc     = engine.GetHTTPClient
	primaryFailCount    atomic.Uint32
	primaryCircuitUntil atomic.Int64
	cgnatPrefix         = netip.MustParsePrefix("100.64.0.0/10")
)

func isPrimaryOpen() bool {
	until := primaryCircuitUntil.Load()
	if until == 0 {
		return true
	}
	if time.Now().UnixNano() > until {
		if primaryCircuitUntil.CompareAndSwap(until, 0) {
			primaryFailCount.Store(0)
		}
		return true
	}
	return false
}

func recordPrimaryFailure() {
	if primaryFailCount.Add(1) >= 5 {
		// Trip circuit breaker for 30s after 5 consecutive failures
		primaryCircuitUntil.Store(time.Now().Add(30 * time.Second).UnixNano())
	}
}

func recordPrimarySuccess() {
	primaryFailCount.Store(0)
	primaryCircuitUntil.Store(0)
}

func extractClientIP(r *http.Request) string {
	return middleware.ExtractClientIP(r)
}

// /api/headers shows every header the browser/proxy sent (that is the
// tool's purpose), but values of secret-like headers are redacted so a
// screenshot/copy/share cannot leak proxy- or identity-layer credentials
// (Api-Key, X-Amz-Security-Token, Cf-Access-*, Authorization, Cookie...).
var secretHeaderSubstrings = []string{
	"token", "key", "secret", "password", "passwd", "pwd", "auth",
	"cookie", "session", "credential", "signature", "bearer", "jwt",
	"otp", "private", "vault", "csrf", "xsrf",
}

func isSecretHeaderName(key string) bool {
	if strings.HasPrefix(key, "cf-access-") || key == "x-amz-security-token" {
		return true
	}
	for _, sub := range secretHeaderSubstrings {
		if strings.Contains(key, sub) {
			return true
		}
	}
	return false
}

// refererSecretKeywords match a path segment exactly or as a [-_]
// component (reset-token, auth-code), never as a substring (author,
// monkey, keyboard stay visible).
var refererSecretKeywords = map[string]bool{
	"reset": true, "token": true, "key": true, "secret": true,
	"auth": true, "password": true, "passwd": true, "pwd": true,
	"session": true, "jsessionid": true, "credential": true,
	"otp": true, "signature": true, "sig": true, "code": true,
	"verify": true, "bearer": true, "jwt": true, "csrf": true,
	"xsrf": true,
}

func segmentHasSecretKeyword(seg string) bool {
	for _, part := range strings.FieldsFunc(strings.ToLower(seg), func(r rune) bool {
		return r == '-' || r == '_' || r == '.'
	}) {
		if refererSecretKeywords[part] {
			return true
		}
	}
	return false
}

// redactRefererValue does the segment work on an already-decoded value.
func redactRefererValue(v string) string {
	if strings.ContainsAny(v, "?@#") {
		return "REDACTED"
	}
	parts := strings.Split(v, "/")
	for i, seg := range parts {
		// Matrix/path params: ;jsessionid=SECRET (any secret-like ;k=v).
		if semi := strings.Index(seg, ";"); semi != -1 {
			base, params := seg[:semi], seg[semi+1:]
			kept := make([]string, 0, 2)
			for param := range strings.SplitSeq(params, ";") {
				if k, _, ok := strings.Cut(param, "="); ok && segmentHasSecretKeyword(k) {
					param = k + "=REDACTED"
				}
				kept = append(kept, param)
			}
			seg = base + ";" + strings.Join(kept, ";")
			parts[i] = seg
		}
		// Secret in the segment itself: auth=SECRET, token=SECRET.
		if k, _, ok := strings.Cut(seg, "="); ok && segmentHasSecretKeyword(k) {
			parts[i] = k + "=REDACTED"
			continue
		}
		// Keyword segment: /reset/SECRET, /reset-token/SECRET.
		if segmentHasSecretKeyword(seg) && i+1 < len(parts) && parts[i+1] != "" {
			parts[i+1] = "REDACTED"
		}
	}
	return strings.Join(parts, "/")
}

// redactReferer keeps a plain referer visible but never its query string,
// fragment, userinfo, matrix-param secrets, or secret-looking path
// segments. Percent-encoded forms (%72eset/SECRET, reset%2fSECRET,
// %3f...) are decoded for detection; if decoding exposes a secret the
// whole value is dropped rather than echoing a decoded variant.
func redactReferer(v string) string {
	decoded := v
	for range 2 {
		next, err := url.PathUnescape(decoded)
		if err != nil || next == decoded {
			break
		}
		decoded = next
	}
	if decoded != v && redactRefererValue(decoded) != decoded {
		return "REDACTED"
	}
	return redactRefererValue(v)
}

func HeadersHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		JSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	headers := make(map[string]string)
	if r.Host != "" {
		headers["host"] = r.Host
	}
	for name, values := range r.Header {
		key := strings.ToLower(name)
		value := strings.Join(values, ", ")
		switch {
		case key == "referer":
			value = redactReferer(value)
		case isSecretHeaderName(key):
			value = "REDACTED"
		}
		headers[key] = value
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"headers": headers,
	})
}

func ClientIPHandler(w http.ResponseWriter, r *http.Request) {
	clientIP := extractClientIP(r)

	acceptJSON := strings.Contains(r.Header.Get("Accept"), "application/json")
	isTextRequest := strings.Contains(r.Header.Get("Accept"), "text/plain") ||
		r.URL.Query().Get("format") == "text" ||
		r.URL.Query().Get("format") == "plain" ||
		strings.HasPrefix(r.UserAgent(), "curl/")

	if isTextRequest && !acceptJSON {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(clientIP + "\n"))
		return
	}

	info := fetchIPInfo(r.Context(), clientIP, true)
	if len(info) == 0 {
		JSONError(w, http.StatusBadGateway, "All IP lookup upstreams failed to respond")
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(info)
}

const maxIPInfoBytes = 1024 * 1024

// queryGeoIPProvider executes a single GeoIP lookup attempt with timeout and socket cleanup.
func queryGeoIPProvider(parentCtx context.Context, client *http.Client, targetURL string, userAgent string) (map[string]any, error) {
	attemptCtx, cancel := context.WithTimeout(parentCtx, 3500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream status: %d", resp.StatusCode)
	}

	var data map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxIPInfoBytes)).Decode(&data); err != nil {
		return nil, err
	}
	return data, nil
}

func fetchIPInfo(ctx context.Context, clientIP string, isSelfCheck bool) map[string]any {
	addr, err := netip.ParseAddr(strings.TrimSpace(clientIP))
	if err != nil {
		return nil
	}
	client := geoIPClientFunc()
	apiKey := strings.TrimSpace(os.Getenv("IPWHOIS_API_KEY"))

	parsedAddr := addr.WithZone("").Unmap()
	clientIP = parsedAddr.String()

	isLocalOrCGNAT := parsedAddr.IsLoopback() || parsedAddr.IsPrivate() ||
		parsedAddr.IsLinkLocalUnicast() || parsedAddr.IsUnspecified() ||
		(parsedAddr.Is4() && cgnatPrefix.Contains(parsedAddr))

	if isLocalOrCGNAT && (isSelfCheck || engine.IsRestrictedIPWithPolicy(parsedAddr, engine.PolicyPublic)) {
		ipType := "IPv4/LAN"
		if parsedAddr.Is6() {
			ipType = "IPv6/LAN"
		}
		return map[string]any{
			"ip":        clientIP,
			"success":   true,
			"type":      ipType,
			"continent": "Local",
			"country":   "Private Network",
			"region":    "LAN",
			"city":      "Localhost",
			"isp":       "RFC 1918 / Loopback / CGNAT",
			"asn":       "N/A",
		}
	}

	if cached, ok := ipLookupCache.Get(clientIP); ok {
		return cached
	}

	allowBreakerTrip := !engine.IsRestrictedIPWithPolicy(parsedAddr, engine.PolicyPublic)

	res, err, _ := geoSingleflight.Do(clientIP, func() (any, error) {
		// Use context.WithoutCancel to prevent caller 1 disconnect from aborting coalesced peers
		sharedCtx := context.WithoutCancel(ctx)
		urlPrimary := fmt.Sprintf("https://ipwho.is/%s", clientIP)
		if apiKey != "" {
			urlPrimary = fmt.Sprintf("https://ipwhois.pro/%s?key=%s", clientIP, url.QueryEscape(apiKey))
		}

		if isPrimaryOpen() {
			if data, err := queryGeoIPProvider(sharedCtx, client, urlPrimary, ""); err == nil {
				if success, ok := data["success"].(bool); ok && success {
					recordPrimarySuccess()
					conn, _ := data["connection"].(map[string]any)
					tz, _ := data["timezone"].(map[string]any)

					out := map[string]any{
						"ip":        data["ip"],
						"success":   true,
						"type":      data["type"],
						"continent": data["continent"],
						"country":   data["country"],
						"region":    data["region"],
						"city":      data["city"],
						"latitude":  data["latitude"],
						"longitude": data["longitude"],
						"is_eu":     data["is_eu"],
						"asn":       conn["asn"],
						"org":       conn["org"],
						"isp":       conn["isp"],
						"timezone":  tz["id"],
						"utc":       tz["utc"],
					}
					ipLookupCache.Add(clientIP, out)
					return out, nil
				}
				msg, _ := data["message"].(string)
				msgLower := strings.ToLower(msg)
				isInputRejection := strings.Contains(msgLower, "reserved") || strings.Contains(msgLower, "invalid")
				if allowBreakerTrip && !isInputRejection {
					recordPrimaryFailure()
				}
			} else if allowBreakerTrip {
				recordPrimaryFailure()
			}
		}

		fallbackURL := fmt.Sprintf("https://ipapi.co/%s/json/", clientIP)
		if data, err := queryGeoIPProvider(sharedCtx, client, fallbackURL, engine.UserAgent); err == nil {
			if errFlag, ok := data["error"].(bool); (!ok || !errFlag) && data["ip"] != nil {
				var asnVal any = data["asn"]
				if asnStr, ok := data["asn"].(string); ok && strings.HasPrefix(asnStr, "AS") {
					if num, err := strconv.Atoi(strings.TrimPrefix(asnStr, "AS")); err == nil {
						asnVal = num
					}
				}
				ipType := "IPv4"
				if strings.Contains(clientIP, ":") {
					ipType = "IPv6"
				}
				orgVal := data["org"]
				if orgVal == nil {
					orgVal = ""
				}

				out := map[string]any{
					"ip":        data["ip"],
					"success":   true,
					"type":      ipType,
					"continent": "",
					"country":   data["country_name"],
					"region":    data["region"],
					"city":      data["city"],
					"latitude":  data["latitude"],
					"longitude": data["longitude"],
					"is_eu":     false,
					"asn":       asnVal,
					"org":       orgVal,
					"isp":       orgVal,
					"timezone":  data["timezone"],
					"utc":       "",
				}
				ipLookupCache.Add(clientIP, out)
				return out, nil
			}
		}

		return nil, fmt.Errorf("all geoip upstreams failed")
	})

	if err != nil || res == nil {
		return nil
	}
	if m, ok := res.(map[string]any); ok {
		return m
	}
	return nil
}

func IPLookupHandler(w http.ResponseWriter, r *http.Request) {
	ipStr := strings.TrimSpace(r.PathValue("ip"))
	if ipStr == "" {
		ipStr = strings.TrimSpace(r.URL.Query().Get("ip"))
	}

	if ipStr == "" {
		JSONError(w, http.StatusBadRequest, "Missing IP address parameter")
		return
	}

	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		JSONError(w, http.StatusBadRequest, "Invalid IP address: Must be a valid IPv4 or IPv6 format")
		return
	}

	if addr.Zone() != "" || engine.IsRestrictedIP(addr) {
		HandleError(w, engine.ErrRestrictedIP)
		return
	}
	cleanAddr := addr.WithZone("").Unmap()

	info := fetchIPInfo(r.Context(), cleanAddr.String(), false)
	if len(info) == 0 {
		JSONError(w, http.StatusBadGateway, "All IP lookup upstreams failed to respond or returned invalid data")
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(info)
}
