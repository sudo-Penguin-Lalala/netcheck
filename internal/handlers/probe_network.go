package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sudo-Penguin-Lalala/netcheck/internal/engine"
)

var tlsPorts = map[int]struct{}{
	443: {}, 465: {}, 563: {}, 636: {}, 989: {}, 990: {}, 992: {}, 993: {}, 994: {}, 995: {}, 8443: {}, 9443: {},
}

var interestingHeaders = map[string]struct{}{
	"content-type":              {},
	"content-length":            {},
	"server":                    {},
	"location":                  {},
	"cache-control":             {},
	"content-encoding":          {},
	"x-powered-by":              {},
	"strict-transport-security": {},
	"x-frame-options":           {},
	"x-content-type-options":    {},
	"cf-ray":                    {},
}

func PortHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		JSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		baseTargetRequest
		Port    int     `json:"port"`
		Timeout float64 `json:"timeout"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	target, port, err := parseHostPortTarget(req.getTarget(), req.Port, 0)
	if err != nil {
		JSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Port = port

	checkTimeout := 3 * time.Second
	if req.Timeout > 0 {
		if req.Timeout < 0.1 {
			req.Timeout = 0.1
		} else if req.Timeout > 10 {
			req.Timeout = 10
		}
		checkTimeout = time.Duration(req.Timeout * float64(time.Second))
	}

	localIP, err := resolveAndCheckPortTarget(r.Context(), target)
	if err != nil {
		HandleError(w, err)
		return
	}

	var status string
	if localIP != "" && engine.AllowPrivateTargets() {
		status = localPortCheck(r.Context(), localIP, req.Port, checkTimeout)
	} else {
		protocol := "HTTP"
		if _, ok := tlsPorts[req.Port]; ok {
			protocol = "HTTPS"
		}

		payload := map[string]any{
			"target": target,
			"type":   "http",
			"limit":  1,
			"measurementOptions": map[string]any{
				"port":     req.Port,
				"protocol": protocol,
				"request": map[string]string{
					"path":   "/",
					"method": "HEAD",
				},
			},
		}
		if locs := engine.BuildLocations(req.Location); locs != nil {
			payload["locations"] = locs
		}

		resBytes, err := runRemoteMeasurement(r, payload)
		if err != nil {
			HandleError(w, err)
			return
		}
		status = classifyPort(resBytes)
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"host":   target,
		"port":   req.Port,
		"status": status,
	})
}

func classifyPort(bodyBytes []byte) string {
	var gpRes struct {
		Results []struct {
			Result struct {
				Timings struct {
					TCP any `json:"tcp"`
				} `json:"timings"`
				RawOutput string `json:"rawOutput"`
			} `json:"result"`
		} `json:"results"`
	}
	if err := json.Unmarshal(bodyBytes, &gpRes); err != nil || len(gpRes.Results) == 0 {
		return "unknown"
	}

	res := gpRes.Results[0].Result
	if res.Timings.TCP != nil {
		if tcp, ok := numericValue(res.Timings.TCP); ok && tcp >= 0 {
			return "open"
		}
	}

	raw := strings.ToLower(res.RawOutput)
	openSignals := []string{
		"other side closed", "socket hang up", "premature close",
		"econnreset", "epipe", "parse error", "invalid http",
		"does not match the http", "expected http/",
	}
	for _, sig := range openSignals {
		if strings.Contains(raw, sig) {
			return "open"
		}
	}

	if strings.Contains(raw, "etimedout") || strings.Contains(raw, "timed out") || strings.Contains(raw, "timeout") {
		return "timeout"
	}
	if strings.Contains(raw, "refused") {
		return "closed"
	}
	return "unknown"
}

func isPrivateNetworkAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	clean := addr.WithZone("").Unmap()
	if clean.IsPrivate() {
		return true
	}
	if clean.Is4() {
		b := clean.As4()
		if b[0] == 100 && (b[1]&0xc0) == 64 { // CGNAT RFC 6598
			return true
		}
	}
	return false
}

var portDialContext = engine.SSRFDialContext

// portLookupNetIP is a test seam for resolution-dependent policy checks.
var portLookupNetIP = net.DefaultResolver.LookupNetIP

func resolveAndCheckPortTarget(ctx context.Context, target string) (string, error) {
	policy := engine.GetTargetPolicy()
	checkAddr := func(addr netip.Addr) (bool, error) {
		if engine.IsRestrictedIPWithPolicy(addr, policy) {
			return false, engine.ErrRestrictedIP
		}
		clean := addr.WithZone("").Unmap()
		isLocal := isPrivateNetworkAddr(clean) || clean.IsLoopback() || clean.IsLinkLocalUnicast()
		if policy == engine.PolicyHomelab && !isLocal && engine.IsRestrictedIPWithPolicy(clean, engine.PolicyPublic) {
			return false, engine.ErrRestrictedIP
		}
		return isLocal, nil
	}

	if looseIP, ok := engine.ParseLooseIPv4(target); ok {
		local, err := checkAddr(looseIP)
		if err != nil || !local {
			return "", err
		}
		return looseIP.WithZone("").Unmap().String(), nil
	}
	if ip, err := netip.ParseAddr(target); err == nil {
		local, err := checkAddr(ip)
		if err != nil || !local {
			return "", err
		}
		return ip.WithZone("").Unmap().String(), nil
	}
	if policy == engine.PolicyPublic && engine.IsInternalHostname(target) {
		return "", engine.ErrRestrictedIP
	}

	lookupCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		lookupCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}

	pickAllLocal := func(ips []netip.Addr, enforce bool) (string, error) {
		if len(ips) == 0 {
			return "", nil
		}
		allLocal := true
		anyLocal := false
		var pinned netip.Addr
		for _, addr := range ips {
			local, err := checkAddr(addr)
			if err != nil && enforce {
				return "", err
			}
			if err != nil || !local {
				allLocal = false
				continue
			}
			anyLocal = true
			clean := addr.WithZone("").Unmap()
			if !pinned.IsValid() || (!pinned.Is4() && clean.Is4()) {
				pinned = clean
			}
		}
		if allLocal && pinned.IsValid() {
			return pinned.String(), nil
		}
		// Mixed private+public resolution must not fall through to a remote
		// probe carrying an internal name.
		if enforce && anyLocal {
			return "", engine.ErrRestrictedIP
		}
		return "", nil
	}

	if policy == engine.PolicyUnrestricted {
		if ips, err := portLookupNetIP(lookupCtx, "ip", target); err == nil {
			return pickAllLocal(ips, false)
		}
		return "", nil
	}
	ips, err := portLookupNetIP(lookupCtx, "ip", target)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("target resolution failed: %w", err)
	}
	localIP, err := pickAllLocal(ips, true)
	if err != nil || localIP != "" {
		return localIP, err
	}
	// Internal hostname (incl. single-label) that does not resolve entirely
	// to local addresses must never fall through to a remote probe: the
	// internal name itself must not leave the network, even when local DNS
	// happens to answer it with public addresses.
	if engine.IsInternalHostname(target) {
		return "", engine.ErrRestrictedIP
	}
	return "", nil
}

func localPortCheck(ctx context.Context, target string, port int, timeout time.Duration) string {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := portDialContext(dialCtx, "tcp", net.JoinHostPort(target, strconv.Itoa(port)))
	if err != nil {
		if errors.Is(err, engine.ErrRestrictedIP) {
			return "closed"
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return "timeout"
		}
		return "closed"
	}
	_ = conn.Close()
	return "open"
}

func SslHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		JSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		baseTargetRequest
		Port int `json:"port"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	host, port, err := parseHostPortTarget(req.getTarget(), req.Port, 443)
	if err != nil {
		JSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	target, err := checkRemoteTargetSecurity(r.Context(), host)
	if err != nil {
		HandleError(w, err)
		return
	}

	payload := map[string]any{
		"target": target,
		"type":   "http",
		"limit":  1,
		"measurementOptions": map[string]any{
			"port":     port,
			"protocol": "HTTPS",
			"request": map[string]string{
				"path":   "/",
				"method": "HEAD",
			},
		},
	}
	if locs := engine.BuildLocations(req.Location); locs != nil {
		payload["locations"] = locs
	}

	resBytes, err := runRemoteMeasurement(r, payload)
	if err != nil {
		HandleError(w, err)
		return
	}

	var gpRes struct {
		Results []struct {
			Result struct {
				TLS *struct {
					CreatedAt *string `json:"createdAt"`
					ExpiresAt *string `json:"expiresAt"`
					Subject   struct {
						CN  string `json:"CN"`
						Alt string `json:"alt"`
					} `json:"subject"`
					Issuer struct {
						O  string `json:"O"`
						CN string `json:"CN"`
						OU string `json:"OU"`
					} `json:"issuer"`
				} `json:"tls"`
				RawOutput string `json:"rawOutput"`
			} `json:"result"`
		} `json:"results"`
	}
	if err := json.Unmarshal(resBytes, &gpRes); err != nil {
		JSONError(w, http.StatusBadGateway, "Invalid response from upstream probe")
		return
	}

	if len(gpRes.Results) == 0 || gpRes.Results[0].Result.TLS == nil {
		// Never echo raw upstream output: banner/SNI leak surface.
		JSONError(w, http.StatusBadGateway, "TLS Handshake Failed: Port did not negotiate TLS or certificate chain rejected")
		return
	}

	tlsData := gpRes.Results[0].Result.TLS
	var validFrom, validUntil string
	var daysRemaining int
	var expired bool

	if tlsData.CreatedAt != nil {
		validFrom = *tlsData.CreatedAt
	}
	if tlsData.ExpiresAt != nil {
		validUntil = *tlsData.ExpiresAt
		if t, err := time.Parse(time.RFC3339, *tlsData.ExpiresAt); err == nil {
			now := time.Now().UTC()
			diff := t.Sub(now).Hours() / 24
			if diff < float64(math.MaxInt) && diff > float64(math.MinInt) {
				daysRemaining = int(diff)
			}
			expired = t.Before(now)
		}
	}

	issuerOrg := tlsData.Issuer.O
	if issuerOrg == "" {
		issuerOrg = tlsData.Issuer.CN
	}
	if issuerOrg == "" {
		issuerOrg = tlsData.Issuer.OU
	}

	sanList := []string{}
	if tlsData.Subject.Alt != "" {
		for token := range strings.SplitSeq(tlsData.Subject.Alt, ",") {
			t := strings.TrimSpace(token)
			if dnsName, ok := strings.CutPrefix(t, "DNS:"); ok {
				sanList = append(sanList, dnsName)
			} else if ipAddr, ok := strings.CutPrefix(t, "IP Address:"); ok {
				sanList = append(sanList, strings.TrimSpace(ipAddr))
			} else if t != "" {
				sanList = append(sanList, t)
			}
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"host": target,
		"port": port,
		"subject": map[string]string{
			"commonName": tlsData.Subject.CN,
		},
		"issuer": map[string]string{
			"organizationName": issuerOrg,
		},
		"valid_from":     validFrom,
		"valid_until":    validUntil,
		"days_remaining": daysRemaining,
		"expired":        expired,
		"san":            sanList,
	})
}

func HttpHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		JSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		URL      string `json:"url"`
		Target   string `json:"target"`
		Location string `json:"location"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	targetURL := strings.TrimSpace(req.URL)
	if targetURL == "" {
		targetURL = strings.TrimSpace(req.Target)
	}
	if strings.HasPrefix(targetURL, "//") {
		JSONError(w, http.StatusBadRequest, "Unsupported protocol: Target URL must begin with http:// or https://")
		return
	}
	if strings.Contains(targetURL, "#") {
		JSONError(w, http.StatusBadRequest, "URL fragments are not sent to servers; remove the #fragment")
		return
	}
	lowerURL := strings.ToLower(targetURL)
	if strings.HasPrefix(lowerURL, "javascript:") || strings.HasPrefix(lowerURL, "data:") ||
		strings.HasPrefix(lowerURL, "file:") || strings.HasPrefix(lowerURL, "ftp:") {
		JSONError(w, http.StatusBadRequest, "Unsupported protocol: Target URL must begin with http:// or https://")
		return
	}
	if !strings.Contains(targetURL, "://") {
		targetURL = "https://" + targetURL
	}

	parsed, err := url.Parse(targetURL)
	if err != nil || parsed.Host == "" {
		JSONError(w, http.StatusBadRequest, "Malformed URL: Missing host component")
		return
	}

	if parsed.User != nil {
		JSONError(w, http.StatusBadRequest, "URLs with embedded credentials are not supported")
		return
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		JSONError(w, http.StatusBadRequest, "Unsupported protocol: Target URL must begin with http:// or https://")
		return
	}

	host, err := checkRemoteTargetSecurity(r.Context(), parsed.Hostname())
	if err != nil {
		HandleError(w, err)
		return
	}

	port := 80
	if scheme == "https" {
		port = 443
	}
	if parsed.Port() != "" {
		p, err := strconv.Atoi(parsed.Port())
		if err != nil || p < 1 || p > 65535 {
			JSONError(w, http.StatusBadRequest, "Invalid port: Port must be an integer between 1 and 65535")
			return
		}
		port = p
	}

	reqPath := parsed.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	// Globalping takes path and query as separate fields; a '?' inside
	// path is treated as a literal path character.
	requestOpts := map[string]string{
		"path":   reqPath,
		"method": "GET",
	}
	if parsed.RawQuery != "" {
		requestOpts["query"] = parsed.RawQuery
	}

	proto := "HTTP"
	if scheme == "https" {
		proto = "HTTPS"
	}

	payload := map[string]any{
		"target": host,
		"type":   "http",
		"limit":  1,
		"measurementOptions": map[string]any{
			"port":     port,
			"protocol": proto,
			"request":  requestOpts,
		},
	}
	if locs := engine.BuildLocations(req.Location); locs != nil {
		payload["locations"] = locs
	}

	resBytes, err := runRemoteMeasurement(r, payload)
	if err != nil {
		HandleError(w, err)
		return
	}

	var gpRes struct {
		Results []struct {
			Result struct {
				StatusCode     any            `json:"statusCode"`
				StatusCodeName *string        `json:"statusCodeName"`
				Timings        map[string]any `json:"timings"`
				Headers        map[string]any `json:"headers"`
				TLS            *struct {
					Authorized *bool   `json:"authorized"`
					ExpiresAt  *string `json:"expiresAt"`
				} `json:"tls"`
			} `json:"result"`
		} `json:"results"`
	}
	if err := json.Unmarshal(resBytes, &gpRes); err != nil {
		JSONError(w, http.StatusBadGateway, "Invalid response from upstream probe")
		return
	}

	var statusCode *int
	statusText := ""
	var responseTimeMS *int
	filteredHeaders := make(map[string]string)
	redirects := []string{}

	if len(gpRes.Results) > 0 {
		res := gpRes.Results[0].Result
		if res.StatusCode != nil {
			if sc, ok := numericValue(res.StatusCode); ok && sc == math.Trunc(sc) && sc >= 100 && sc <= 599 {
				v := int(sc)
				statusCode = &v
			}
		}
		if res.StatusCodeName != nil {
			statusText = *res.StatusCodeName
		}
		if res.Timings != nil && res.Timings["total"] != nil {
			tot := toFloat(res.Timings["total"])
			if tot < float64(math.MaxInt) && tot > float64(math.MinInt) {
				total := int(tot)
				responseTimeMS = &total
			}
		}

		for k, v := range res.Headers {
			if _, ok := interestingHeaders[strings.ToLower(k)]; ok {
				val := fmt.Sprint(v)
				if strings.EqualFold(k, "location") {
					val = redactLocation(val)
				}
				filteredHeaders[k] = val
			}
		}

		if statusCode != nil && *statusCode >= 300 && *statusCode < 400 {
			for k, loc := range filteredHeaders {
				if strings.EqualFold(k, "location") && loc != "" {
					redirects = append(redirects, loc)
					break
				}
			}
		}
	}

	if statusCode == nil {
		JSONError(w, http.StatusBadGateway, "HTTP probe failed to receive a valid HTTP response from target")
		return
	}

	var tlsPayload any
	if len(gpRes.Results) > 0 && gpRes.Results[0].Result.TLS != nil {
		tlsBlock := gpRes.Results[0].Result.TLS
		var daysRemaining *int
		if tlsBlock.ExpiresAt != nil {
			if exp, err := time.Parse(time.RFC3339, *tlsBlock.ExpiresAt); err == nil {
				diff := exp.Sub(time.Now().UTC()).Hours() / 24
				if diff < float64(math.MaxInt) && diff > float64(math.MinInt) {
					days := int(diff)
					daysRemaining = &days
				}
			}
		}
		valid := false
		if tlsBlock.Authorized != nil {
			valid = *tlsBlock.Authorized
		}
		tlsPayload = map[string]any{
			"valid":          valid,
			"days_remaining": daysRemaining,
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"url":              redactedURL(parsed),
		"status_code":      statusCode,
		"status_text":      statusText,
		"response_time_ms": responseTimeMS,
		"redirects":        redirects,
		"headers":          filteredHeaders,
		"tls":              tlsPayload,
	})
}
