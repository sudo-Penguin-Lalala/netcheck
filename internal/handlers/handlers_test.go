package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestJSONErrorFormat(t *testing.T) {
	rec := httptest.NewRecorder()
	JSONError(rec, http.StatusBadRequest, "Invalid parameter")

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected status 400, got %d", rec.Code)
	}

	var res map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("Failed to parse JSON error: %v", err)
	}

	if res["error"] != "bad_input" {
		t.Errorf("Expected error 'bad_input', got %q", res["error"])
	}
	if res["message"] != "Invalid parameter" {
		t.Errorf("Expected message 'Invalid parameter', got %q", res["message"])
	}
}

func TestPingHandler_BlocksPrivate(t *testing.T) {
	t.Setenv("ALLOW_PRIVATE_TARGETS", "")

	body := []byte(`{"host": "127.0.0.1", "count": 4}`)
	req := httptest.NewRequest(http.MethodPost, "/api/ping", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	PingHandler(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("Expected status 403 Forbidden for loopback ping, got %d", rec.Code)
	}
}

func TestPortHandler_Validations(t *testing.T) {
	t.Setenv("ALLOW_PRIVATE_TARGETS", "")

	body := []byte(`{"host": "1.1.1.1", "port": 70000}`)
	req := httptest.NewRequest(http.MethodPost, "/api/port", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	PortHandler(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400 for port > 65535, got %d", rec.Code)
	}

	body = []byte(`{"host": "192.168.1.1", "port": 80}`)
	req = httptest.NewRequest(http.MethodPost, "/api/port", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	PortHandler(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("Expected status 403 for private target, got %d", rec.Code)
	}
}

func TestIPLookupHandler_RejectsPrivate(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/ip-lookup?ip=10.0.0.1", nil)
	rec := httptest.NewRecorder()

	IPLookupHandler(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 Forbidden for private IP lookup, got %d", rec.Code)
	}

	var res map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res["error"] != "private_blocked" {
		t.Errorf("Expected error code 'private_blocked', got %q", res["error"])
	}
}

func TestExtractClientIP_TrustedProxies(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1")
	t.Setenv("TRUST_CF_HEADER", "1")
	req := httptest.NewRequest(http.MethodGet, "/api/ip", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("CF-Connecting-IP", "203.0.113.195")

	clientIP := extractClientIP(req)
	if clientIP != "203.0.113.195" {
		t.Errorf("Expected extracted IP 203.0.113.195, got %q", clientIP)
	}

	reqUntrusted := httptest.NewRequest(http.MethodGet, "/api/ip", nil)
	reqUntrusted.RemoteAddr = "198.51.100.5:12345"
	reqUntrusted.Header.Set("CF-Connecting-IP", "203.0.113.195")

	clientIP = extractClientIP(reqUntrusted)
	if clientIP != "198.51.100.5" {
		t.Errorf("Expected untrusted client IP 198.51.100.5, got %q", clientIP)
	}
}

func TestHeadersHandler(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/headers", nil)
	req.Header.Set("User-Agent", "NetCheck-Tester/2.0")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("Cookie", "session=secret-cookie")
	req.Header.Set("X-Custom-Header", "Hello-NetCheck")

	rec := httptest.NewRecorder()
	HeadersHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d", rec.Code)
	}

	var res struct {
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}

	if res.Headers["user-agent"] != "NetCheck-Tester/2.0" {
		t.Errorf("Expected user-agent header preserved, got %q", res.Headers["user-agent"])
	}
	if res.Headers["x-custom-header"] != "Hello-NetCheck" {
		t.Errorf("Unknown x-custom-header should be shown, got %q", res.Headers["x-custom-header"])
	}
	if res.Headers["authorization"] != "REDACTED" {
		t.Errorf("Authorization value should be redacted, got %q", res.Headers["authorization"])
	}
	if res.Headers["cookie"] != "REDACTED" {
		t.Errorf("Cookie value should be redacted, got %q", res.Headers["cookie"])
	}

	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		mReq := httptest.NewRequest(m, "/api/headers", nil)
		mRec := httptest.NewRecorder()
		HeadersHandler(mRec, mReq)
		if mRec.Code != http.StatusMethodNotAllowed {
			t.Errorf("Expected 405 Method Not Allowed for %s, got %d", m, mRec.Code)
		}
	}
}

func TestHandleError_SanitizesOpErrorURLErrorAndFallback(t *testing.T) {
	t.Run("net.OpError", func(t *testing.T) {
		rec := httptest.NewRecorder()
		opErr := &net.OpError{
			Op:     "read",
			Net:    "tcp",
			Source: &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 41234},
			Addr:   &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 43},
			Err:    errors.New("i/o timeout"),
		}
		HandleError(rec, opErr)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", rec.Code)
		}
		body := rec.Body.String()
		for _, leak := range []string{"10.0.0.5", "192.0.2.1", "41234", ":43", "i/o timeout"} {
			if strings.Contains(body, leak) {
				t.Fatalf("OpError leaked %q in response: %s", leak, body)
			}
		}
	})

	t.Run("url.Error", func(t *testing.T) {
		rec := httptest.NewRecorder()
		uErr := &url.Error{
			Op:  "Get",
			URL: "http://10.0.0.9:8080/internal-secret",
			Err: errors.New("dial tcp 10.0.0.9:8080: connection refused"),
		}
		HandleError(rec, uErr)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", rec.Code)
		}
		body := rec.Body.String()
		for _, leak := range []string{"10.0.0.9", "8080", "internal-secret", "connection refused"} {
			if strings.Contains(body, leak) {
				t.Fatalf("url.Error leaked %q in response: %s", leak, body)
			}
		}
	})

	t.Run("fallback", func(t *testing.T) {
		rec := httptest.NewRecorder()
		HandleError(rec, errors.New("internal socket failure 172.16.0.5:43"))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, "172.16.0.5") {
			t.Fatalf("fallback error leaked internal IP: %s", body)
		}
		if !strings.Contains(body, "Upstream diagnostic request failed") {
			t.Fatalf("expected sanitized fallback message, got: %s", body)
		}
	})
}

func TestIsValidDNSName_Vs_IsValidHostname(t *testing.T) {
	dnsOnlyValid := []string{
		"_dmarc.example.com",
		"_sip._tcp.example.com",
		"_acme-challenge.example.com",
		"selector._domainkey.example.com",
		"sub_domain.example.com",
	}
	for _, host := range dnsOnlyValid {
		if !isValidDNSName(host) {
			t.Errorf("isValidDNSName(%q) = false, want true", host)
		}
		if isValidHostname(host) {
			t.Errorf("isValidHostname(%q) = true, want false (RFC 1123 rejects underscore)", host)
		}
	}

	bothValid := []string{
		"example.com",
		"sub-1.example.co.uk",
	}
	for _, host := range bothValid {
		if !isValidDNSName(host) || !isValidHostname(host) {
			t.Errorf("expected both isValidDNSName and isValidHostname to accept %q", host)
		}
	}

	bothInvalid := []string{
		"",
		"   ",
		strings.Repeat("a", 254) + ".com",
		strings.Repeat("a", 64) + ".com",
		"example.123",
		"-leading.example.com",
		"trailing-.example.com",
		"bad..example.com",
		"bad host.example.com",
		"bad!host.example.com",
		"example.com..",
	}
	for _, host := range bothInvalid {
		if isValidDNSName(host) {
			t.Errorf("isValidDNSName(%q) = true, want false", host)
		}
		if isValidHostname(host) {
			t.Errorf("isValidHostname(%q) = true, want false", host)
		}
	}
}

func TestNonDNSHandlers_StillRejectUnderscore(t *testing.T) {
	endpoints := []struct {
		name    string
		handler http.HandlerFunc
		path    string
		payload string
	}{
		{"Ping", PingHandler, "/api/ping", `{"host":"_dmarc.example.com"}`},
		{"Ssl", SslHandler, "/api/ssl", `{"host":"_dmarc.example.com","port":443}`},
		{"Http", HttpHandler, "/api/http", `{"url":"https://_dmarc.example.com/"}`},
		{"Port", PortHandler, "/api/port", `{"host":"_dmarc.example.com","port":443}`},
		{"Whois", WhoisHandler, "/api/whois", `{"target":"_dmarc.example.com"}`},
	}
	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(ep.payload))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			ep.handler(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s accepted underscore hostname, got %d: %s", ep.name, rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "Invalid JSON request body") {
				t.Errorf("%s failed JSON decode instead of hostname validation: %s", ep.name, rec.Body.String())
			}
		})
	}
}
