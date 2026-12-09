package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// captureMock records submitted Globalping payloads and returns a generic
// finished result usable by ping/ssl/http/port handlers.
type captureMock struct {
	mu       sync.Mutex
	payloads []map[string]any
}

func (c *captureMock) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.payloads)
}

func (c *captureMock) last(t *testing.T) map[string]any {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.payloads) == 0 {
		t.Fatal("no payload submitted to mock")
	}
	return c.payloads[len(c.payloads)-1]
}

func setupCaptureMock(t *testing.T) *captureMock {
	t.Helper()
	cap := &captureMock{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var payload map[string]any
			_ = json.NewDecoder(r.Body).Decode(&payload)
			cap.mu.Lock()
			cap.payloads = append(cap.payloads, payload)
			cap.mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "test-id"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "finished",
			"results": []map[string]any{{"result": map[string]any{
				"stats":      map[string]any{"total": 4, "rcv": 4, "loss": 0, "min": 1, "avg": 2, "max": 3},
				"rawOutput":  "ok",
				"statusCode": 302,
				"timings":    map[string]any{"total": 12, "tcp": 3},
				"headers":    map[string]any{"location": "https://1.1.1.1/next?token=sekrit&x=1"},
				"tls": map[string]any{
					"createdAt": "2026-01-01T00:00:00Z", "expiresAt": "2027-01-01T00:00:00Z",
					"subject": map[string]any{"CN": "1.1.1.1", "alt": "DNS:example.com"},
					"issuer":  map[string]any{"O": "Test CA"},
				},
				"hops": []map[string]any{},
			}}},
		})
	}))
	t.Setenv("GLOBALPING_API", srv.URL)
	t.Cleanup(srv.Close)
	return cap
}

func postJSON(t *testing.T, h http.HandlerFunc, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/x", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func measurementRequest(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	opts, ok := payload["measurementOptions"].(map[string]any)
	if !ok {
		t.Fatalf("payload missing measurementOptions: %v", payload)
	}
	req, ok := opts["request"].(map[string]any)
	if !ok {
		t.Fatalf("payload missing request: %v", opts)
	}
	return req
}

func TestHttpHandler_QuerySplitAndRedaction(t *testing.T) {
	// unrestricted: SSRF dialer blocks loopback mock otherwise; target policy covered separately.
	t.Setenv("TARGET_POLICY", "unrestricted")
	cap := setupCaptureMock(t)

	rec := postJSON(t, HttpHandler, `{"url":"https://1.1.1.1/p%2Fq?a=1&token=sekrit&flag"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	req := measurementRequest(t, cap.last(t))
	if req["path"] != "/p%2Fq" || req["query"] != "a=1&token=sekrit&flag" {
		t.Fatalf("path/query split wrong: %v", req)
	}
	body := rec.Body.String()
	if strings.Contains(body, "sekrit") {
		t.Fatalf("secret leaked in response: %s", body)
	}
	if !strings.Contains(body, "a=***") || !strings.Contains(body, "token=***") {
		t.Fatalf("redacted url missing: %s", body)
	}

	// No query -> no query key.
	rec = postJSON(t, HttpHandler, `{"url":"https://1.1.1.1/"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, ok := measurementRequest(t, cap.last(t))["query"]; ok {
		t.Fatal("query key present for queryless URL")
	}
}

func TestRedactRawQuery(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"a=1&token=sekrit", "a=***&token=***"},
		{"a=1&a=2&b=3", "a=***&a=***&b=***"}, // duplicates/order preserved
		{"flag", "***"},                      // bare part may be a secret token
		{"a=1&sekrittoken&b=2", "a=***&***&b=***"},
		{"k%3Dsekrit", "***"},           // encoded '=' hides pair
		{"k%3dsekrit=v", "***"},         // case-insensitive, in key
		{"k%26token%3Dsekrit=v", "***"}, // encoded '&' in key
		{"a=b%26c", "a=***"},            // encoded sep in value: normal
		{"a=b%3Dc&flag", "a=***&***"},
		{"=v", "=***"},
		{"a=", "a=***"},
	}
	for _, tc := range cases {
		if got := redactRawQuery(tc.in); got != tc.want {
			t.Errorf("redactRawQuery(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHttpHandler_RejectsUserinfoFragmentSchemeRelative(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")
	cap := setupCaptureMock(t)
	for _, body := range []string{
		`{"url":"https://user:pass@1.1.1.1/"}`,
		`{"url":"https://1.1.1.1/p#frag"}`,
		`{"url":"//1.1.1.1/p"}`,
	} {
		if rec := postJSON(t, HttpHandler, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: code=%d body=%s", body, rec.Code, rec.Body.String())
		}
	}
	if cap.count() != 0 {
		t.Fatalf("rejected URLs reached upstream: %d", cap.count())
	}
}

func TestParseHostPortTarget(t *testing.T) {
	cases := []struct {
		raw        string
		field, def int
		host       string
		port       int
		wantErr    bool
	}{
		{"example.com:8443", 443, 443, "example.com", 8443, false},
		{"example.com", 443, 443, "example.com", 443, false},
		{"example.com", 0, 443, "example.com", 443, false},
		{"https://example.com:8443/path?q=1", 443, 443, "example.com", 8443, false},
		{"https://example.com/path", 8443, 443, "example.com", 8443, false},
		{"[2001:db8::1]:8443", 443, 443, "2001:db8::1", 8443, false},
		{"[2001:db8::1]", 8443, 443, "2001:db8::1", 8443, false},
		{"2001:db8::1", 8443, 443, "2001:db8::1", 8443, false},
		{"::1", 0, 443, "::1", 443, false},
		{"0177.0.0.1:8443", 443, 443, "127.0.0.1", 8443, false},
		{"example.com:0443", 8443, 443, "example.com", 443, false},
		{"example.com:abc", 443, 443, "", 0, true},
		{"example.com:0", 443, 443, "", 0, true},
		{"example.com:65536", 443, 443, "", 0, true},
		{"example.com:", 443, 443, "", 0, true},
		{"user:pass@example.com:8443", 443, 443, "", 0, true},
		{"example.com", 0, 0, "", 0, true},
	}
	for _, tc := range cases {
		host, port, err := parseHostPortTarget(tc.raw, tc.field, tc.def)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%q: expected error, got %s:%d", tc.raw, host, port)
			}
			continue
		}
		if err != nil || host != tc.host || port != tc.port {
			t.Errorf("%q: got %s:%d err=%v want %s:%d", tc.raw, host, port, err, tc.host, tc.port)
		}
	}
}

func TestSslAndPort_EmbeddedPortWins(t *testing.T) {
	// unrestricted: SSRF dialer blocks loopback mock otherwise; target policy covered separately.
	t.Setenv("TARGET_POLICY", "unrestricted")
	cap := setupCaptureMock(t)

	rec := postJSON(t, SslHandler, `{"host":"1.1.1.1:8443","port":443}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("ssl code=%d body=%s", rec.Code, rec.Body.String())
	}
	opts := cap.last(t)["measurementOptions"].(map[string]any)
	if cap.last(t)["target"] != "1.1.1.1" || opts["port"] != float64(8443) {
		t.Fatalf("ssl payload wrong: %v", cap.last(t))
	}
	if !strings.Contains(rec.Body.String(), `"port":8443`) {
		t.Fatalf("ssl response port not effective port: %s", rec.Body.String())
	}

	rec = postJSON(t, PortHandler, `{"host":"1.1.1.1:8443","port":443}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("port code=%d body=%s", rec.Code, rec.Body.String())
	}
	opts = cap.last(t)["measurementOptions"].(map[string]any)
	if opts["port"] != float64(8443) || !strings.Contains(rec.Body.String(), `"port":8443`) {
		t.Fatalf("port payload/response wrong: %v %s", cap.last(t), rec.Body.String())
	}
}

func TestHomelabGuard_PrivateNeverToGlobalping(t *testing.T) {
	t.Setenv("TARGET_POLICY", "homelab")
	cap := setupCaptureMock(t)
	cases := []struct {
		h    http.HandlerFunc
		body string
	}{
		{PingHandler, `{"host":"192.168.1.1"}`},
		{TracerouteHandler, `{"host":"10.0.0.5"}`},
		{MtrHandler, `{"host":"nas.lan"}`},
		{SslHandler, `{"host":"fd00::1","port":443}`},
		{HttpHandler, `{"url":"https://192.168.1.1/admin?x=1"}`},
	}
	for _, tc := range cases {
		rec := postJSON(t, tc.h, tc.body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "private_blocked") {
			t.Fatalf("%s: code=%d body=%s", tc.body, rec.Code, rec.Body.String())
		}
	}
	if cap.count() != 0 {
		t.Fatalf("private targets reached upstream: %d", cap.count())
	}

	// Local port check still works in homelab (no upstream submission).
	rec := postJSON(t, PortHandler, `{"host":"192.168.1.1","port":443,"timeout":0.1}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("homelab local port code=%d body=%s", rec.Code, rec.Body.String())
	}
	if cap.count() != 0 {
		t.Fatal("local port check submitted upstream")
	}

	// Public target is not guard-rejected in homelab. It cannot reach the
	// loopback mock (SSRF dialer blocks it), so assert not-403 here and
	// cover the policy decision in engine.TestIsSafeRemoteTarget.
	rec = postJSON(t, PingHandler, `{"host":"1.1.1.1"}`)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("homelab public ping guard-rejected: %s", rec.Body.String())
	}
}

func TestUnrestricted_PrivatePingStillSubmitted(t *testing.T) {
	t.Setenv("TARGET_POLICY", "unrestricted")
	cap := setupCaptureMock(t)
	rec := postJSON(t, PingHandler, `{"host":"192.168.1.1"}`)
	if rec.Code != http.StatusOK || cap.count() != 1 {
		t.Fatalf("code=%d upstream=%d body=%s", rec.Code, cap.count(), rec.Body.String())
	}
}
