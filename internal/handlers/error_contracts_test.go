package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func setupResultMock(t *testing.T, result map[string]any) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "x"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":  "finished",
			"results": []map[string]any{{"result": result}},
		})
	}))
	t.Setenv("GLOBALPING_API", srv.URL)
	t.Setenv("TARGET_POLICY", "unrestricted")
	t.Cleanup(srv.Close)
}

func TestMethodNotAllowedCode(t *testing.T) {
	rec := httptest.NewRecorder()
	PingHandler(rec, httptest.NewRequest(http.MethodGet, "/api/ping", nil))
	if rec.Code != 405 || !strings.Contains(rec.Body.String(), `"method_not_allowed"`) {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
}

func TestPingEmptyUpstream502(t *testing.T) {
	setupResultMock(t, map[string]any{"stats": map[string]any{}, "rawOutput": ""})
	rec := postJSON(t, PingHandler, `{"host":"8.8.8.8"}`)
	if rec.Code != 502 {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
}

func TestHttpGarbageStatus502(t *testing.T) {
	setupResultMock(t, map[string]any{"statusCode": "x", "timings": map[string]any{"total": 1}})
	rec := postJSON(t, HttpHandler, `{"url":"https://8.8.8.8/"}`)
	if rec.Code != 502 {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
}

func TestSslRawNotEchoed(t *testing.T) {
	setupResultMock(t, map[string]any{"rawOutput": "SECRET-BANNER internal-host"})
	rec := postJSON(t, SslHandler, `{"host":"8.8.8.8","port":443}`)
	if rec.Code != 502 || strings.Contains(rec.Body.String(), "SECRET-BANNER") {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
}

func TestTrailingDotAndZone(t *testing.T) {
	if host, _, err := parseHostPortTarget("example.com.:8443", 443, 443); err != nil || host != "example.com" {
		t.Fatalf("trailing dot: %q %v", host, err)
	}
	if _, _, err := parseHostPortTarget("[2606:4700:4700::1111%eth0]:443", 443, 443); err == nil {
		t.Fatal("zone must reject")
	}
	if _, err := checkRemoteTargetSecurity(t.Context(), "2606:4700:4700::1111%eth0"); err == nil {
		t.Fatal("remote zone must reject")
	}
	if !isValidHostname("example.com.") || isValidHostname("example.com..") {
		t.Fatal("one trailing dot only")
	}
}

func TestSanitizeLogMessage(t *testing.T) {
	got := sanitizeLogMessage("failed https://x.test/p?token=secret&y=1 done")
	if strings.Contains(got, "secret") || !strings.Contains(got, "?***") {
		t.Fatalf("got %q", got)
	}
	multi := sanitizeLogMessage("a https://x.test/p?token=s1&y=1 b https://user:pw@y.test/q?key=s2#frag=s3 c")
	for _, secret := range []string{"s1", "s2", "s3", "pw", "user:"} {
		if strings.Contains(multi, secret) {
			t.Fatalf("multi-URL secret %q leaked: %q", secret, multi)
		}
	}
	if got := classifyPort([]byte(`{"results":[{"result":{"timings":{"tcp":"x"}}}]}`)); got != "unknown" {
		t.Fatalf("garbage tcp = %q, want unknown", got)
	}
}
