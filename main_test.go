package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sudo-Penguin-Lalala/netcheck/internal/engine"
	"github.com/sudo-Penguin-Lalala/netcheck/internal/middleware"
)

func getTestHandler(t *testing.T) http.Handler {
	t.Helper()
	subFS, err := fs.Sub(frontendFS, "frontend")
	if err != nil {
		t.Fatalf("failed to sub frontendFS: %v", err)
	}

	handler, err := setupHandler(subFS)
	if err != nil {
		t.Fatalf("setupHandler failed: %v", err)
	}
	return handler
}

func TestEndToEnd_StaticAssetsAndSecurityHeaders(t *testing.T) {
	handler := getTestHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET / expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Errorf("Expected text/html content-type for /, got %q", rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("Missing CSP header on static response")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("Expected X-Frame-Options: DENY, got %q", rec.Header().Get("X-Frame-Options"))
	}

	reqCSS := httptest.NewRequest(http.MethodGet, "/style.css", nil)
	recCSS := httptest.NewRecorder()
	handler.ServeHTTP(recCSS, reqCSS)

	if recCSS.Code != http.StatusOK {
		t.Fatalf("GET /style.css expected 200, got %d", recCSS.Code)
	}
	if !strings.Contains(recCSS.Header().Get("Cache-Control"), "public, max-age=86400") {
		t.Errorf("Expected public caching header on CSS, got %q", recCSS.Header().Get("Cache-Control"))
	}

	reqDirSlash := httptest.NewRequest(http.MethodGet, "/src/", nil)
	recDirSlash := httptest.NewRecorder()
	handler.ServeHTTP(recDirSlash, reqDirSlash)
	if recDirSlash.Code != http.StatusNotFound {
		t.Errorf("GET /src/ expected 404, got %d", recDirSlash.Code)
	}

	reqDirNoSlash := httptest.NewRequest(http.MethodGet, "/src", nil)
	recDirNoSlash := httptest.NewRecorder()
	handler.ServeHTTP(recDirNoSlash, reqDirNoSlash)
	if recDirNoSlash.Code != http.StatusNotFound {
		t.Errorf("GET /src expected 404, got %d", recDirNoSlash.Code)
	}
}

func TestEndToEnd_PathTraversalDefense(t *testing.T) {
	handler := getTestHandler(t)

	traversalPayloads := []string{
		"/%2e%2e%2fetc/passwd",
		"/../../etc/passwd",
		"/api/../.env",
		"/../internal/engine/ssrf.go",
		"/%2e%2e/%2e%2e/etc/shadow",
		"/..%2f..%2f..%2fetc%2fpasswd",
	}

	for _, path := range traversalPayloads {
		t.Run("Traversal_"+path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code == http.StatusOK {
				t.Fatalf("expected non-200 status for traversal path %q, got 200: %s", path, rec.Body.String())
			}
		})
	}
}

func TestEndToEnd_HealthCheck_BypassesAuthAndRateLimit(t *testing.T) {
	t.Setenv("AUTH_TOKEN", "test-secret-token")
	t.Setenv("RATE_LIMIT_BURST", "1")
	t.Setenv("RATE_LIMIT_RPM", "1")

	handler := getTestHandler(t)

	for i := range 5 {
		req := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("Health check request %d: Expected 200, got %d", i+1, rec.Code)
		}

		var data healthzResponse
		if err := json.NewDecoder(rec.Body).Decode(&data); err != nil {
			t.Fatalf("Failed to parse healthz response JSON: %v", err)
		}
		if data.Status != "ok" || data.Version != engine.Version || !data.AuthRequired {
			t.Errorf("Unexpected healthz data: %+v", data)
		}
	}
}

func TestEndToEnd_AuthProtectionPipeline(t *testing.T) {
	const secret = "correct-horse-battery-staple"
	t.Setenv("AUTH_TOKEN", secret)

	handler := getTestHandler(t)

	reqUnauth := httptest.NewRequest(http.MethodGet, "/api/headers", nil)
	recUnauth := httptest.NewRecorder()
	handler.ServeHTTP(recUnauth, reqUnauth)

	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401 Unauthorized without token, got %d", recUnauth.Code)
	}

	reqBad := httptest.NewRequest(http.MethodGet, "/api/headers", nil)
	reqBad.Header.Set("Authorization", "Bearer wrong-token")
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)

	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("Expected 401 with wrong token, got %d", recBad.Code)
	}

	reqAuth := httptest.NewRequest(http.MethodGet, "/api/headers", nil)
	reqAuth.Header.Set("Authorization", "Bearer "+secret)
	recAuth := httptest.NewRecorder()
	handler.ServeHTTP(recAuth, reqAuth)

	if recAuth.Code != http.StatusOK {
		t.Fatalf("Expected 200 with valid token, got %d", recAuth.Code)
	}
}

func TestEndToEnd_BodyLimitEnforcement(t *testing.T) {
	handler := getTestHandler(t)

	oversizedBody := []byte(`{"host":"` + strings.Repeat("a", (64<<10)+1024) + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/ping", bytes.NewReader(oversizedBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Expected 413 Payload Too Large on >64KB body, got %d", rec.Code)
	}

	var errResp map[string]string
	_ = json.NewDecoder(rec.Body).Decode(&errResp)
	if errResp["error"] != "payload_too_large" {
		t.Errorf("Expected error code 'payload_too_large', got %q", errResp["error"])
	}
}

func TestEndToEnd_RateLimitEnforcement(t *testing.T) {
	middleware.ResetRateLimitersForTest()
	t.Setenv("RATE_LIMIT_BURST", "2")
	t.Setenv("RATE_LIMIT_RPM", "10")

	handler := getTestHandler(t)

	clientIP := "198.51.100.77:4321"

	for i := range 2 {
		req := httptest.NewRequest(http.MethodGet, "/api/headers", nil)
		req.RemoteAddr = clientIP
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("Request %d: Expected 200, got %d", i+1, rec.Code)
		}
	}

	reqOver := httptest.NewRequest(http.MethodGet, "/api/headers", nil)
	reqOver.RemoteAddr = clientIP
	recOver := httptest.NewRecorder()
	handler.ServeHTTP(recOver, reqOver)

	if recOver.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected 429 Too Many Requests on burst exhaustion, got %d", recOver.Code)
	}
	if recOver.Header().Get("Retry-After") != "6" {
		t.Errorf("Expected Retry-After: 6 header on 429 response, got %q", recOver.Header().Get("Retry-After"))
	}
}

func TestCheckHealth_CLI(t *testing.T) {
	handler := getTestHandler(t)
	server := httptest.NewServer(handler)
	defer server.Close()

	parts := strings.Split(server.Listener.Addr().String(), ":")
	port := parts[len(parts)-1]

	if err := checkHealth(port); err != nil {
		t.Fatalf("checkHealth expected success, got error: %v", err)
	}

	if err := checkHealth("59999"); err == nil {
		t.Errorf("checkHealth on inactive port expected failure, got nil")
	}
}

func TestGracefulShutdown_DrainInFlight(t *testing.T) {
	inFlightStarted := make(chan struct{})
	inFlightDone := make(chan struct{})

	mux := http.NewServeMux()
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		close(inFlightStarted)
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("drained"))
		close(inFlightDone)
	})

	server := &http.Server{
		Handler: mux,
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to listen: %v", err)
	}

	go func() {
		_ = server.Serve(listener)
	}()

	reqDone := make(chan int, 1)
	go func() {
		resp, err := http.Get("http://" + listener.Addr().String() + "/slow")
		if err != nil {
			reqDone <- -1
			return
		}
		defer resp.Body.Close()
		reqDone <- resp.StatusCode
	}()

	<-inFlightStarted

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer shutdownCancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Server.Shutdown failed: %v", err)
	}

	select {
	case code := <-reqDone:
		if code != http.StatusOK {
			t.Errorf("Expected in-flight request to finish with 200, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("In-flight request timed out during graceful shutdown")
	}

	<-inFlightDone
}

func TestParseShutdownTimeout(t *testing.T) {
	tests := []struct {
		input string
		want  time.Duration
	}{
		{"", 15 * time.Second},
		{"0s", 15 * time.Second},
		{"-5s", 15 * time.Second},
		{"not-a-duration", 15 * time.Second},
		{"30s", 30 * time.Second},
		{"500ms", 500 * time.Millisecond},
	}
	for _, tc := range tests {
		if got := parseShutdownTimeout(tc.input); got != tc.want {
			t.Errorf("parseShutdownTimeout(%q) = %v, want %v", tc.input, got, tc.want)
		}
	}
}

func TestEndToEnd_EscapedPathAuthAndCacheBypassBlocked(t *testing.T) {
	t.Setenv("AUTH_TOKEN", "test-secret-token")
	handler := getTestHandler(t)

	for _, target := range []string{
		"/api/ip-lookup/..%2f..%2fx.js?ip=8.8.8.8",
		"/%61pi/ip-lookup?ip=8.8.8.8",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = "198.51.100.55:12345"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401 Unauthorized, got %d", target, rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store, no-cache, must-revalidate" {
			t.Fatalf("%s: expected no-store Cache-Control, got %q", target, got)
		}
	}
}

func TestValidPortDigitsOnly(t *testing.T) {
	for _, ok := range []string{"1", "7070", "65535"} {
		if !validPort(ok) {
			t.Fatalf("validPort(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "0", "65536", "+7070", " 7070", "7070 ", "-1", "70a70"} {
		if validPort(bad) {
			t.Fatalf("validPort(%q) = true", bad)
		}
	}
}

func TestWarnIfAuthUnset(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	for _, token := range []string{"", "   "} {
		buf.Reset()
		t.Setenv("AUTH_TOKEN", token)
		warnIfAuthUnset(strings.TrimSpace(token) != "")
		want := "[WARN] AUTH_TOKEN unset: anyone who can reach this instance can run probes. Set AUTH_TOKEN if exposed."
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("token %q: log=%q, want %q", token, buf.String(), want)
		}
	}

	buf.Reset()
	warnIfAuthUnset(true)
	if buf.Len() != 0 {
		t.Fatalf("auth enabled warned: %s", buf.String())
	}
}
