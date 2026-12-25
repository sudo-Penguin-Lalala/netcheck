package middleware

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityHeaders(t *testing.T) {
	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	handler := SecurityHeaders(dummy)

	tests := []struct {
		path              string
		expectedCacheCtrl string
		checkCSP          bool
	}{
		{
			path:              "/api/ping",
			expectedCacheCtrl: "no-store, no-cache, must-revalidate",
			checkCSP:          true,
		},
		{
			path:              "/app.js",
			expectedCacheCtrl: "public, max-age=86400, stale-while-revalidate=3600",
			checkCSP:          true,
		},
		{
			path:              "/style.css",
			expectedCacheCtrl: "public, max-age=86400, stale-while-revalidate=3600",
			checkCSP:          true,
		},
		{
			path:              "/font.woff2",
			expectedCacheCtrl: "public, max-age=86400, stale-while-revalidate=3600",
			checkCSP:          true,
		},
		{
			path:              "/",
			expectedCacheCtrl: "no-cache, must-revalidate",
			checkCSP:          true,
		},
		{
			path:              "/index.html",
			expectedCacheCtrl: "no-cache, must-revalidate",
			checkCSP:          true,
		},
	}

	for _, tc := range tests {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("Path %s: Expected 200, got %d", tc.path, rec.Code)
		}

		if got := rec.Header().Get("Cache-Control"); got != tc.expectedCacheCtrl {
			t.Errorf("Path %s: Cache-Control got %q, want %q", tc.path, got, tc.expectedCacheCtrl)
		}

		if tc.checkCSP {
			if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
				t.Errorf("Path %s: Missing or invalid CSP: %q", tc.path, csp)
			}
			if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
				t.Errorf("Path %s: X-Content-Type-Options got %q, want nosniff", tc.path, nosniff)
			}
			if frame := rec.Header().Get("X-Frame-Options"); frame != "DENY" {
				t.Errorf("Path %s: X-Frame-Options got %q, want DENY", tc.path, frame)
			}
			if ref := rec.Header().Get("Referrer-Policy"); ref != "no-referrer" {
				t.Errorf("Path %s: Referrer-Policy got %q, want no-referrer", tc.path, ref)
			}
			if perm := rec.Header().Get("Permissions-Policy"); perm != PermissionsPolicy {
				t.Errorf("Path %s: Permissions-Policy got %q, want %q", tc.path, perm, PermissionsPolicy)
			}
		}
	}
}

func TestBodyLimit_UnderLimit(t *testing.T) {
	const limit = 1024
	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})

	handler := BodyLimit(limit)(dummy)

	payload := []byte(strings.Repeat("A", 500))
	req := httptest.NewRequest(http.MethodPost, "/api/test", bytes.NewReader(payload))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", rec.Code)
	}
	if rec.Body.String() != string(payload) {
		t.Errorf("Body mismatch under limit")
	}
}

func TestBodyLimit_ExceedsLimit(t *testing.T) {
	const limit = 1024
	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		if err != nil {
			if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
				http.Error(w, "payload_too_large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	handler := BodyLimit(limit)(dummy)

	payload := []byte(strings.Repeat("A", 2048))
	req := httptest.NewRequest(http.MethodPost, "/api/test", bytes.NewReader(payload))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Expected 413 Payload Too Large, got %d", rec.Code)
	}
}

func TestCORS_DisabledByDefault(t *testing.T) {
	t.Setenv("ALLOWED_ORIGINS", "")
	cfg := NewCORSConfig()
	if cfg != nil {
		t.Fatalf("Expected nil CORSConfig when ALLOWED_ORIGINS is unset")
	}

	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler := CORS(cfg, dummy)
	req := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req.Header.Set("Origin", "https://example.com")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("Expected no CORS header when disabled, got %q", got)
	}
}

func TestCORS_AllowAll(t *testing.T) {
	t.Setenv("ALLOWED_ORIGINS", "*")
	cfg := NewCORSConfig()
	if cfg == nil || !cfg.AllowAll {
		t.Fatalf("Expected AllowAll true when ALLOWED_ORIGINS=*")
	}

	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler := CORS(cfg, dummy)

	req := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req.Header.Set("Origin", "https://random-site.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("Expected '*', got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}

	optReq := httptest.NewRequest(http.MethodOptions, "/api/ping", nil)
	optReq.Header.Set("Origin", "https://random-site.com")
	optRec := httptest.NewRecorder()
	handler.ServeHTTP(optRec, optReq)

	if optRec.Code != http.StatusNoContent {
		t.Errorf("Expected 204 No Content for preflight, got %d", optRec.Code)
	}
	if optRec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("Expected '*' on preflight, got %q", optRec.Header().Get("Access-Control-Allow-Origin"))
	}
	if !strings.Contains(optRec.Header().Get("Access-Control-Allow-Methods"), "POST") {
		t.Errorf("Missing expected allow methods in preflight")
	}
}

func TestCORS_WhitelistedOrigins(t *testing.T) {
	t.Setenv("ALLOWED_ORIGINS", "https://app.example.com, https://test.io:8443, malformed-url")
	cfg := NewCORSConfig()
	if cfg == nil {
		t.Fatalf("Expected non-nil CORSConfig")
	}
	if cfg.AllowAll {
		t.Errorf("AllowAll should be false for specific whitelist")
	}

	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler := CORS(cfg, dummy)

	req1 := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req1.Header.Set("Origin", "https://app.example.com")
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)

	if rec1.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Errorf("Expected allow-origin for whitelisted origin, got %q", rec1.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec1.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("Expected Access-Control-Allow-Credentials: true")
	}
	if rec1.Header().Get("Vary") != "Origin" {
		t.Errorf("Expected Vary: Origin")
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req2.Header.Set("Origin", "https://test.io:8443")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if rec2.Header().Get("Access-Control-Allow-Origin") != "https://test.io:8443" {
		t.Errorf("Expected allow-origin for origin with port, got %q", rec2.Header().Get("Access-Control-Allow-Origin"))
	}

	req3 := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req3.Header.Set("Origin", "https://evil.attacker.com")
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)

	if rec3.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("Expected NO allow-origin for untrusted origin, got %q", rec3.Header().Get("Access-Control-Allow-Origin"))
	}

	optReq := httptest.NewRequest(http.MethodOptions, "/api/ping", nil)
	optReq.Header.Set("Origin", "https://app.example.com")
	optRec := httptest.NewRecorder()
	handler.ServeHTTP(optRec, optReq)

	if optRec.Code != http.StatusNoContent {
		t.Errorf("Expected 204 for allowed preflight, got %d", optRec.Code)
	}

	optReqBad := httptest.NewRequest(http.MethodOptions, "/api/ping", nil)
	optReqBad.Header.Set("Origin", "https://evil.com")
	optRecBad := httptest.NewRecorder()
	handler.ServeHTTP(optRecBad, optReqBad)

	if optRecBad.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("Disallowed preflight should not set CORS header")
	}
}

func TestTokenAuth(t *testing.T) {
	t.Setenv("AUTH_TOKEN", "super-secret-production-token-12345")

	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	handler := TokenAuth(dummy)

	req1 := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401 for missing header, got %d", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
	req2.Header.Set("Authorization", "Bearer wrong-token")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401 for wrong token, got %d", rec2.Code)
	}

	req3 := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
	req3.Header.Set("Authorization", "Bearer super-secret-production-token-12345")
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Errorf("Expected 200 for valid token, got %d", rec3.Code)
	}

	req4 := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
	req4.Header.Set("Authorization", "bearer super-secret-production-token-12345")
	rec4 := httptest.NewRecorder()
	handler.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusOK {
		t.Errorf("Expected 200 for lowercase bearer token, got %d", rec4.Code)
	}

	req5 := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	rec5 := httptest.NewRecorder()
	handler.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK {
		t.Errorf("Expected 200 for healthz bypass, got %d", rec5.Code)
	}
}

func TestTokenAuth_JailBlocksAttemptsUntilWindowDecays(t *testing.T) {
	t.Setenv("AUTH_TOKEN", "valid-admin-secret-token")

	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	handler := TokenAuth(dummy)

	// Below the strike threshold, a valid bearer token still succeeds.
	partialIP := "198.51.100.49:54321"
	for i := range 14 {
		req := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
		req.RemoteAddr = partialIP
		req.Header.Set("Authorization", "Bearer invalid-attempt")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("Strike %d: expected 401, got %d", i+1, rec.Code)
		}
	}
	reqValidBeforeJail := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
	reqValidBeforeJail.RemoteAddr = partialIP
	reqValidBeforeJail.Header.Set("Authorization", "Bearer valid-admin-secret-token")
	recValidBeforeJail := httptest.NewRecorder()
	handler.ServeHTTP(recValidBeforeJail, reqValidBeforeJail)
	if recValidBeforeJail.Code != http.StatusOK {
		t.Fatalf("Expected 200 below jail threshold, got %d: %s", recValidBeforeJail.Code, recValidBeforeJail.Body.String())
	}

	// Exhaust 15 strikes on a fresh IP to jail it.
	attackerIP := "198.51.100.50:54321"
	for i := range 15 {
		req := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
		req.RemoteAddr = attackerIP
		req.Header.Set("Authorization", "Bearer invalid-attempt")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("Strike %d: expected 401, got %d", i+1, rec.Code)
		}
	}

	// 16th invalid request MUST be jailed (HTTP 429).
	reqJailed := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
	reqJailed.RemoteAddr = attackerIP
	reqJailed.Header.Set("Authorization", "Bearer invalid-attempt")
	recJailed := httptest.NewRecorder()
	handler.ServeHTTP(recJailed, reqJailed)
	if recJailed.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected 429 for jailed client on 16th attempt, got %d", recJailed.Code)
	}
	if recJailed.Header().Get("Retry-After") != "60" {
		t.Errorf("Expected Retry-After: 60, got %q", recJailed.Header().Get("Retry-After"))
	}

	// Once jailed, even a valid token from the jailed IP MUST be blocked (429)
	// until the sliding window decays, preventing brute-force guessing via 200 vs 429.
	reqGuess := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
	reqGuess.RemoteAddr = attackerIP
	reqGuess.Header.Set("Authorization", "Bearer valid-admin-secret-token")
	recGuess := httptest.NewRecorder()
	handler.ServeHTTP(recGuess, reqGuess)
	if recGuess.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected 429 for jailed IP even with valid token, got %d: %s", recGuess.Code, recGuess.Body.String())
	}
}

func TestTokenAuth_MissingHeaderIncursStrikeAndJails(t *testing.T) {
	t.Setenv("AUTH_TOKEN", "valid-admin-secret-token")

	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	handler := TokenAuth(dummy)
	clientIP := "198.51.100.77:12345"

	// 15 missing header requests
	for i := range 15 {
		req := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
		req.RemoteAddr = clientIP
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("Attempt %d: expected 401, got %d", i+1, rec.Code)
		}
	}

	// 16th request must be jailed
	req16 := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
	req16.RemoteAddr = clientIP
	rec16 := httptest.NewRecorder()
	handler.ServeHTTP(rec16, req16)
	if rec16.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected 429 for missing header flood on 16th request, got %d", rec16.Code)
	}
}

func TestTokenAuth_Maphash16384Buckets(t *testing.T) {
	if authStrikeBuckets != 16384 {
		t.Fatalf("Expected authStrikeBuckets == 16384, got %d", authStrikeBuckets)
	}
	cfg := NewTokenAuthConfig()
	slot1 := cfg.slot("1.1.1.1")
	slot2 := cfg.slot("2.2.2.2")
	if slot1 >= 16384 || slot2 >= 16384 {
		t.Errorf("Slot out of range: %d, %d", slot1, slot2)
	}
}

func TestAuthConfigEnabled(t *testing.T) {
	t.Setenv("AUTH_TOKEN", "")
	if NewTokenAuthConfig().Enabled {
		t.Fatal("expected Enabled false when AUTH_TOKEN is empty")
	}

	t.Setenv("AUTH_TOKEN", "   ")
	if NewTokenAuthConfig().Enabled {
		t.Fatal("expected Enabled false when AUTH_TOKEN is whitespace")
	}

	t.Setenv("AUTH_TOKEN", "secret1234567890")
	if !NewTokenAuthConfig().Enabled {
		t.Fatal("expected Enabled true when AUTH_TOKEN is non-empty")
	}
}

func TestSecurityHeaders_CacheHeaderWriter(t *testing.T) {
	notFound := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	rec404 := httptest.NewRecorder()
	notFound.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/missing.js", nil))
	if rec404.Code != http.StatusNotFound || rec404.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("404 static: got %d Cache-Control=%q, want 404 no-store", rec404.Code, rec404.Header().Get("Cache-Control"))
	}

	okImmutable := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.WriteHeader(http.StatusOK)
	}))
	recImm := httptest.NewRecorder()
	okImmutable.ServeHTTP(recImm, httptest.NewRequest(http.MethodGet, "/assets/abc/app.js", nil))
	if got := recImm.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("immutable header overwritten: %q", got)
	}

	redir := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/app.js", http.StatusMovedPermanently)
	}))
	rec301 := httptest.NewRecorder()
	redir.ServeHTTP(rec301, httptest.NewRequest(http.MethodGet, "//app.js", nil))
	if got := rec301.Header().Get("Cache-Control"); got != "" {
		t.Fatalf("301 static should not set Cache-Control, got %q", got)
	}
}
