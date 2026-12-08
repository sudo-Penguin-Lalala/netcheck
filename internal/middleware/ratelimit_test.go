package middleware

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRateLimit_AllowsUnderBurst(t *testing.T) {
	ResetRateLimitersForTest()
	t.Setenv("RATE_LIMIT_BURST", "5")
	t.Setenv("RATE_LIMIT_RPM", "10")

	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	handler := RateLimit(dummy)

	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/ping", nil)
		req.RemoteAddr = "198.51.100.10:12345"
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("Request %d: Expected 200, got %d", i+1, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/ping", nil)
	req.RemoteAddr = "198.51.100.10:12345"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("Expected 429 Too Many Requests on 6th burst request, got %d", rec.Code)
	}

	if rec.Header().Get("Retry-After") != "60" {
		t.Errorf("Expected Retry-After header '60', got %q", rec.Header().Get("Retry-After"))
	}
}

func TestRateLimit_Disabled_NoLimit(t *testing.T) {
	t.Setenv("RATE_LIMIT_RPM", "0")

	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	handler := RateLimit(dummy)

	for i := 0; i < 50; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/ping", nil)
		req.RemoteAddr = "198.51.100.99:12345"
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("Request %d: Expected 200 with rate limiting disabled, got %d", i+1, rec.Code)
		}
	}
}

func TestRateLimit_BypassesStaticAndHealth(t *testing.T) {
	t.Setenv("RATE_LIMIT_BURST", "2")
	t.Setenv("RATE_LIMIT_RPM", "60")
	ResetRateLimitersForTest()

	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	handler := RateLimit(dummy)
	const remoteAddr = "198.51.100.20:12345"

	for _, path := range []string{"/healthz", "/api/healthz", "/style.css"} {
		for i := 0; i < 10; i++ {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.RemoteAddr = remoteAddr
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("%s request %d: Expected 200, got %d", path, i+1, rec.Code)
			}
		}
	}

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("/api/dns request %d: Expected 200 within burst, got %d", i+1, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/dns", nil)
	req.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("/api/dns request 3: Expected 429 after burst=2, got %d", rec.Code)
	}
}

func TestRateLimit_IPv6PrefixMasking_And_Exhaustion(t *testing.T) {
	t.Setenv("RATE_LIMIT_RPM", "60")
	t.Setenv("RATE_LIMIT_BURST", "3")
	ResetRateLimitersForTest()

	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := RateLimit(dummy)

	// Rotating host bits within same /64 must hit the same rate-limit bucket
	for i := 1; i <= 4; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/ping", nil)
		req.RemoteAddr = fmt.Sprintf("[2001:db8:1234:5678::%x]:5000", i)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if i <= 3 && rec.Code != http.StatusOK {
			t.Fatalf("req %d expected 200, got %d", i, rec.Code)
		}
		if i == 4 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("req 4 expected 429 due to /64 IPv6 masking, got %d", rec.Code)
		}
	}
}

func TestRateLimit_MalformedEnvFallback(t *testing.T) {
	t.Setenv("RATE_LIMIT_RPM", "invalid-number")
	t.Setenv("RATE_LIMIT_BURST", "not-an-int")

	dummy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler := RateLimit(dummy)

	req := httptest.NewRequest(http.MethodPost, "/api/ping", nil)
	req.RemoteAddr = "192.0.2.50:5000"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("Expected 200 with fallback defaults on malformed env, got %d", rec.Code)
	}
}
