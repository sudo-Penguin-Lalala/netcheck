package middleware

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestAuthBurstBounded(t *testing.T) {
	t.Setenv("AUTH_TOKEN", "0123456789abcdef0123456789abcdef")
	t.Setenv("TRUSTED_PROXIES", "")
	h := TokenAuthWithConfig(NewTokenAuthConfig())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", "/api/ping", nil)
			req.RemoteAddr = "203.0.113.9:1234"
			req.Header.Set("Authorization", "Bearer wrong-token-wrong-token")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			mu.Lock()
			codes[rec.Code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[401] > maxAuthStrikesRPM || codes[429] == 0 {
		t.Fatalf("burst not bounded: %v", codes)
	}
	// Once jailed, even a valid token from the jailed IP is rejected with 429 until the window decays.
	req := httptest.NewRequest("GET", "/api/ping", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("Authorization", "Bearer 0123456789abcdef0123456789abcdef")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("jailed IP with valid token got %d, want 429", rec.Code)
	}
}

func TestTrustedSummary(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1,bogus-entry,10.0.0.0/8")
	n, wild := TrustedProxiesSummary()
	if n != 2 || wild {
		t.Fatalf("n=%d wild=%v", n, wild)
	}
	t.Setenv("TRUSTED_PROXIES", "*")
	if _, wild := TrustedProxiesSummary(); !wild {
		t.Fatal("wildcard not reported")
	}
}

func TestRateLimitInvalidClamp(t *testing.T) {
	t.Setenv("RATE_LIMIT_RPM", "999999999")
	t.Setenv("RATE_LIMIT_BURST", "bogus")
	ReloadRateLimitConfig()
	rpm, burst, enabled := RateLimitSummary()
	if rpm != 600000 || burst != 20 || !enabled {
		t.Fatalf("rpm=%d burst=%d enabled=%v", rpm, burst, enabled)
	}
	t.Setenv("RATE_LIMIT_BURST", "999999999")
	ReloadRateLimitConfig()
	if _, burst, _ := RateLimitSummary(); burst != 10000 {
		t.Fatalf("burst clamp = %d, want 10000", burst)
	}
	t.Setenv("RATE_LIMIT_RPM", "60")
	t.Setenv("RATE_LIMIT_BURST", "20")
	ReloadRateLimitConfig()
}
