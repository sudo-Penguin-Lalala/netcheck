package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuthBurstBounded(t *testing.T) {
	t.Setenv("AUTH_TOKEN", "0123456789abcdef0123456789abcdef")
	t.Setenv("TRUSTED_PROXIES", "")
	h := TokenAuthWithConfig(NewTokenAuthConfig())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			req := httptest.NewRequest("GET", "/api/ping", nil)
			req.RemoteAddr = "203.0.113.9:1234"
			req.Header.Set("Authorization", "Bearer wrong-token-wrong-token")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			mu.Lock()
			codes[rec.Code]++
			mu.Unlock()
		})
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

func TestAuthStrikeJail_MinuteRolloverAndClockStep(t *testing.T) {
	origNow := authNow
	t.Cleanup(func() { authNow = origNow })

	cfg := NewTokenAuthConfig()
	ip := "198.51.100.42"
	baseMin := int64(30_000_000) // arbitrary UTC minute
	minM59 := baseMin*60 + 59
	minM1 := (baseMin + 1) * 60

	// 14 strikes in minute M, then 1 strike in M+1 (total 15 -> jailed boundary).
	for range 14 {
		if cfg.recordStrikeAndExceeds(ip, minM59) {
			t.Fatal("unexpected exceed within first 14 strikes")
		}
	}
	if cfg.recordStrikeAndExceeds(ip, minM1) {
		t.Fatal("15th strike across minute boundary must not exceed yet")
	}

	// Delayed/preempted goroutine from M:59 runs after bucket rolled to M+1.
	if !cfg.isJailed(ip, minM59) {
		t.Fatal("expected isJailed to stay fail-closed when nowMin < oldMin")
	}
	if !cfg.recordStrikeAndExceeds(ip, minM59) {
		t.Fatal("16th (stale M:59) strike must exceed and not wipe M+1 bucket")
	}

	// Clock stepped backward >= 2 minutes must still fail closed and stay jailed.
	if !cfg.isJailed(ip, (baseMin-5)*60) {
		t.Fatal("expected isJailed to stay fail-closed on NTP backward jump")
	}
	if !cfg.recordStrikeAndExceeds(ip, (baseMin-5)*60) {
		t.Fatal("strike during backward clock jump must remain over limit")
	}

	// Two full minutes later, bucket expires cleanly.
	if cfg.isJailed(ip, (baseMin+3)*60) {
		t.Fatal("expected strike jail to decay after two full minutes")
	}

	// Oversized bearer token (>4096 bytes) returns 401 and records a strike without panicking.
	t.Setenv("AUTH_TOKEN", "0123456789abcdef0123456789abcdef")
	t.Setenv("TRUSTED_PROXIES", "")
	nowSec := minM1
	authNow = func() time.Time { return time.Unix(nowSec, 0) }
	h := TokenAuthWithConfig(NewTokenAuthConfig())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	req.RemoteAddr = "203.0.113.55:1234"
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("x", maxAuthTokenLen+100))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("oversized bearer token got %d, want 401", rec.Code)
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
