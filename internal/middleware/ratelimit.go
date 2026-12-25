package middleware

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"golang.org/x/time/rate"
)

type rateLimitConfig struct {
	rpm     int
	burst   int
	enabled bool
}

var (
	clientLimiters         = expirable.NewLRU[string, *rate.Limiter](10000, nil, 10*time.Minute)
	limiterMu              sync.Mutex
	currentRateLimitConfig atomic.Pointer[rateLimitConfig]
)

func init() {
	ReloadRateLimitConfig()
}

// ReloadRateLimitConfig reads RATE_LIMIT_RPM and RATE_LIMIT_BURST environment variables
// and updates the cached package configuration.
func ReloadRateLimitConfig() {
	rpmStr := strings.TrimSpace(os.Getenv("RATE_LIMIT_RPM"))
	burstStr := strings.TrimSpace(os.Getenv("RATE_LIMIT_BURST"))

	// Default: 60 req/min (1 req/sec), burst of 20
	rpm := 60
	burst := 20
	enabled := true

	if rpmStr == "0" || strings.EqualFold(rpmStr, "off") || strings.EqualFold(rpmStr, "false") ||
		strings.EqualFold(rpmStr, "none") || strings.EqualFold(rpmStr, "disabled") || rpmStr == "-1" {
		currentRateLimitConfig.Store(&rateLimitConfig{rpm: 0, burst: 0, enabled: false})
		return
	}

	if rpmStr != "" {
		if v, err := strconv.Atoi(rpmStr); err == nil && v > 0 {
			rpm = v
			if rpm > 600000 {
				log.Printf("[WARN] RATE_LIMIT_RPM=%d clamped to 600000", rpm)
				rpm = 600000
			}
		} else {
			log.Printf("[WARN] RATE_LIMIT_RPM=%q invalid, using default %d", rpmStr, rpm)
		}
	}
	if burstStr != "" {
		if v, err := strconv.Atoi(burstStr); err == nil && v > 0 {
			burst = v
			if burst > 10000 {
				log.Printf("[WARN] RATE_LIMIT_BURST=%d clamped to 10000", burst)
				burst = 10000
			}
		} else {
			log.Printf("[WARN] RATE_LIMIT_BURST=%q invalid, using default %d", burstStr, burst)
		}
	}
	currentRateLimitConfig.Store(&rateLimitConfig{rpm: rpm, burst: burst, enabled: enabled})
}

func ResetRateLimitersForTest() {
	limiterMu.Lock()
	defer limiterMu.Unlock()
	clientLimiters.Purge()
	ReloadRateLimitConfig()
}

func syncLimiterConfig(lim *rate.Limiter, wantLimit rate.Limit, burst int) {
	if lim.Limit() != wantLimit {
		lim.SetLimit(wantLimit)
	}
	if lim.Burst() != burst {
		lim.SetBurst(burst)
	}
}

func getOrCreateClientLimiter(ip string, interval time.Duration, burst int) *rate.Limiter {
	wantLimit := rate.Every(interval)
	if lim, ok := clientLimiters.Get(ip); ok {
		syncLimiterConfig(lim, wantLimit, burst)
		return lim
	}

	limiterMu.Lock()
	defer limiterMu.Unlock()

	if lim, ok := clientLimiters.Get(ip); ok {
		syncLimiterConfig(lim, wantLimit, burst)
		return lim
	}

	lim := rate.NewLimiter(wantLimit, burst)
	clientLimiters.Add(ip, lim)
	return lim
}

func getRateLimitConfig() (rpm int, burst int, enabled bool) {
	cfg := currentRateLimitConfig.Load()
	if cfg == nil {
		ReloadRateLimitConfig()
		cfg = currentRateLimitConfig.Load()
	}
	return cfg.rpm, cfg.burst, cfg.enabled
}

// RateLimit enforces token-bucket rate limiting per client IP on /api/* endpoints.
func RateLimit(next http.Handler) http.Handler {
	ReloadRateLimitConfig()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanPath := canonicalRequestPath(r)
		if cleanPath == "/healthz" || cleanPath == "/api/healthz" || !strings.HasPrefix(cleanPath, "/api/") {
			next.ServeHTTP(w, r)
			return
		}

		rpm, burst, enabled := getRateLimitConfig()
		if !enabled || rpm <= 0 {
			next.ServeHTTP(w, r)
			return
		}

		ip := bucketKeyForIP(ExtractClientIP(r))
		interval := time.Minute / time.Duration(rpm)
		lim := getOrCreateClientLimiter(ip, interval, burst)

		if !lim.Allow() {
			retryAfter := max(1, int(math.Ceil(interval.Seconds())))
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":   "rate_limited",
				"message": fmt.Sprintf("Rate Limit Exceeded (HTTP 429): Quota %d/minute exceeded. Back off before retrying.", rpm),
			})
			return
		}

		next.ServeHTTP(w, r)
	})
}

// RateLimitSummary reports effective config for the startup summary.
func RateLimitSummary() (int, int, bool) { return getRateLimitConfig() }
