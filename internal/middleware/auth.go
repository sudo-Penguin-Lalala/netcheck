package middleware

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"hash/maphash"
	"log"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

const (
	authStrikeBuckets = 16384
	maxAuthStrikesRPM = 15
)

type TokenAuthConfig struct {
	Enabled      bool
	ExpectedHash [32]byte
	seed         maphash.Seed
	strikes      [authStrikeBuckets]atomic.Uint64
}

func NewTokenAuthConfig() *TokenAuthConfig {
	seed := maphash.MakeSeed()
	token := strings.TrimSpace(os.Getenv("AUTH_TOKEN"))
	if token == "" {
		return &TokenAuthConfig{
			Enabled: false,
			seed:    seed,
		}
	}
	if len(token) < 16 {
		log.Println("SECURITY WARNING: AUTH_TOKEN is shorter than 16 characters. Use a strong random token (>= 32 chars) in production.")
	}
	return &TokenAuthConfig{
		Enabled:      true,
		ExpectedHash: sha256.Sum256([]byte(token)),
		seed:         seed,
	}
}

// slot maps an IP string (masked to /64 for IPv6) to a strike bucket using seeded maphash.
func (c *TokenAuthConfig) slot(ip string) uint32 {
	return uint32(maphash.String(c.seed, bucketKeyForIP(ip))) & (authStrikeBuckets - 1)
}

var authNow = time.Now

const maxAuthTokenLen = 4096

func satInc16(v uint16) uint16 {
	if v < 0xFFFF {
		return v + 1
	}
	return v
}

// recordStrikeAndExceeds atomically records a failure and reports whether the
// weighted strike count now exceeds the limit. Recording first (inside the
// CAS) bounds parallel guessing: only the first maxAuthStrikesRPM failures
// per window get 401, the rest get 429, with no check-then-record race.
func (c *TokenAuthConfig) recordStrikeAndExceeds(ip string, nowSec int64) bool {
	nowMin := uint32(nowSec / 60)
	secInMin := max(nowSec%60, 0)
	effMin, newPrev, newCurr := c.recordStrike(ip, nowMin)
	if effMin > nowMin {
		// Preempted goroutine from minute M finished after bucket rolled to M+1 (or clock stepped back);
		// evaluate against the start of effMin (prevWeight = 1.0) so prior strikes are never diluted.
		secInMin = 0
	}
	prevWeight := float64(60-secInMin) / 60.0
	return float64(newPrev)*prevWeight+float64(newCurr) > float64(maxAuthStrikesRPM)
}

func (c *TokenAuthConfig) isJailed(ip string, nowSec int64) bool {
	nowMin := uint32(nowSec / 60)
	secInMin := max(nowSec%60, 0)

	old := c.strikes[c.slot(ip)].Load()
	oldMin := uint32(old >> 32)
	oldPrev := uint16(old >> 16)
	oldCurr := uint16(old)

	var effPrev, effCurr float64
	switch {
	case oldMin == nowMin:
		effPrev = float64(oldPrev)
		effCurr = float64(oldCurr)
	case oldMin+1 == nowMin:
		effPrev = float64(oldCurr)
		effCurr = 0
	case oldMin > nowMin:
		effPrev = float64(oldPrev)
		effCurr = float64(oldCurr)
		secInMin = 0
	default:
		return false
	}

	prevWeight := float64(60-secInMin) / 60.0
	return effPrev*prevWeight+effCurr >= float64(maxAuthStrikesRPM)
}

func (c *TokenAuthConfig) recordStrike(ip string, nowMin uint32) (uint32, uint16, uint16) {
	slot := &c.strikes[c.slot(ip)]
	for {
		old := slot.Load()
		oldMin := uint32(old >> 32)
		oldPrev := uint16(old >> 16)
		oldCurr := uint16(old)

		var effMin uint32
		var newPrev, newCurr uint16
		switch {
		case oldMin == nowMin:
			effMin = oldMin
			newPrev = oldPrev
			newCurr = satInc16(oldCurr)
		case oldMin+1 == nowMin:
			effMin = nowMin
			newPrev = oldCurr
			newCurr = 1
		case nowMin+1 == oldMin:
			effMin = oldMin
			newPrev = satInc16(oldPrev)
			newCurr = oldCurr
		case oldMin > nowMin+1:
			effMin = oldMin
			newPrev = oldPrev
			newCurr = satInc16(oldCurr)
		default:
			effMin = nowMin
			newPrev = 0
			newCurr = 1
		}

		next := (uint64(effMin) << 32) | (uint64(newPrev) << 16) | uint64(newCurr)
		if slot.CompareAndSwap(old, next) {
			return effMin, newPrev, newCurr
		}
	}
}

func TokenAuthWithConfig(cfg *TokenAuthConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cleanPath := canonicalRequestPath(r)
			if !cfg.Enabled || cleanPath == "/healthz" || cleanPath == "/api/healthz" || !strings.HasPrefix(cleanPath, "/api/") {
				next.ServeHTTP(w, r)
				return
			}

			clientIP := bucketKeyForIP(ExtractClientIP(r))
			nowSec := authNow().Unix()
			if cfg.isJailed(clientIP, nowSec) {
				writeAuthRateLimited(w)
				return
			}

			authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
			validBearer := false
			var provided string
			if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "bearer ") {
				provided = strings.TrimSpace(authHeader[7:])
				if provided != "" {
					validBearer = true
				}
			}

			if validBearer && len(provided) <= maxAuthTokenLen {
				hProvided := sha256.Sum256([]byte(provided))
				if subtle.ConstantTimeCompare(hProvided[:], cfg.ExpectedHash[:]) == 1 {
					next.ServeHTTP(w, r)
					return
				}
			}

			if cfg.recordStrikeAndExceeds(clientIP, nowSec) {
				writeAuthRateLimited(w)
				return
			}

			if !validBearer {
				writeUnauthorized(w, "Missing or invalid Authorization header")
			} else {
				writeUnauthorized(w, "Invalid token")
			}
		})
	}
}

func writeAuthRateLimited(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Retry-After", "60")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   "too_many_auth_failures",
		"message": "Too many failed authentication attempts. Try again in 60 seconds.",
	})
}

// TokenAuth wraps TokenAuthWithConfig using default configuration.
func TokenAuth(next http.Handler) http.Handler {
	return TokenAuthWithConfig(NewTokenAuthConfig())(next)
}

func writeUnauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("WWW-Authenticate", `Bearer realm="NetCheck"`)
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   "unauthorized",
		"message": msg,
	})
}
