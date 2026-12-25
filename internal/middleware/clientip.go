package middleware

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sudo-Penguin-Lalala/netcheck/internal/engine"
)

var (
	trustedMu           sync.RWMutex
	lastTrustedEnv      string
	lastExists          bool
	cachedTrustedParsed bool
	cachedPrefixes      []netip.Prefix
	cachedWildcard      bool
)

func getTrustedCIDRs() ([]netip.Prefix, bool) {
	raw, exists := os.LookupEnv("TRUSTED_PROXIES")

	trustedMu.RLock()
	if cachedTrustedParsed && exists == lastExists && raw == lastTrustedEnv {
		res, wildcard := cachedPrefixes, cachedWildcard
		trustedMu.RUnlock()
		return res, wildcard
	}
	trustedMu.RUnlock()

	trustedMu.Lock()
	defer trustedMu.Unlock()

	if cachedTrustedParsed && exists == lastExists && raw == lastTrustedEnv {
		return cachedPrefixes, cachedWildcard
	}

	var cidrStrs []string
	if exists {
		trimmed := strings.TrimSpace(raw)
		switch strings.ToLower(trimmed) {
		case "", "none", "off", "direct", "0", "false":
			cidrStrs = nil
		default:
			for part := range strings.SplitSeq(trimmed, ",") {
				p := strings.TrimSpace(part)
				if p != "" {
					cidrStrs = append(cidrStrs, p)
				}
			}
		}
	}

	var prefixes []netip.Prefix
	wildcard := false
	for _, cidr := range cidrStrs {
		if cidr == "*" || strings.EqualFold(cidr, "all") {
			if !wildcard {
				log.Println("[WARN] TRUSTED_PROXIES=* trusts EVERY peer's forwarded headers: client IP, rate-limit and auth-jail buckets are attacker-controlled. Use specific proxy CIDRs.")
			}
			wildcard = true
			prefixes = append(prefixes,
				netip.PrefixFrom(netip.IPv4Unspecified(), 0),
				netip.PrefixFrom(netip.IPv6Unspecified(), 0),
			)
			continue
		}
		if prefix, err := netip.ParsePrefix(cidr); err == nil {
			if prefix.Addr().Is4In6() && prefix.Bits() < 96 {
				log.Printf("[WARN] TRUSTED_PROXIES entry %q ignored: IPv4-mapped IPv6 CIDR must be >= /96", cidr)
				continue
			}
			addr := prefix.Addr().WithZone("").Unmap()
			bits := prefix.Bits()
			if prefix.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			if bits < 0 || bits > addr.BitLen() {
				log.Printf("[WARN] TRUSTED_PROXIES entry %q ignored: prefix length out of range", cidr)
				continue
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits).Masked())
		} else if addr, err := netip.ParseAddr(cidr); err == nil {
			if addr.Zone() != "" {
				log.Printf("[WARN] TRUSTED_PROXIES entry %q ignored: zone IDs not allowed", cidr)
				continue
			}
			unmapped := addr.WithZone("").Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(unmapped, unmapped.BitLen()))
		} else {
			log.Printf("[WARN] TRUSTED_PROXIES entry %q ignored: not a valid IP or CIDR", cidr)
		}
	}

	lastTrustedEnv = raw
	lastExists = exists
	cachedTrustedParsed = true
	cachedPrefixes = prefixes
	cachedWildcard = wildcard
	return prefixes, wildcard
}

func isTrustedAddr(addr netip.Addr, trustedPrefixes []netip.Prefix) bool {
	addr = addr.WithZone("").Unmap()
	return slices.ContainsFunc(trustedPrefixes, func(prefix netip.Prefix) bool {
		return prefix.Contains(addr)
	})
}

func isTrustedRemoteAddr(remoteAddr string, trustedPrefixes []netip.Prefix) bool {
	if len(trustedPrefixes) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(remoteAddr)
	if err != nil {
		return false
	}
	return isTrustedAddr(addr.WithZone("").Unmap(), trustedPrefixes)
}

// bucketKeyForIP normalizes an IP address for rate-limit and auth-strike bucketing,
// masking IPv6 addresses to /64 to prevent host-bit rotation bypasses.
func bucketKeyForIP(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.WithZone("").Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

// ClientBucketKey returns the normalized rate-limit / concurrency bucket key
// for the request's client IP (masking IPv6 addresses to /64).
func ClientBucketKey(r *http.Request) string {
	return bucketKeyForIP(ExtractClientIP(r))
}

// ExtractClientIP returns the client IP, trusting forwarded headers only from trusted proxy peers.
func ExtractClientIP(r *http.Request) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(r.RemoteAddr), "["), "]")
	}
	remoteHost = strings.TrimSpace(remoteHost)
	addr, err := netip.ParseAddr(remoteHost)
	if err != nil {
		return ""
	}
	remoteHost = addr.WithZone("").Unmap().String()

	trusted, isWildcard := getTrustedCIDRs()
	if !isTrustedRemoteAddr(remoteHost, trusted) {
		warnUntrustedProxy(r, addr, remoteHost)
		return remoteHost
	}

	if os.Getenv("TRUST_CF_HEADER") == "1" {
		if cfVals := r.Header.Values("CF-Connecting-IP"); len(cfVals) > 0 {
			if len(cfVals) > 1 {
				return remoteHost
			}
			if addr, err := netip.ParseAddr(strings.TrimSpace(cfVals[0])); err == nil {
				return addr.WithZone("").Unmap().String()
			}
			return remoteHost
		}
	} else if len(r.Header.Values("CF-Connecting-IP")) > 0 {
		warnIgnoredCFHeader(remoteHost)
	}

	if xffVals := r.Header.Values("X-Forwarded-For"); len(xffVals) > 0 {
		// First untrusted IP from the right is the client
		var rightmost netip.Addr
		for _, xffVal := range slices.Backward(xffVals) {
			parts := strings.Split(xffVal, ",")
			for _, part := range slices.Backward(parts) {
				ipStr := strings.TrimSpace(part)
				addr, err := netip.ParseAddr(ipStr)
				if err != nil {
					// Fail-closed: stop walking left on malformed XFF entry
					return remoteHost
				}
				addr = addr.WithZone("").Unmap()
				if !rightmost.IsValid() {
					rightmost = addr
				}
				if !isTrustedAddr(addr, trusted) {
					return addr.String()
				}
			}
		}
		if isWildcard && rightmost.IsValid() {
			return rightmost.String()
		}
		return remoteHost
	}

	if xriVals := r.Header.Values("X-Real-IP"); len(xriVals) == 1 {
		if addr, err := netip.ParseAddr(strings.TrimSpace(xriVals[0])); err == nil {
			return addr.WithZone("").Unmap().String()
		}
	}

	return remoteHost
}

// proxyWarnLast and cfWarnLast store Unix-nano timestamps of the last
// throttled proxy-misconfiguration warnings; each repeats at most once per
// proxyWarnInterval while the misconfiguration persists, instead of once
// per process lifetime where it is easily buried in old logs.
var (
	proxyWarnLast atomic.Int64
	cfWarnLast    atomic.Int64
)

const proxyWarnInterval = 10 * time.Minute

// proxyWarnNow is a test seam for the warning throttle clock.
var proxyWarnNow = time.Now

// claimThrottledWarn atomically reserves a warning slot if the interval has
// elapsed since the last warning.
func claimThrottledWarn(lastSlot *atomic.Int64) bool {
	now := proxyWarnNow().UnixNano()
	for {
		last := lastSlot.Load()
		if last != 0 && now-last < int64(proxyWarnInterval) {
			return false
		}
		if lastSlot.CompareAndSwap(last, now) {
			return true
		}
	}
}

func warnIgnoredCFHeader(remoteHost string) {
	if claimThrottledWarn(&cfWarnLast) {
		log.Printf("[WARN] CF-Connecting-IP header received from trusted peer %s but TRUST_CF_HEADER is not set to 1; header ignored. "+
			"If NetCheck is behind Cloudflare, set TRUST_CF_HEADER=1; otherwise strip CF-Connecting-IP at your reverse proxy.", remoteHost)
	}
}

// warnUntrustedProxy logs (throttled to once per proxyWarnInterval) when
// forwarded headers arrive from an untrusted loopback/private/CGNAT peer:
// almost certainly a reverse proxy whose operator has not set
// TRUSTED_PROXIES since it became fail-closed.
// CGNAT (100.64.0.0/10, e.g. Tailscale) counts as private-ish here even
// though netip.Addr.IsPrivate excludes it. A public peer sending forwarded
// headers is just a spoofer, so it stays silent. Header values never logged.
func warnUntrustedProxy(r *http.Request, peer netip.Addr, remoteHost string) {
	peer = peer.WithZone("").Unmap()
	if !(peer.IsLoopback() || peer.IsPrivate() || peer.IsLinkLocalUnicast() || engine.IsCGNAT(peer)) {
		return
	}
	for _, h := range []string{"X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "Forwarded", "X-Forwarded-Proto"} {
		if r.Header.Get(h) == "" {
			continue
		}
		if claimThrottledWarn(&proxyWarnLast) {
			log.Printf("[WARN] Forwarded headers received from untrusted peer %s and ignored. "+
				"If NetCheck is behind a reverse proxy, set TRUSTED_PROXIES=%s "+
				"(plus TRUST_CF_HEADER=1 for Cloudflare). "+
				"All clients currently share one rate-limit bucket.", remoteHost, remoteHost)
		}
		return
	}
}

// TrustedProxiesSummary parses TRUSTED_PROXIES (logging invalid/wildcard) and
// reports entry count + wildcard for the startup config summary.
func TrustedProxiesSummary() (int, bool) {
	prefixes, wildcard := getTrustedCIDRs()
	return len(prefixes), wildcard
}
