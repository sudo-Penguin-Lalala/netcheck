package engine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TargetPolicy string

const (
	PolicyPublic       TargetPolicy = "public"
	PolicyHomelab      TargetPolicy = "homelab"
	PolicyUnrestricted TargetPolicy = "unrestricted"
)

var (
	ErrRestrictedIP = errors.New("403 Forbidden: Target resolves to restricted private or reserved IP")

	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalUse  = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour      = netip.MustParsePrefix("2002::/16")
	teredoPrefix   = netip.MustParsePrefix("2001::/32")
	benchmarkingV4 = netip.MustParsePrefix("198.18.0.0/15")
	cgnatV4        = netip.MustParsePrefix("100.64.0.0/10")
	docV4_1        = netip.MustParsePrefix("192.0.2.0/24")
	docV4_2        = netip.MustParsePrefix("198.51.100.0/24")
	docV4_3        = netip.MustParsePrefix("203.0.113.0/24")
	classEV4       = netip.MustParsePrefix("240.0.0.0/4")
	thisNetworkV4  = netip.MustParsePrefix("0.0.0.0/8")
	docV6          = netip.MustParsePrefix("2001:db8::/32")
	docV6RFC9637   = netip.MustParsePrefix("3fff::/20")
	discardV6      = netip.MustParsePrefix("100::/64")
	siitV6         = netip.MustParsePrefix("::ffff:0:0:0/96")
	benchmarkingV6 = netip.MustParsePrefix("2001:2::/48")
	orchidV6       = netip.MustParsePrefix("2001:10::/28")
	orchidV2V6     = netip.MustParsePrefix("2001:20::/28")
	sixBoneV6      = netip.MustParsePrefix("3ffe::/16")

	awsIMDSv2        = netip.MustParsePrefix("fd00:ec2::254/128")
	aliIMDS          = netip.MustParsePrefix("100.100.100.200/32")
	azureWireV4      = netip.MustParsePrefix("168.63.129.16/32")
	linkLocalV4      = netip.MustParsePrefix("169.254.0.0/16")
	linkLocalV6      = netip.MustParsePrefix("fe80::/10")
	siteLocalV6      = netip.MustParsePrefix("fec0::/10")
	ietfProtoV4      = netip.MustParsePrefix("192.0.0.0/24")
	sixToFourRelayV4 = netip.MustParsePrefix("192.88.99.0/24")
	loopbackV4       = netip.MustParsePrefix("127.0.0.0/8")

	warnLegacyOnce        sync.Once
	warnUnrestrictedOnce  sync.Once
	warnInvalidPolicyOnce sync.Once

	internalDNSSuffixes = []string{
		".local",
		".internal",
		".home.arpa",
		".localhost",
		".localdomain",
		".lan",
		".home",
		".corp",
	}
)

// HasInternalDNSSuffix reports whether host ends with a reserved or internal DNS suffix,
// ignoring case and any trailing dot.
func HasInternalDNSSuffix(host string) bool {
	lower := strings.ToLower(strings.TrimRight(strings.TrimSpace(host), "."))
	if lower == "" {
		return false
	}
	return slices.ContainsFunc(internalDNSSuffixes, func(suffix string) bool {
		return strings.HasSuffix(lower, suffix)
	})
}

// IsInternalHostname reports whether host is a single-label hostname or uses an internal DNS suffix,
// ignoring case and any trailing dot.
func IsInternalHostname(host string) bool {
	lower := strings.ToLower(strings.TrimRight(strings.TrimSpace(host), "."))
	if lower == "" {
		return false
	}
	return !strings.Contains(lower, ".") || HasInternalDNSSuffix(lower)
}

func legacyHomelab() bool {
	legacy := strings.TrimSpace(os.Getenv("ALLOW_PRIVATE_TARGETS"))
	return legacy == "1" || strings.EqualFold(legacy, "true") || strings.EqualFold(legacy, "yes")
}

// GetTargetPolicy resolves the active policy from TARGET_POLICY or falls back to legacy ALLOW_PRIVATE_TARGETS.
func GetTargetPolicy() TargetPolicy {
	val := strings.ToLower(strings.TrimSpace(os.Getenv("TARGET_POLICY")))
	switch val {
	case "homelab":
		return PolicyHomelab
	case "unrestricted":
		warnUnrestrictedOnce.Do(func() {
			log.Println("[WARN] TARGET_POLICY=unrestricted is active: SSRF protection disabled. DO NOT expose to public internet.")
		})
		return PolicyUnrestricted
	case "public":
		return PolicyPublic
	case "":
		// unset: fall through to legacy
	default:
		effective := PolicyPublic
		if legacyHomelab() {
			effective = PolicyHomelab
		}
		warnInvalidPolicyOnce.Do(func() {
			log.Printf("[WARN] TARGET_POLICY=%q invalid (want public|homelab|unrestricted); effective policy=%s", val, effective)
		})
	}

	if legacyHomelab() {
		warnLegacyOnce.Do(func() {
			log.Println("[WARN] Legacy ALLOW_PRIVATE_TARGETS is set; mapping to TARGET_POLICY=homelab (unrestricted is prohibited).")
		})
		return PolicyHomelab
	}
	return PolicyPublic
}

// UpstreamPolicy is policy for server-chosen upstream fetches (Globalping, WHOIS/RDAP, geo):
// homelab must not widen them to LAN. Only user-chosen local tools use ambient policy.
func UpstreamPolicy() TargetPolicy {
	if GetTargetPolicy() == PolicyUnrestricted {
		return PolicyUnrestricted
	}
	return PolicyPublic
}

// AllowPrivateTargets preserves backward compatibility with boolean checks.
func AllowPrivateTargets() bool {
	return GetTargetPolicy() != PolicyPublic
}

func isPermanentlyRestricted(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	if addr.Is4() {
		return loopbackV4.Contains(addr) ||
			linkLocalV4.Contains(addr) ||
			thisNetworkV4.Contains(addr) ||
			aliIMDS.Contains(addr) ||
			azureWireV4.Contains(addr)
	}
	return linkLocalV6.Contains(addr) ||
		siteLocalV6.Contains(addr) ||
		awsIMDSv2.Contains(addr) ||
		docV6.Contains(addr) ||
		discardV6.Contains(addr)
}

func checkTransitionV6(addr netip.Addr, policy TargetPolicy) bool {
	b := addr.As16()
	checkV4 := func(v4 netip.Addr) bool {
		if policy == PolicyHomelab {
			return isPermanentlyRestricted(v4)
		}
		return IsRestrictedIPWithPolicy(v4, PolicyPublic)
	}

	// IPv4-compatible IPv6
	isV4Compat := true
	for i := range 12 {
		if b[i] != 0 {
			isV4Compat = false
			break
		}
	}
	if isV4Compat {
		return checkV4(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}

	// ISATAP (RFC 5214)
	if (b[8] == 0x00 || b[8] == 0x02) && b[9] == 0x00 && b[10] == 0x5e && b[11] == 0xfe {
		if checkV4(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})) {
			return true
		}
	}

	// Teredo (RFC 4380)
	if teredoPrefix.Contains(addr) {
		serverV4 := netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]})
		clientV4 := netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
		if checkV4(serverV4) || checkV4(clientV4) {
			return true
		}
	}

	// 6to4 (RFC 3056)
	if sixToFour.Contains(addr) {
		if checkV4(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})) {
			return true
		}
	}

	// SIIT (RFC 2765 / RFC 6145)
	if siitV6.Contains(addr) {
		if policy != PolicyHomelab {
			return true
		}
		return checkV4(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}

	// NAT64 (RFC 6052 / RFC 8215)
	if nat64WellKnown.Contains(addr) {
		return checkV4(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	if nat64LocalUse.Contains(addr) {
		if policy != PolicyHomelab {
			return true
		}
		v4From48 := netip.AddrFrom4([4]byte{b[6], b[7], b[9], b[10]})
		v4From56 := netip.AddrFrom4([4]byte{b[7], b[9], b[10], b[11]})
		v4From64 := netip.AddrFrom4([4]byte{b[9], b[10], b[11], b[12]})
		v4From96 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		// Pure /96 embedding (64:ff9b:1::x.x.x.x)
		if b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 {
			return v4From96.IsUnspecified() || isPermanentlyRestricted(v4From96)
		}
		// /64 embedding (64:ff9b:1:0:xxxx:xxxx::)
		if b[6] == 0 && b[7] == 0 && b[8] == 0 {
			if v4From64.IsUnspecified() && v4From96.IsUnspecified() {
				return true
			}
			return (!v4From64.IsUnspecified() && isPermanentlyRestricted(v4From64)) ||
				(!v4From96.IsUnspecified() && isPermanentlyRestricted(v4From96))
		}
		if v4From48.IsUnspecified() && v4From56.IsUnspecified() && v4From64.IsUnspecified() && v4From96.IsUnspecified() {
			return true
		}
		for _, cand := range []netip.Addr{v4From48, v4From56, v4From64, v4From96} {
			if !cand.IsUnspecified() && isPermanentlyRestricted(cand) {
				return true
			}
		}
		return false
	}

	return false
}

// IsCGNAT reports whether addr falls inside RFC 6598 Shared Address Space (100.64.0.0/10).
func IsCGNAT(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	return addr.Is4() && cgnatV4.Contains(addr)
}

// IsRestrictedIP reports whether an address is restricted under the current target policy.
func IsRestrictedIP(addr netip.Addr) bool {
	return IsRestrictedIPWithPolicy(addr, GetTargetPolicy())
}

// IsRestrictedIPWithPolicy reports whether an address is restricted under an explicit target policy.
func IsRestrictedIPWithPolicy(addr netip.Addr, policy TargetPolicy) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()

	if policy == PolicyUnrestricted {
		return false
	}

	if policy == PolicyHomelab {
		if isPermanentlyRestricted(addr) {
			return true
		}
		if addr.Is4() {
			return false
		}
		return checkTransitionV6(addr, PolicyHomelab)
	}

	// PolicyPublic (default)
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}

	if addr.Is4() {
		return cgnatV4.Contains(addr) ||
			benchmarkingV4.Contains(addr) ||
			docV4_1.Contains(addr) ||
			docV4_2.Contains(addr) ||
			docV4_3.Contains(addr) ||
			classEV4.Contains(addr) ||
			thisNetworkV4.Contains(addr) ||
			ietfProtoV4.Contains(addr) ||
			sixToFourRelayV4.Contains(addr) ||
			aliIMDS.Contains(addr) ||
			azureWireV4.Contains(addr)
	}

	if checkTransitionV6(addr, PolicyPublic) {
		return true
	}

	return docV6.Contains(addr) ||
		docV6RFC9637.Contains(addr) ||
		discardV6.Contains(addr) ||
		awsIMDSv2.Contains(addr) ||
		siteLocalV6.Contains(addr) ||
		siitV6.Contains(addr) ||
		benchmarkingV6.Contains(addr) ||
		orchidV6.Contains(addr) ||
		orchidV2V6.Contains(addr) ||
		sixBoneV6.Contains(addr)
}

// ParseLooseIPv4 handles legacy POSIX inet_aton formats (octal, hex, dwords, short notation)
// that bypass netip.ParseAddr but are treated as loopback/LAN by C socket libraries.
func ParseLooseIPv4(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, ":") {
		return netip.Addr{}, false
	}

	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}

	var vals []uint64
	for _, p := range parts {
		if p == "" {
			return netip.Addr{}, false
		}
		var val uint64
		var err error
		if strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X") {
			val, err = strconv.ParseUint(p[2:], 16, 64)
		} else if strings.HasPrefix(p, "0") && len(p) > 1 {
			val, err = strconv.ParseUint(p, 8, 64)
		} else {
			val, err = strconv.ParseUint(p, 10, 64)
		}
		if err != nil {
			return netip.Addr{}, false
		}
		vals = append(vals, val)
	}

	var ipInt uint64
	switch len(vals) {
	case 1: // DWORD / 32-bit int (2130706433 or 0x7f000001)
		if vals[0] > 0xFFFFFFFF {
			return netip.Addr{}, false
		}
		ipInt = vals[0]
	case 2: // a.b (a: 8-bit, b: 24-bit)
		if vals[0] > 0xFF || vals[1] > 0xFFFFFF {
			return netip.Addr{}, false
		}
		ipInt = (vals[0] << 24) | vals[1]
	case 3: // a.b.c (a: 8-bit, b: 8-bit, c: 16-bit)
		if vals[0] > 0xFF || vals[1] > 0xFF || vals[2] > 0xFFFF {
			return netip.Addr{}, false
		}
		ipInt = (vals[0] << 24) | (vals[1] << 16) | vals[2]
	case 4: // a.b.c.d
		if vals[0] > 0xFF || vals[1] > 0xFF || vals[2] > 0xFF || vals[3] > 0xFF {
			return netip.Addr{}, false
		}
		ipInt = (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
	default:
		return netip.Addr{}, false
	}

	b := [4]byte{
		byte((ipInt >> 24) & 0xFF),
		byte((ipInt >> 16) & 0xFF),
		byte((ipInt >> 8) & 0xFF),
		byte(ipInt & 0xFF),
	}
	return netip.AddrFrom4(b), true
}

// SSRFDialContext resolves target addresses and connects only to non-restricted IPs.
func SSRFDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return SSRFDialContextWithPolicy(ctx, network, address, GetTargetPolicy())
}

// lookupNetIP is a package-private test seam for hermetic DNS resolution tests.
var lookupNetIP = net.DefaultResolver.LookupNetIP

func SSRFDialContextWithPolicy(ctx context.Context, network, address string, policy TargetPolicy) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", address, err)
	}

	var validatedIPs []netip.Addr

	if looseIP, ok := ParseLooseIPv4(host); ok {
		clean := looseIP.WithZone("").Unmap()
		if IsRestrictedIPWithPolicy(clean, policy) {
			return nil, ErrRestrictedIP
		}
		validatedIPs = []netip.Addr{clean}
	} else if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return nil, ErrRestrictedIP // reject zone, never strip it
		}
		clean := ip.Unmap()
		if IsRestrictedIPWithPolicy(clean, policy) {
			return nil, ErrRestrictedIP
		}
		validatedIPs = []netip.Addr{clean}
	} else {
		if policy == PolicyPublic && IsInternalHostname(host) {
			return nil, ErrRestrictedIP
		}
		lookupCtx := ctx
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			lookupCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
		}
		addrs, err := lookupNetIP(lookupCtx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("dns resolution failed for %q: %w", host, err)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		validatedIPs = make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			if a.Zone() != "" {
				return nil, ErrRestrictedIP
			}
			clean := a.Unmap()
			if IsRestrictedIPWithPolicy(clean, policy) {
				return nil, fmt.Errorf("%w: %s (%s)", ErrRestrictedIP, host, clean)
			}
			validatedIPs = append(validatedIPs, clean)
		}
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	var filtered []netip.Addr
	for _, ip := range validatedIPs {
		if strings.HasSuffix(network, "4") && !ip.Is4() {
			continue
		}
		if strings.HasSuffix(network, "6") && !ip.Is6() {
			continue
		}
		filtered = append(filtered, ip)
	}
	if len(filtered) == 0 {
		return nil, fmt.Errorf("no matching IP family for network %q", network)
	}
	if len(filtered) == 1 {
		return dialer.DialContext(ctx, network, net.JoinHostPort(filtered[0].String(), port))
	}

	// Dual-stack Happy Eyeballs style race so a blackholed family does not stall the whole budget.
	// Split by family before capping so >=8 records of one family never evict the fallback family.
	var primaries, fallbacks []netip.Addr
	firstIsV4 := filtered[0].Is4()
	for _, ip := range filtered {
		if ip.Is4() == firstIsV4 {
			primaries = append(primaries, ip)
		} else {
			fallbacks = append(fallbacks, ip)
		}
	}
	if len(fallbacks) > 0 {
		primaries = primaries[:min(len(primaries), 4)]
		fallbacks = fallbacks[:min(len(fallbacks), 4)]
	} else {
		primaries = primaries[:min(len(primaries), 8)]
	}
	dialList := func(dCtx context.Context, ips []netip.Addr) (net.Conn, error) {
		var lastErr error
		for _, ip := range ips {
			if dCtx.Err() != nil {
				return nil, dCtx.Err()
			}
			conn, err := dialer.DialContext(dCtx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
	if len(fallbacks) == 0 {
		return dialList(ctx, primaries)
	}

	type dialResult struct {
		conn net.Conn
		err  error
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	ch := make(chan dialResult, 2)
	primaryFailed := make(chan struct{})
	go func() {
		conn, err := dialList(dialCtx, primaries)
		if err != nil {
			close(primaryFailed)
		}
		ch <- dialResult{conn: conn, err: err}
	}()
	go func() {
		timer := time.NewTimer(300 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-dialCtx.Done():
			ch <- dialResult{err: dialCtx.Err()}
			return
		case <-primaryFailed:
		case <-timer.C:
		}
		conn, err := dialList(dialCtx, fallbacks)
		ch <- dialResult{conn: conn, err: err}
	}()

	var firstErr error
	for i := range 2 {
		res := <-ch
		if res.err == nil && res.conn != nil {
			cancel()
			if i == 0 {
				go func() {
					if r := <-ch; r.conn != nil {
						_ = r.conn.Close()
					}
				}()
			}
			return res.conn, nil
		}
		if firstErr == nil {
			firstErr = res.err
		}
	}
	return nil, firstErr
}

// IsSafeTarget validates that the target hostname or IP string does not resolve to a restricted address.
func IsSafeTarget(ctx context.Context, target string) error {
	return isSafeTarget(ctx, target, GetTargetPolicy())
}

// IsSafeRemoteTarget validates a target that will be submitted to a remote
// probe (Globalping). A remote probe cannot reach the operator's LAN, and
// internal names/IPs must not leave the network, so homelab mode does not
// relax this check: anything but unrestricted validates as public.
func IsSafeRemoteTarget(ctx context.Context, target string) error {
	if GetTargetPolicy() == PolicyUnrestricted {
		return isSafeTarget(ctx, target, PolicyUnrestricted)
	}
	return isSafeTarget(ctx, target, PolicyPublic)
}

func isSafeTarget(ctx context.Context, target string, policy TargetPolicy) error {
	target = strings.TrimSpace(target)
	if target == "" || strings.ContainsAny(target, " /?#") {
		return errors.New("invalid target: format error")
	}

	if policy == PolicyUnrestricted {
		return nil
	}

	if looseIP, ok := ParseLooseIPv4(target); ok {
		if IsRestrictedIPWithPolicy(looseIP, policy) {
			return ErrRestrictedIP
		}
		return nil
	}

	if ip, err := netip.ParseAddr(target); err == nil {
		if IsRestrictedIPWithPolicy(ip, policy) {
			return ErrRestrictedIP
		}
		return nil
	}

	if policy == PolicyPublic && IsInternalHostname(target) {
		return ErrRestrictedIP
	}

	// Hostname resolution
	lookupCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		lookupCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	addrs, err := lookupNetIP(lookupCtx, "ip", target)
	if err != nil {
		return fmt.Errorf("target resolution failed: %w", err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("no IP addresses resolved for %q", target)
	}

	for _, addr := range addrs {
		if IsRestrictedIPWithPolicy(addr, policy) {
			return fmt.Errorf("%w: %s resolves to %s", ErrRestrictedIP, target, addr)
		}
	}

	return nil
}
