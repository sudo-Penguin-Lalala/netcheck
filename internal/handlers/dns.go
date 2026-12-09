package handlers

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsconf"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/sudo-Penguin-Lalala/netcheck/internal/engine"
)

var allowedDNSTypes = map[string]uint16{
	"A":      dns.TypeA,
	"AAAA":   dns.TypeAAAA,
	"MX":     dns.TypeMX,
	"NS":     dns.TypeNS,
	"CNAME":  dns.TypeCNAME,
	"TXT":    dns.TypeTXT,
	"SOA":    dns.TypeSOA,
	"CAA":    dns.TypeCAA,
	"SRV":    dns.TypeSRV,
	"PTR":    dns.TypePTR,
	"HTTPS":  dns.TypeHTTPS,
	"SVCB":   dns.TypeSVCB,
	"DNSKEY": dns.TypeDNSKEY,
	"DS":     dns.TypeDS,
}

var (
	cachedResolverMu      sync.RWMutex
	cachedResolverAddr    string
	lastResolvConfCheck   time.Time
	lastResolvConfModTime time.Time
	sharedDNSClient       = newSharedDNSClient()
	sharedTLSClient       = newSharedTLSClient()
	isDoTResolverPort     = func(portStr string) bool { return portStr == "853" }
)

func newSharedDNSClient() *dns.Client {
	tr := dns.NewTransport()
	tr.ReadTimeout = 5 * time.Second
	tr.WriteTimeout = 5 * time.Second
	c := dns.NewClient()
	c.Transport = tr
	return c
}

func newSharedTLSClient() *dns.Client {
	tr := dns.NewTransport()
	tr.ReadTimeout = 5 * time.Second
	tr.WriteTimeout = 5 * time.Second
	tr.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	c := dns.NewClient()
	c.Transport = tr
	return c
}

func tlsClientForServerName(tlsServerName string) *dns.Client {
	if tlsServerName == "" {
		return sharedTLSClient
	}
	tr := dns.NewTransport()
	if sharedTLSClient.Transport != nil {
		tr.ReadTimeout = sharedTLSClient.Transport.ReadTimeout
		tr.WriteTimeout = sharedTLSClient.Transport.WriteTimeout
		if sharedTLSClient.Transport.Dialer != nil {
			dialer := *sharedTLSClient.Transport.Dialer
			tr.Dialer = &dialer
		}
		if sharedTLSClient.Transport.TLSConfig != nil {
			cfg := sharedTLSClient.Transport.TLSConfig.Clone()
			cfg.ServerName = tlsServerName
			tr.TLSConfig = cfg
		} else {
			tr.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: tlsServerName}
		}
	} else {
		tr.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: tlsServerName}
	}
	c := dns.NewClient()
	c.Transport = tr
	return c
}

func exchangeOnce(ctx context.Context, client *dns.Client, m *dns.Msg, network, addr string) (*dns.Msg, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if client.Transport != nil && client.Transport.Dialer != nil {
		d := *client.Transport.Dialer
		dialer = &d
	}
	var (
		conn net.Conn
		err  error
	)
	if client.Transport != nil && client.Transport.TLSConfig != nil {
		conn, err = (&tls.Dialer{NetDialer: dialer, Config: client.Transport.TLSConfig}).DialContext(ctx, network, addr)
	} else {
		conn, err = dialer.DialContext(ctx, network, addr)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	resp, _, err := client.ExchangeWithConn(ctx, m, conn)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return resp, err
}

func exchangeDNS(ctx context.Context, m *dns.Msg, resolverAddr, tlsServerName string) (*dns.Msg, error) {
	if _, portStr, err := net.SplitHostPort(resolverAddr); err == nil && isDoTResolverPort(portStr) {
		client := tlsClientForServerName(tlsServerName)
		return exchangeOnce(ctx, client, m, "tcp", resolverAddr)
	}
	resp, err := exchangeOnce(ctx, sharedDNSClient, m, "udp", resolverAddr)
	if resp != nil && resp.Truncated && ctx.Err() == nil {
		resp, err = exchangeOnce(ctx, sharedDNSClient, m, "tcp", resolverAddr)
	}
	return resp, err
}

func isDNSTimeout(r *http.Request, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout() && r.Context().Err() == nil
}

func getSystemResolver() string {
	now := time.Now()
	cachedResolverMu.RLock()
	if cachedResolverAddr != "" && now.Sub(lastResolvConfCheck) < 30*time.Second {
		addr := cachedResolverAddr
		cachedResolverMu.RUnlock()
		return addr
	}
	cachedResolverMu.RUnlock()

	cachedResolverMu.Lock()
	defer cachedResolverMu.Unlock()

	if cachedResolverAddr != "" && now.Sub(lastResolvConfCheck) < 30*time.Second {
		return cachedResolverAddr
	}
	lastResolvConfCheck = now

	fi, err := os.Stat("/etc/resolv.conf")
	if err == nil && fi.ModTime().Equal(lastResolvConfModTime) && cachedResolverAddr != "" {
		return cachedResolverAddr
	}

	config, err := dnsconf.FromFile("/etc/resolv.conf")
	if err == nil && len(config.Servers) > 0 {
		if fi != nil {
			lastResolvConfModTime = fi.ModTime()
		}
		port := config.Port
		if port == "" {
			port = "53"
		}
		cachedResolverAddr = net.JoinHostPort(config.Servers[0], port)
		return cachedResolverAddr
	}

	cachedResolverAddr = "1.1.1.1:53"
	return cachedResolverAddr
}

func normalizeResolver(server string) string {
	s := strings.TrimSpace(server)
	if s == "" {
		return getSystemResolver()
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return net.JoinHostPort(ip.String(), "53")
	}
	if idx := strings.LastIndex(s, ":"); idx != -1 {
		hostPart := s[:idx]
		portPart := s[idx+1:]
		if ip, err := netip.ParseAddr(hostPart); err == nil {
			if _, err := strconv.Atoi(portPart); err == nil {
				return net.JoinHostPort(ip.String(), portPart)
			}
		}
	}
	return net.JoinHostPort(s, "53")
}

var isAllowedResolverPort = func(port int) bool {
	return port == 53 || port == 853
}

var (
	errInvalidResolverFormat = errors.New("invalid DNS resolver format")
	errInvalidResolverPort   = errors.New("invalid DNS resolver port: only 53 or 853 allowed")
)

func validateResolverSecurity(ctx context.Context, serverAddr string) (string, error) {
	addr, _, err := validateResolverWithSNI(ctx, serverAddr)
	return addr, err
}

func validateResolverWithSNI(ctx context.Context, serverAddr string) (string, string, error) {
	addr, _, sni, err := validateResolverCandidates(ctx, serverAddr)
	return addr, sni, err
}

func validateResolverCandidates(ctx context.Context, serverAddr string) (string, string, string, error) {
	host, portStr, err := net.SplitHostPort(serverAddr)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", "", "", fmt.Errorf("%w: %q", errInvalidResolverFormat, serverAddr)
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || !isAllowedResolverPort(port) {
		return "", "", "", fmt.Errorf("%w: %q", errInvalidResolverPort, portStr)
	}
	canonicalPort := strconv.Itoa(port)

	var tlsServerName string
	var isIPLiteral bool
	var resolvedIP netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		resolvedIP = ip
		isIPLiteral = true
	} else if ip, ok := engine.ParseLooseIPv4(host); ok {
		resolvedIP = ip
		isIPLiteral = true
	} else {
		tlsServerName = strings.TrimSuffix(host, ".")
	}

	policy := engine.GetTargetPolicy()
	if policy == engine.PolicyUnrestricted {
		return net.JoinHostPort(host, canonicalPort), "", tlsServerName, nil
	}

	var fallbackAddr string
	if !isIPLiteral {
		cleanHost := strings.TrimSuffix(host, ".")
		if !isValidHostname(cleanHost) {
			return "", "", "", fmt.Errorf("%w: %q", errInvalidResolverFormat, serverAddr)
		}
		if policy == engine.PolicyPublic && engine.IsInternalHostname(cleanHost) {
			return "", "", "", engine.ErrRestrictedIP
		}
		lookupCtx := ctx
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			lookupCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
		}
		addrs, err := dnsResolverLookupNetIP(lookupCtx, "ip", host)
		if err != nil {
			return "", "", "", fmt.Errorf("resolve custom dns resolver %q: %w", host, err)
		}
		if len(addrs) == 0 {
			return "", "", "", fmt.Errorf("no IP addresses found for dns resolver %q", host)
		}
		var firstV4, firstV6 netip.Addr
		for _, addr := range addrs {
			if engine.IsRestrictedIPWithPolicy(addr, policy) {
				return "", "", "", engine.ErrRestrictedIP
			}
			clean := addr.WithZone("").Unmap()
			if clean.Is4() && !firstV4.IsValid() {
				firstV4 = clean
			} else if clean.Is6() && !firstV6.IsValid() {
				firstV6 = clean
			}
		}
		if firstV4.IsValid() {
			resolvedIP = firstV4
			if firstV6.IsValid() {
				fallbackAddr = net.JoinHostPort(firstV6.String(), canonicalPort)
			}
		} else {
			resolvedIP = firstV6
		}
	}

	if !resolvedIP.IsValid() {
		return "", "", "", fmt.Errorf("no valid IP addresses found for dns resolver %q", host)
	}

	if engine.IsRestrictedIPWithPolicy(resolvedIP, policy) {
		return "", "", "", engine.ErrRestrictedIP
	}
	clean := resolvedIP.WithZone("").Unmap()
	return net.JoinHostPort(clean.String(), canonicalPort), fallbackAddr, tlsServerName, nil
}

func resolveDNSServerWithFallback(w http.ResponseWriter, ctx context.Context, customServer string) (string, string, string, string, bool) {
	trimmed := strings.TrimSpace(customServer)
	if trimmed == "" {
		sysAddr := getSystemResolver()
		if engine.GetTargetPolicy() == engine.PolicyPublic {
			if h, _, err := net.SplitHostPort(sysAddr); err == nil {
				if ip, err := netip.ParseAddr(h); err == nil && engine.IsRestrictedIPWithPolicy(ip, engine.PolicyPublic) {
					sysAddr = "1.1.1.1:53"
				}
			}
		}
		return sysAddr, "", "", "system", true
	}
	validated, fallback, tlsServerName, err := validateResolverCandidates(ctx, normalizeResolver(trimmed))
	if err != nil {
		if errors.Is(err, engine.ErrRestrictedIP) {
			HandleError(w, err)
			return "", "", "", "", false
		}
		if errors.Is(err, errInvalidResolverFormat) {
			JSONError(w, http.StatusBadRequest, "Invalid DNS resolver format")
			return "", "", "", "", false
		}
		if errors.Is(err, errInvalidResolverPort) {
			JSONError(w, http.StatusBadRequest, "Invalid DNS resolver port: only 53 or 853 allowed")
			return "", "", "", "", false
		}
		log.Printf("[WARN] Custom DNS resolver validation failed: %v", err)
		JSONError(w, http.StatusBadRequest, "Invalid DNS resolver: unable to validate or resolve server")
		return "", "", "", "", false
	}
	return validated, fallback, tlsServerName, validated, true
}

func formatRR(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.Addr.String()
	case *dns.AAAA:
		return v.Addr.String()
	case *dns.CNAME:
		return strings.TrimSuffix(v.Target, ".")
	case *dns.NS:
		return strings.TrimSuffix(v.Ns, ".")
	case *dns.PTR:
		return strings.TrimSuffix(v.Ptr, ".")
	case *dns.TXT:
		return strings.Join(v.Txt, " ")
	case *dns.MX:
		return fmt.Sprintf("%d %s", v.Preference, strings.TrimSuffix(v.Mx, "."))
	case *dns.SOA:
		return fmt.Sprintf("%s %s %d %d %d %d %d",
			strings.TrimSuffix(v.Ns, "."),
			strings.TrimSuffix(v.Mbox, "."),
			v.Serial, v.Refresh, v.Retry, v.Expire, v.Minttl)
	case *dns.CAA:
		return fmt.Sprintf("%d %s %q", v.Flag, v.Tag, v.Value)
	case *dns.SRV:
		return fmt.Sprintf("%d %d %d %s", v.Priority, v.Weight, v.Port, strings.TrimSuffix(v.Target, "."))
	case *dns.DNSKEY:
		return fmt.Sprintf("%d %d %d %s", v.Flags, v.Protocol, v.Algorithm, v.PublicKey)
	case *dns.DS:
		return fmt.Sprintf("%d %d %d %s", v.KeyTag, v.Algorithm, v.DigestType, v.Digest)
	case *dns.HTTPS:
		parts := []string{fmt.Sprint(v.Priority), strings.TrimSuffix(v.Target, ".")}
		for _, val := range v.Value {
			parts = append(parts, val.String())
		}
		return strings.Join(parts, " ")
	case *dns.SVCB:
		parts := []string{fmt.Sprint(v.Priority), strings.TrimSuffix(v.Target, ".")}
		for _, val := range v.Value {
			parts = append(parts, val.String())
		}
		return strings.Join(parts, " ")
	default:
		if rr.Data() != nil {
			return rr.Data().String()
		}
		return rr.String()
	}
}

func setEdns0(msg *dns.Msg, size uint16, do bool) {
	msg.UDPSize = size
	msg.Security = do
}

func parseArpaPrefix(fqdn string) (netip.Prefix, bool) {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if strings.HasSuffix(lower, ".in-addr.arpa") {
		prefix := strings.TrimSuffix(lower, ".in-addr.arpa")
		parts := strings.Split(prefix, ".")
		if len(parts) >= 1 && len(parts) <= 4 {
			var octets [4]byte
			for i, p := range parts {
				if len(p) == 0 || len(p) > 3 {
					return netip.Prefix{}, false
				}
				for j := 0; j < len(p); j++ {
					if p[j] < '0' || p[j] > '9' {
						return netip.Prefix{}, false
					}
				}
				val, err := strconv.Atoi(p)
				if err != nil || val < 0 || val > 255 {
					return netip.Prefix{}, false
				}
				octets[len(parts)-1-i] = byte(val)
			}
			return netip.PrefixFrom(netip.AddrFrom4(octets), len(parts)*8), true
		}
	}
	if strings.HasSuffix(lower, ".ip6.arpa") {
		prefix := strings.TrimSuffix(lower, ".ip6.arpa")
		parts := strings.Split(prefix, ".")
		if len(parts) >= 1 && len(parts) <= 32 {
			var b [16]byte
			for i, p := range parts {
				if len(p) != 1 {
					return netip.Prefix{}, false
				}
				var nib byte
				c := p[0]
				switch {
				case c >= '0' && c <= '9':
					nib = c - '0'
				case c >= 'a' && c <= 'f':
					nib = c - 'a' + 10
				default:
					return netip.Prefix{}, false
				}
				nibbleIdx := len(parts) - 1 - i
				if nibbleIdx%2 == 0 {
					b[nibbleIdx/2] |= nib << 4
				} else {
					b[nibbleIdx/2] |= nib
				}
			}
			return netip.PrefixFrom(netip.AddrFrom16(b), len(parts)*4), true
		}
	}
	return netip.Prefix{}, false
}

func parseArpaIP(fqdn string) (netip.Addr, bool) {
	p, ok := parseArpaPrefix(fqdn)
	if !ok || p.Bits() != p.Addr().BitLen() {
		return netip.Addr{}, false
	}
	return p.Addr(), true
}

func rcodeName(rcode uint16) string {
	if name, ok := dns.RcodeToString[rcode]; ok {
		return name
	}
	return fmt.Sprintf("RCODE %d", rcode)
}

// dnsResolverLookupNetIP is a test seam for resolver-candidate resolution.
var dnsResolverLookupNetIP = net.DefaultResolver.LookupNetIP

// resolverPairIsLocal reports whether primary and fallback (if any) are both
// local. Internal/private targets must never fall back to a public resolver.
func resolverPairIsLocal(primary, fallback string) bool {
	return resolverIsLocal(primary) && (fallback == "" || resolverIsLocal(fallback))
}

// resolverIsLocal reports whether resolver addr is private/loopback/link-local/CGNAT/ULA.
func resolverIsLocal(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	ip = ip.WithZone("").Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	if ip.Is4() {
		b := ip.As4()
		return b[0] == 100 && (b[1]&0xc0) == 64
	}
	return false
}

func DnsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		JSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		Host   string `json:"host"`
		Target string `json:"target"`
		Type   string `json:"type"`
		Server string `json:"server"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	target := strings.TrimSpace(req.Host)
	if target == "" {
		target = strings.TrimSpace(req.Target)
	}
	target = strings.TrimRight(target, ".")

	cleanTarget := normalizeTarget(target)
	if _, err := netip.ParseAddr(cleanTarget); err == nil {
		JSONError(w, http.StatusBadRequest, "Invalid target host: Must be a valid domain name (use rDNS for IP addresses)")
		return
	}
	if _, ok := engine.ParseLooseIPv4(cleanTarget); ok {
		JSONError(w, http.StatusBadRequest, "Invalid target host: Must be a valid domain name (use rDNS for IP addresses)")
		return
	}
	if !isValidDNSName(target) {
		JSONError(w, http.StatusBadRequest, "Invalid target host: Must be a valid DNS domain name (max 253 chars)")
		return
	}

	rtype := strings.ToUpper(strings.TrimSpace(req.Type))
	if rtype == "" {
		rtype = "A"
	}
	qtype, ok := allowedDNSTypes[rtype]
	if !ok {
		JSONError(w, http.StatusBadRequest, "DNS type must be one of: A, AAAA, MX, NS, CNAME, TXT, SOA, CAA, SRV, PTR, HTTPS, SVCB, DNSKEY, DS")
		return
	}

	policy := engine.GetTargetPolicy()
	if policy != engine.PolicyUnrestricted {
		lowerTarget := strings.ToLower(strings.TrimSuffix(cleanTarget, "."))
		if policy == engine.PolicyPublic && engine.IsInternalHostname(lowerTarget) {
			HandleError(w, engine.ErrRestrictedIP)
			return
		}
		if arpaPrefix, ok := parseArpaPrefix(lowerTarget); ok && engine.IsRestrictedIPWithPolicy(arpaPrefix.Addr(), policy) {
			HandleError(w, engine.ErrRestrictedIP)
			return
		}
	}

	resolverAddr, fallbackAddr, tlsServerName, resolverLabel, ok := resolveDNSServerWithFallback(w, r.Context(), req.Server)
	if !ok {
		return
	}
	if policy != engine.PolicyUnrestricted {
		lowerTarget := strings.ToLower(strings.TrimSuffix(cleanTarget, "."))
		internal := engine.IsInternalHostname(lowerTarget)
		if arpaPrefix, isArpa := parseArpaPrefix(lowerTarget); isArpa && engine.IsRestrictedIPWithPolicy(arpaPrefix.Addr(), engine.PolicyPublic) {
			internal = true
		}
		if internal && !resolverPairIsLocal(resolverAddr, fallbackAddr) {
			HandleError(w, engine.ErrRestrictedIP)
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	m := dns.NewMsg(dnsutil.Fqdn(target), qtype)
	if m == nil {
		JSONError(w, http.StatusBadRequest, fmt.Sprintf("Failed to construct DNS query for %s (%s)", target, rtype))
		return
	}
	m.RecursionDesired = true
	// RFC 8900: 1232-byte DNS buffer avoids UDP fragmentation
	setEdns0(m, 1232, true)

	resp, err := exchangeDNS(ctx, m, resolverAddr, tlsServerName)
	if err != nil && fallbackAddr != "" && ctx.Err() == nil && !isDNSTimeout(r, err) {
		resp, err = exchangeDNS(ctx, m, fallbackAddr, tlsServerName)
	}

	if err != nil {
		if isDNSTimeout(r, err) {
			JSONError(w, http.StatusGatewayTimeout, "DNS Timeout: Upstream resolver did not respond within 5000ms")
			return
		}
		JSONError(w, http.StatusBadGateway, "DNS resolution failed: upstream resolver unreachable")
		return
	}

	if resp == nil {
		JSONError(w, http.StatusBadGateway, "DNS resolution failed: empty response from resolver")
		return
	}

	if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
		JSONError(w, http.StatusBadGateway, fmt.Sprintf("DNS resolution failed: upstream resolver returned %s (RCODE %d)", rcodeName(resp.Rcode), resp.Rcode))
		return
	}

	if resp.Rcode == dns.RcodeNameError {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "nxdomain",
			"message": fmt.Sprintf("NXDOMAIN: Domain '%s' does not exist on authoritative nameservers", target),
		})
		return
	}

	if resp.Rcode != dns.RcodeSuccess && len(resp.Answer) == 0 {
		JSONError(w, http.StatusBadGateway, fmt.Sprintf("DNS resolution failed: upstream resolver returned %s (RCODE %d)", rcodeName(resp.Rcode), resp.Rcode))
		return
	}

	var records []string
	var cnames []string
	var ttl, cnameTTL uint32
	var hasTTL, hasCnameTTL bool
	for _, ans := range resp.Answer {
		rrType := dns.RRToType(ans)
		if rrType == qtype {
			records = append(records, formatRR(ans))
			if !hasTTL && ans.Header() != nil {
				ttl = ans.Header().TTL
				hasTTL = true
			}
		} else if rrType == dns.TypeCNAME && qtype != dns.TypeCNAME {
			cnames = append(cnames, formatRR(ans))
			if !hasCnameTTL && ans.Header() != nil {
				cnameTTL = ans.Header().TTL
				hasCnameTTL = true
			}
		}
	}

	if len(records) == 0 && len(cnames) > 0 {
		records = cnames
	}
	if !hasTTL && hasCnameTTL {
		ttl = cnameTTL
	}

	if len(records) == 0 {
		if resp.Rcode != dns.RcodeSuccess {
			JSONError(w, http.StatusBadGateway, fmt.Sprintf("DNS resolution failed: upstream resolver returned %s (RCODE %d)", rcodeName(resp.Rcode), resp.Rcode))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "no_answer",
			"message": fmt.Sprintf("NODATA: Query succeeded (NOERROR) but no %s record exists for '%s'", rtype, target),
		})
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"records":  records,
		"ttl":      ttl,
		"resolver": resolverLabel,
	})
}

func RdnsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		JSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	var req struct {
		IP     string `json:"ip"`
		Target string `json:"target"`
		Server string `json:"server"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	ipStr := strings.TrimSpace(req.IP)
	if ipStr == "" {
		ipStr = strings.TrimSpace(req.Target)
	}
	if strings.HasPrefix(ipStr, "[") && strings.HasSuffix(ipStr, "]") {
		ipStr = ipStr[1 : len(ipStr)-1]
	}
	ipStr = strings.ReplaceAll(ipStr, "%25", "%")

	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		JSONError(w, http.StatusBadRequest, "Invalid IP address: Must be a valid IPv4 or IPv6 format")
		return
	}
	if addr.Zone() != "" || engine.IsRestrictedIP(addr) {
		HandleError(w, engine.ErrRestrictedIP)
		return
	}
	addr = addr.WithZone("").Unmap()
	arpa := dnsutil.ReverseAddr(addr)

	resolverAddr, fallbackAddr, tlsServerName, _, ok := resolveDNSServerWithFallback(w, r.Context(), req.Server)
	if !ok {
		return
	}
	if engine.GetTargetPolicy() != engine.PolicyUnrestricted &&
		engine.IsRestrictedIPWithPolicy(addr, engine.PolicyPublic) && !resolverPairIsLocal(resolverAddr, fallbackAddr) {
		HandleError(w, engine.ErrRestrictedIP)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	m := dns.NewMsg(arpa, dns.TypePTR)
	if m == nil {
		JSONError(w, http.StatusBadRequest, fmt.Sprintf("Failed to construct reverse DNS query for %s", ipStr))
		return
	}
	m.RecursionDesired = true
	setEdns0(m, 1232, false)

	resp, err := exchangeDNS(ctx, m, resolverAddr, tlsServerName)
	if err != nil && fallbackAddr != "" && ctx.Err() == nil && !isDNSTimeout(r, err) {
		resp, err = exchangeDNS(ctx, m, fallbackAddr, tlsServerName)
	}

	if err != nil {
		if isDNSTimeout(r, err) {
			JSONError(w, http.StatusGatewayTimeout, "rDNS Timeout: Resolver did not respond within 5000ms")
			return
		}
		JSONError(w, http.StatusBadGateway, "rDNS lookup failed: upstream resolver unreachable")
		return
	}

	if resp == nil {
		JSONError(w, http.StatusBadGateway, "rDNS lookup failed: empty response from resolver")
		return
	}

	if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
		JSONError(w, http.StatusBadGateway, fmt.Sprintf("rDNS lookup failed: upstream resolver returned %s (RCODE %d)", rcodeName(resp.Rcode), resp.Rcode))
		return
	}

	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError && len(resp.Answer) == 0 {
		JSONError(w, http.StatusBadGateway, fmt.Sprintf("rDNS lookup failed: upstream resolver returned %s (RCODE %d)", rcodeName(resp.Rcode), resp.Rcode))
		return
	}

	if len(resp.Answer) == 0 || resp.Rcode == dns.RcodeNameError {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "no_ptr",
			"message": fmt.Sprintf("NODATA: No PTR (Reverse DNS) record configured for IP %s", ipStr),
		})
		return
	}

	var hostname string
	for _, ans := range resp.Answer {
		if ptr, ok := ans.(*dns.PTR); ok {
			hostname = strings.TrimSuffix(ptr.Ptr, ".")
			break
		}
	}

	if hostname == "" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "no_ptr",
			"message": fmt.Sprintf("NODATA: No PTR (Reverse DNS) record configured for IP %s", ipStr),
		})
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"ip":       ipStr,
		"hostname": hostname,
	})
}
