package handlers

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/sudo-Penguin-Lalala/netcheck/internal/engine"
)

func FuzzValidateResolverSecurity(f *testing.F) {
	seeds := []string{
		"8.8.8.8:53",
		"1.1.1.1:53",
		"127.0.0.1:53",
		"127.0.0.1",
		"[::1]:53",
		"::1",
		"169.254.169.254:53",
		"10.0.0.1:53",
		"192.168.1.1:53",
		"dns.google:53",
		"one.one.one.one:53",
		":53",
		"8.8.8.8:99999",
		"8.8.8.8:-1",
		"8.8.8.8:0",
		"0177.0.0.1:53",
		"0x7f000001:53",
		"[2606:4700:4700::1111]:53",
		"[2606:4700:4700::1111]",
		"2606:4700:4700::1111",
		"invalid-host-with-special-chars!!!:53",
		"",
		"   ",
		"1.1.1.1:abc",
	}

	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		orig := dnsResolverLookupNetIP
		dnsResolverLookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			switch host {
			case "dns.google":
				return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
			case "one.one.one.one":
				return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
			default:
				return nil, errors.New("no such host")
			}
		}
		defer func() { dnsResolverLookupNetIP = orig }()

		ctx := context.Background()
		normalized := normalizeResolver(s)
		resolved, err := validateResolverSecurity(ctx, normalized)
		if err == nil {
			host, portStr, splitErr := net.SplitHostPort(resolved)
			if splitErr != nil {
				t.Fatalf("validateResolverSecurity returned invalid host:port %q: %v", resolved, splitErr)
			}
			if portStr != "53" && portStr != "853" {
				t.Fatalf("validateResolverSecurity allowed non-DNS port %q", portStr)
			}
			if ip, parseErr := netip.ParseAddr(host); parseErr == nil && engine.IsRestrictedIPWithPolicy(ip, engine.PolicyPublic) {
				t.Fatalf("validateResolverSecurity leaked restricted IP %s in public mode", ip)
			}
		}
	})
}
