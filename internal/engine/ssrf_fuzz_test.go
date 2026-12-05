package engine

import (
	"net/netip"
	"testing"
)

func FuzzParseLooseIPv4(f *testing.F) {
	seeds := []string{
		"0177.0.0.1",
		"0x7f000001",
		"0x7f.0.0.1",
		"0177.0.0.0x1",
		"127.1",
		"2130706433",
		"012.0.0.1",
		"0xa.0.0.1",
		"0.0.0.0",
		"1.1.1.1",
		"127.0.0.1",
		"255.255.255.255",
		"256.0.0.1",
		"0x",
		"0",
		"00",
		"0x100000000",
		"1.2.3.4.5",
		"127.0.0.1%eth0",
		"::1",
		"",
		" ",
	}

	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		ip, ok := ParseLooseIPv4(s)
		if ok {
			if !ip.IsValid() || !ip.Is4() {
				t.Fatalf("ParseLooseIPv4 returned invalid IPv4 %v for input %q", ip, s)
			}
		}
	})
}

func FuzzIsRestrictedIP(f *testing.F) {
	seeds := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"::",
		"fc00::1",
		"fe80::1",
		"ff02::1",
		"2001:db8::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::10.0.0.1",
		"2002:7f00:1::1",
		"1.1.1.1",
		"8.8.8.8",
		"2606:4700:4700::1111",
		"100.100.100.200",
		"fd00:ec2::254",
	}

	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return
		}
		if addr.Zone() != "" {
			// Scoped addresses are unconditionally rejected across all policies for security
			if !IsRestrictedIPWithPolicy(addr, PolicyUnrestricted) {
				t.Errorf("Scoped addresses must be rejected even under unrestricted policy: %s", addr)
			}
			return
		}
		// Invariant: functions must never panic and must return deterministic booleans
		rPublic := IsRestrictedIPWithPolicy(addr, PolicyPublic)
		rHomelab := IsRestrictedIPWithPolicy(addr, PolicyHomelab)
		rUnrestricted := IsRestrictedIPWithPolicy(addr, PolicyUnrestricted)

		if rUnrestricted {
			t.Errorf("PolicyUnrestricted must never restrict unscoped valid address, got true for %s", addr)
		}
		if !rPublic && rHomelab {
			t.Errorf("Homelab policy should be equal or more permissive than Public policy for %s (Public=%v, Homelab=%v)", addr, rPublic, rHomelab)
		}
	})
}
