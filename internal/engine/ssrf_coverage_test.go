package engine

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestSSRF_GetTargetPolicy(t *testing.T) {
	t.Run("homelab policy", func(t *testing.T) {
		t.Setenv("TARGET_POLICY", "homelab")
		if got := GetTargetPolicy(); got != PolicyHomelab {
			t.Errorf("GetTargetPolicy() = %v, want %v", got, PolicyHomelab)
		}
	})

	t.Run("unrestricted policy", func(t *testing.T) {
		t.Setenv("TARGET_POLICY", "unrestricted")
		if got := GetTargetPolicy(); got != PolicyUnrestricted {
			t.Errorf("GetTargetPolicy() = %v, want %v", got, PolicyUnrestricted)
		}
	})

	t.Run("public policy", func(t *testing.T) {
		t.Setenv("TARGET_POLICY", "public")
		if got := GetTargetPolicy(); got != PolicyPublic {
			t.Errorf("GetTargetPolicy() = %v, want %v", got, PolicyPublic)
		}
	})

	t.Run("legacy allow private 1", func(t *testing.T) {
		t.Setenv("TARGET_POLICY", "")
		t.Setenv("ALLOW_PRIVATE_TARGETS", "1")
		if got := GetTargetPolicy(); got != PolicyHomelab {
			t.Errorf("GetTargetPolicy() = %v, want %v", got, PolicyHomelab)
		}
	})

	t.Run("legacy allow private true", func(t *testing.T) {
		t.Setenv("TARGET_POLICY", "")
		t.Setenv("ALLOW_PRIVATE_TARGETS", "true")
		if got := GetTargetPolicy(); got != PolicyHomelab {
			t.Errorf("GetTargetPolicy() = %v, want %v", got, PolicyHomelab)
		}
	})

	t.Run("legacy allow private yes", func(t *testing.T) {
		t.Setenv("TARGET_POLICY", "")
		t.Setenv("ALLOW_PRIVATE_TARGETS", "yes")
		if got := GetTargetPolicy(); got != PolicyHomelab {
			t.Errorf("GetTargetPolicy() = %v, want %v", got, PolicyHomelab)
		}
	})

	t.Run("default fallback to public", func(t *testing.T) {
		t.Setenv("TARGET_POLICY", "")
		t.Setenv("ALLOW_PRIVATE_TARGETS", "")
		if got := GetTargetPolicy(); got != PolicyPublic {
			t.Errorf("GetTargetPolicy() = %v, want %v", got, PolicyPublic)
		}
	})
}

func TestSSRF_AllowPrivateTargets(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")
	if AllowPrivateTargets() {
		t.Error("AllowPrivateTargets() should be false for public policy")
	}

	t.Setenv("TARGET_POLICY", "homelab")
	if !AllowPrivateTargets() {
		t.Error("AllowPrivateTargets() should be true for homelab policy")
	}

	t.Setenv("TARGET_POLICY", "unrestricted")
	if !AllowPrivateTargets() {
		t.Error("AllowPrivateTargets() should be true for unrestricted policy")
	}
}

func TestSSRF_NAT64_AllFormats(t *testing.T) {
	cases := []struct {
		ip         string
		policy     TargetPolicy
		restricted bool
	}{
		{"64:ff9b:1:100:0:a9fe:a9fe::", PolicyHomelab, true},
		{"64:ff9b:1:7f00:1::", PolicyHomelab, true},
		{"64:ff9b:1::808:808", PolicyHomelab, false},
		{"64:ff9b:1::808:808", PolicyPublic, true},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := IsRestrictedIPWithPolicy(addr, tc.policy); got != tc.restricted {
			t.Errorf("IsRestrictedIPWithPolicy(%s, %s) = %v; want %v", tc.ip, tc.policy, got, tc.restricted)
		}
	}
}

func TestSSRF_isPermanentlyRestricted(t *testing.T) {
	cases := []struct {
		input      string
		restricted bool
	}{
		{"127.0.0.1", true},
		{"0.0.0.0", true},
		{"169.254.1.1", true},
		{"100.100.100.200", true},
		{"::1", true},
		{"::", true},
		{"fe80::1", true},
		{"fd00:ec2::254", true},
		{"2001:db8::1", true},
		{"100::1", true},
		{"224.0.0.1", true},
		{"ff02::1", true},
		{"8.8.8.8", false},
		{"2606:4700:4700::1111", false},
	}

	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.input)
		if isPermanentlyRestricted(addr) != tc.restricted {
			t.Errorf("isPermanentlyRestricted(%s) = %v, want %v", tc.input, !tc.restricted, tc.restricted)
		}
	}

	if !isPermanentlyRestricted(netip.Addr{}) {
		t.Error("Invalid netip.Addr must be permanently restricted")
	}

	zoned, _ := netip.ParseAddr("fe80::1%eth0")
	if !isPermanentlyRestricted(zoned) {
		t.Error("Zoned address must be permanently restricted")
	}
}

func TestSSRF_IsRestrictedIPWithPolicy_Branches(t *testing.T) {
	t.Run("unrestricted policy", func(t *testing.T) {
		if !IsRestrictedIPWithPolicy(netip.Addr{}, PolicyUnrestricted) {
			t.Error("Invalid addr must be restricted even under unrestricted")
		}
		zoned, _ := netip.ParseAddr("fe80::1%eth0")
		if !IsRestrictedIPWithPolicy(zoned, PolicyUnrestricted) {
			t.Error("Zoned addr must be restricted even under unrestricted")
		}
		if IsRestrictedIPWithPolicy(netip.MustParseAddr("127.0.0.1"), PolicyUnrestricted) {
			t.Error("127.0.0.1 must be permitted under unrestricted")
		}
		if IsRestrictedIPWithPolicy(netip.MustParseAddr("10.0.0.1"), PolicyUnrestricted) {
			t.Error("10.0.0.1 must be permitted under unrestricted")
		}
	})

	t.Run("homelab policy IPv4", func(t *testing.T) {
		if !IsRestrictedIPWithPolicy(netip.MustParseAddr("127.0.0.1"), PolicyHomelab) {
			t.Error("127.0.0.1 must be restricted in homelab")
		}
		if IsRestrictedIPWithPolicy(netip.MustParseAddr("10.0.0.1"), PolicyHomelab) {
			t.Error("10.0.0.1 must be allowed in homelab")
		}
		if IsRestrictedIPWithPolicy(netip.MustParseAddr("192.168.1.1"), PolicyHomelab) {
			t.Error("192.168.1.1 must be allowed in homelab")
		}
	})

	t.Run("homelab policy IPv6 transitions", func(t *testing.T) {
		// IPv4 compat
		if !IsRestrictedIPWithPolicy(netip.MustParseAddr("::127.0.0.1"), PolicyHomelab) {
			t.Error("IPv4-compat loopback must be restricted in homelab")
		}
		if IsRestrictedIPWithPolicy(netip.MustParseAddr("::10.0.0.1"), PolicyHomelab) {
			t.Error("IPv4-compat private must be allowed in homelab")
		}

		// ISATAP (use non-link-local prefixes so checkTransitionV6 ISATAP branch runs)
		isatapLoopback := netip.MustParseAddr("fd00::0:5efe:127.0.0.1")
		if !IsRestrictedIPWithPolicy(isatapLoopback, PolicyHomelab) {
			t.Error("ISATAP loopback must be restricted in homelab")
		}
		isatapIMDS := netip.MustParseAddr("2001:4860::200:5efe:169.254.169.254")
		if !IsRestrictedIPWithPolicy(isatapIMDS, PolicyHomelab) {
			t.Error("ISATAP IMDS must be restricted in homelab")
		}
		isatapPrivate := netip.MustParseAddr("fd00::200:5efe:10.0.0.1")
		if IsRestrictedIPWithPolicy(isatapPrivate, PolicyHomelab) {
			t.Error("ISATAP ULA private must be allowed in homelab")
		}
		isatapPublicPrivate := netip.MustParseAddr("2001:4860::200:5efe:10.0.0.1")
		if !IsRestrictedIPWithPolicy(isatapPublicPrivate, PolicyPublic) {
			t.Error("ISATAP private must be restricted in public policy")
		}
		// RFC 9637 documentation prefix 3fff::/20
		if !IsRestrictedIPWithPolicy(netip.MustParseAddr("3fff::1"), PolicyPublic) {
			t.Error("RFC 9637 3fff::1 must be restricted in public policy")
		}

		// 6to4
		sixToFourLoopback := netip.MustParseAddr("2002:7f00:1::1")
		if !IsRestrictedIPWithPolicy(sixToFourLoopback, PolicyHomelab) {
			t.Error("6to4 loopback must be restricted in homelab")
		}
		sixToFourPrivate := netip.MustParseAddr("2002:a00:1::1")
		if IsRestrictedIPWithPolicy(sixToFourPrivate, PolicyHomelab) {
			t.Error("6to4 private must be allowed in homelab")
		}

		// Teredo
		teredoLoopbackServer := netip.MustParseAddr("2001:0:7f00:1::0")
		if !IsRestrictedIPWithPolicy(teredoLoopbackServer, PolicyHomelab) {
			t.Error("Teredo with loopback server must be restricted in homelab")
		}

		// NAT64 well known
		nat64WkLoopback := netip.MustParseAddr("64:ff9b::127.0.0.1")
		if !IsRestrictedIPWithPolicy(nat64WkLoopback, PolicyHomelab) {
			t.Error("NAT64 well-known loopback must be restricted in homelab")
		}
		nat64WkPrivate := netip.MustParseAddr("64:ff9b::10.0.0.1")
		if IsRestrictedIPWithPolicy(nat64WkPrivate, PolicyHomelab) {
			t.Error("NAT64 well-known private must be allowed in homelab")
		}

		// NAT64 local use /48
		nat64LocalZero := netip.MustParseAddr("64:ff9b:1::")
		if !IsRestrictedIPWithPolicy(nat64LocalZero, PolicyHomelab) {
			t.Error("NAT64 local-use zero must be restricted in homelab")
		}
		nat64LocalLoopback96 := netip.MustParseAddr("64:ff9b:1::127.0.0.1")
		if !IsRestrictedIPWithPolicy(nat64LocalLoopback96, PolicyHomelab) {
			t.Error("NAT64 local-use loopback96 must be restricted in homelab")
		}
		nat64LocalLoopback48 := netip.MustParseAddr("64:ff9b:1:7f00:1::")
		if !IsRestrictedIPWithPolicy(nat64LocalLoopback48, PolicyHomelab) {
			t.Error("NAT64 local-use loopback48 must be restricted in homelab")
		}
		nat64LocalPrivate := netip.MustParseAddr("64:ff9b:1::10.0.0.1")
		if IsRestrictedIPWithPolicy(nat64LocalPrivate, PolicyHomelab) {
			t.Error("NAT64 local-use private must be allowed in homelab")
		}

		// General IPv6 ULA permitted in homelab
		if IsRestrictedIPWithPolicy(netip.MustParseAddr("fc00::1"), PolicyHomelab) {
			t.Error("fc00::1 must be allowed in homelab")
		}
	})

	t.Run("public policy", func(t *testing.T) {
		publicCases := []struct {
			ip         string
			restricted bool
		}{
			{"127.0.0.1", true},
			{"10.0.0.1", true},
			{"100.64.0.1", true},
			{"198.18.0.1", true},
			{"192.0.2.1", true},
			{"198.51.100.1", true},
			{"203.0.113.1", true},
			{"240.0.0.1", true},
			{"0.1.2.3", true},
			{"100.100.100.200", true},
			{"64:ff9b:1::1.1.1.1", true},
			{"64:ff9b::1.1.1.1", false},
			{"64:ff9b::10.0.0.1", true},
			{"::127.0.0.1", true},
			{"::1.1.1.1", false},
			{"2002:7f00:1::1", true},
			{"2002:101:101::1", false},
			{"2001:0:7f00:1::0", true},
			{"2001:db8::1", true},
			{"100::1", true},
			{"fd00:ec2::254", true},
			{"1.1.1.1", false},
			{"8.8.8.8", false},
			{"2606:4700:4700::1111", false},
		}

		for _, tc := range publicCases {
			addr := netip.MustParseAddr(tc.ip)
			if got := IsRestrictedIPWithPolicy(addr, PolicyPublic); got != tc.restricted {
				t.Errorf("IsRestrictedIPWithPolicy(%s, public) = %v, want %v", tc.ip, got, tc.restricted)
			}
		}
	})
}

func TestSSRF_ParseLooseIPv4(t *testing.T) {
	invalid := []string{
		"",
		"   ",
		"1.2.3.4:80",
		"1.2.3.4.5",
		"1..2.3",
		"0xZZ",
		"088",
		"invalid",
		"4294967296",
		"256.1",
		"127.16777216",
		"256.0.1",
		"127.256.1",
		"127.0.65536",
		"127.0.0.256",
	}
	for _, s := range invalid {
		if _, ok := ParseLooseIPv4(s); ok {
			t.Errorf("ParseLooseIPv4(%q) should have failed", s)
		}
	}

	valid := []struct {
		input string
		want  string
	}{
		{"2130706433", "127.0.0.1"},
		{"0x7f000001", "127.0.0.1"},
		{"127.1", "127.0.0.1"},
		{"127.0.1", "127.0.0.1"},
		{"127.0.0.1", "127.0.0.1"},
		{"0177.0.0.1", "127.0.0.1"},
	}
	for _, tc := range valid {
		addr, ok := ParseLooseIPv4(tc.input)
		if !ok {
			t.Errorf("ParseLooseIPv4(%q) failed unexpectedly", tc.input)
			continue
		}
		if addr.String() != tc.want {
			t.Errorf("ParseLooseIPv4(%q) = %s, want %s", tc.input, addr.String(), tc.want)
		}
	}
}

func TestSSRF_IsSafeTarget(t *testing.T) {
	ctx := context.Background()

	// Format validation
	for _, inv := range []string{"", "   ", "http://google.com", "target with space", "target#hash", "target?query"} {
		if err := IsSafeTarget(ctx, inv); err == nil {
			t.Errorf("IsSafeTarget(%q) expected error, got nil", inv)
		}
	}

	// Unrestricted policy validation
	t.Setenv("TARGET_POLICY", "unrestricted")
	if err := IsSafeTarget(ctx, "127.0.0.1"); err != nil {
		t.Errorf("IsSafeTarget(127.0.0.1) under unrestricted expected nil, got %v", err)
	}

	// Public policy restrictions on raw and loose IP formats
	t.Setenv("TARGET_POLICY", "public")
	if err := IsSafeTarget(ctx, "0177.0.0.1"); !errors.Is(err, ErrRestrictedIP) {
		t.Errorf("IsSafeTarget(0177.0.0.1) expected ErrRestrictedIP, got %v", err)
	}
	if err := IsSafeTarget(ctx, "127.0.0.1"); !errors.Is(err, ErrRestrictedIP) {
		t.Errorf("IsSafeTarget(127.0.0.1) expected ErrRestrictedIP, got %v", err)
	}
	if err := IsSafeTarget(ctx, "1.1.1.1"); err != nil {
		t.Errorf("IsSafeTarget(1.1.1.1) expected nil, got %v", err)
	}

	origLookup := lookupNetIP
	lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		switch host {
		case "localhost":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		default:
			return nil, errors.New("no such host")
		}
	}
	t.Cleanup(func() { lookupNetIP = origLookup })

	// Resolution restriction on loopback
	if err := IsSafeTarget(ctx, "localhost"); err == nil {
		t.Error("IsSafeTarget(localhost) expected error, got nil")
	}

	// Unresolvable hostname handling
	if err := IsSafeTarget(ctx, "invalid-non-existent-domain-xyz987654.test"); err == nil {
		t.Error("IsSafeTarget for non-existent domain expected error, got nil")
	}
}

func TestSSRF_SSRFDialContext(t *testing.T) {
	origLookup := lookupNetIP
	lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		switch host {
		case "localhost":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		default:
			return nil, errors.New("no such host")
		}
	}
	t.Cleanup(func() { lookupNetIP = origLookup })

	ctx := context.Background()

	// Invalid target without port
	_, err := SSRFDialContext(ctx, "tcp", "invalid-no-port")
	if err == nil {
		t.Error("Expected error for invalid host port format")
	}

	// Blocked loose IPv4 under public policy
	t.Setenv("TARGET_POLICY", "public")
	_, err = SSRFDialContext(ctx, "tcp", "0177.0.0.1:80")
	if !errors.Is(err, ErrRestrictedIP) {
		t.Errorf("Expected ErrRestrictedIP for loose loopback, got %v", err)
	}

	// Blocked direct IP under public policy
	_, err = SSRFDialContext(ctx, "tcp", "127.0.0.1:80")
	if !errors.Is(err, ErrRestrictedIP) {
		t.Errorf("Expected ErrRestrictedIP for direct loopback, got %v", err)
	}

	// Blocked hostname resolving to loopback
	_, err = SSRFDialContext(ctx, "tcp", "localhost:80")
	if err == nil {
		t.Error("Expected error dialing localhost:80 under public policy")
	}

	// Hostname resolution error
	_, err = SSRFDialContext(ctx, "tcp", "invalid-non-existent-domain-xyz987654.test:80")
	if err == nil {
		t.Error("Expected error dialing non-existent domain")
	}

	// Target allowed under unrestricted policy attempts connection
	t.Setenv("TARGET_POLICY", "unrestricted")
	_, err = SSRFDialContext(ctx, "tcp", "127.0.0.1:59997")
	if err == nil {
		t.Error("Expected connection failure to inactive port, got nil")
	}
	if errors.Is(err, ErrRestrictedIP) {
		t.Errorf("SSRFDialContext should not block 127.0.0.1 under unrestricted policy")
	}
}
