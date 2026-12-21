package engine

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestIsRestrictedIP(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")

	tests := []struct {
		ip         string
		restricted bool
	}{
		// IPv4 Private & Loopback
		{"127.0.0.1", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"192.168.1.1", true},
		{"169.254.1.1", true}, // Link-local
		{"100.64.0.1", true},  // CGNAT
		{"0.0.0.0", true},     // Unspecified
		{"224.0.0.1", true},   // Multicast

		// Cloud Metadata
		{"100.100.100.200", true}, // Alibaba IMDS
		{"fd00:ec2::254", true},   // AWS IMDSv2

		// IPv6 Private & Loopback
		{"::1", true},
		{"::", true},
		{"fc00::1", true},     // ULA
		{"fe80::1", true},     // Link-local
		{"ff02::1", true},     // Multicast
		{"2001:db8::1", true}, // Documentation

		// IPv4-mapped IPv6
		{"::ffff:127.0.0.1", true},
		{"::ffff:192.168.1.1", true},
		{"::ffff:10.0.0.1", true},
		{"::ffff:100.100.100.200", true},

		// NAT64 and 6to4
		{"64:ff9b::127.0.0.1", true},
		{"64:ff9b:1::10.0.0.1", true}, // Local-use NAT64 unconditionally blocked in public
		{"64:ff9b:1::1.1.1.1", true},  // Local-use NAT64 unconditionally blocked in public
		{"2002:7f00:1::1", true},
		{"2002:a00:1::1", true},

		// Scoped IPv6 zones
		{"fe80::1%eth0", true},
		{"2001:4860:4860::8888%eth0", true},

		// Public IPs
		{"1.1.1.1", false},
		{"8.8.8.8", false},
		{"9.9.9.9", false},
		{"2606:4700:4700::1111", false},
		{"2001:4860:4860::8888", false},
	}

	for _, tt := range tests {
		addr, err := netip.ParseAddr(tt.ip)
		if err != nil {
			t.Fatalf("Failed to parse IP %s: %v", tt.ip, err)
		}
		got := IsRestrictedIP(addr)
		if got != tt.restricted {
			t.Errorf("IsRestrictedIP(%s) = %v; want %v", tt.ip, got, tt.restricted)
		}
	}
}

func TestIsRestrictedIP_Homelab(t *testing.T) {
	t.Setenv("TARGET_POLICY", "homelab")

	tests := []struct {
		name       string
		ip         string
		restricted bool
	}{
		// Allowed in Homelab: RFC 1918, ULA, CGNAT
		{"RFC1918_10", "10.0.0.1", false},
		{"RFC1918_172", "172.16.0.1", false},
		{"RFC1918_192", "192.168.1.1", false},
		{"CGNAT", "100.64.0.1", false},
		{"ULA_fc00", "fc00::1", false},
		{"ULA_fd00_custom", "fd12:3456:789a::1", false},
		{"Public_DNS", "1.1.1.1", false},

		// PERMANENT BLOCKS: Loopback, Link-Local, Cloud Metadata, Multicast, 0.0.0.0
		{"Permanent_LoopbackV4", "127.0.0.1", true},
		{"Permanent_LoopbackV4_Subnet", "127.0.0.53", true},
		{"Permanent_LoopbackV6", "::1", true},
		{"Permanent_LinkLocalV4", "169.254.169.254", true},
		{"Permanent_LinkLocalV4_Random", "169.254.1.1", true},
		{"Permanent_LinkLocalV6", "fe80::1", true},
		{"Permanent_ThisNetwork", "0.0.0.0", true},
		{"Permanent_MulticastV4", "224.0.0.1", true},
		{"Permanent_MulticastV6", "ff02::1", true},
		{"Permanent_Alibaba_IMDS", "100.100.100.200", true},
		{"Permanent_AWS_IMDSv2", "fd00:ec2::254", true},

		// IPv4-mapped IPv6 permanent blocks
		{"Mapped_Loopback", "::ffff:127.0.0.1", true},
		{"Mapped_IMDS", "::ffff:169.254.169.254", true},
		{"Mapped_Alibaba", "::ffff:100.100.100.200", true},
		{"Mapped_RFC1918", "::ffff:192.168.1.1", false}, // RFC1918 mapped is allowed in homelab
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := netip.ParseAddr(tc.ip)
			if err != nil {
				t.Fatalf("Failed to parse IP %s: %v", tc.ip, err)
			}
			got := IsRestrictedIP(addr)
			if got != tc.restricted {
				t.Errorf("Homelab IsRestrictedIP(%s) = %v; want %v", tc.ip, got, tc.restricted)
			}
		})
	}
}

func TestIsRestrictedIP_Homelab_NAT64_Conformance(t *testing.T) {
	t.Setenv("TARGET_POLICY", "homelab")

	// 64:ff9b:1::/48 with RFC 6052 /48 embedding 127.0.0.1 in bytes 6,7,9,10:
	// Prefix: 64:ff9b:0001
	// Octets: 6=127 (0x7f), 7=0 (0x00), 8=0 (u), 9=0 (0x00), 10=1 (0x01)
	// Form: 64:ff9b:1:7f00:1::1
	b := [16]byte{
		0x00, 0x64, 0xff, 0x9b,
		0x00, 0x01,
		0x7f, 0x00, // 127.0
		0x00,       // reserved
		0x00, 0x01, // .0.1 -> 127.0.0.1
		0x00, 0x00, 0x00, 0x00, 0x00,
	}
	nat64_48_loopback := netip.AddrFrom16(b)
	if !IsRestrictedIP(nat64_48_loopback) {
		t.Errorf("Expected NAT64 /48 with loopback to be restricted in homelab, got false")
	}

	// 64:ff9b:1::/48 with RFC 6052 /48 embedding 192.168.1.1 (allowed RFC 1918 in homelab):
	bAllowed := [16]byte{
		0x00, 0x64, 0xff, 0x9b,
		0x00, 0x01,
		0xc0, 0xa8, // 192.168
		0x00,       // reserved
		0x01, 0x01, // .1.1 -> 192.168.1.1
		0x00, 0x00, 0x00, 0x00, 0x00,
	}
	nat64_48_lan := netip.AddrFrom16(bAllowed)
	if IsRestrictedIP(nat64_48_lan) {
		t.Errorf("Expected NAT64 /48 with RFC 1918 to be allowed in homelab, got true")
	}
}

func TestGetTargetPolicy_Resolution(t *testing.T) {
	cases := []struct {
		name         string
		targetPolicy string
		allowPrivate string
		want         TargetPolicy
	}{
		{"DefaultPublic", "", "", PolicyPublic},
		{"ExplicitPublic", "public", "", PolicyPublic},
		{"ExplicitHomelab", "homelab", "", PolicyHomelab},
		{"ExplicitUnrestricted", "unrestricted", "", PolicyUnrestricted},
		{"Legacy1_MapsToHomelab", "", "1", PolicyHomelab},
		{"LegacyTrue_MapsToHomelab", "", "true", PolicyHomelab},
		{"LegacyYes_MapsToHomelab", "", "yes", PolicyHomelab},
		{"TargetPolicyPrecedenceOverLegacy", "public", "1", PolicyPublic},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TARGET_POLICY", tc.targetPolicy)
			t.Setenv("ALLOW_PRIVATE_TARGETS", tc.allowPrivate)
			got := GetTargetPolicy()
			if got != tc.want {
				t.Errorf("GetTargetPolicy() = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestSSRFDialContext_BlocksPrivate(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")

	ctx := context.Background()

	_, err := SSRFDialContext(ctx, "tcp", "127.0.0.1:80")
	if err == nil {
		t.Fatal("Expected error dialing 127.0.0.1, got nil")
	}

	_, err = SSRFDialContext(ctx, "tcp", "localhost:80")
	if err == nil {
		t.Fatal("Expected error dialing localhost, got nil")
	}
}

func TestNormalizeLocation(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"", "world"},
		{"world", "world"},
		{"WORLD", "world"},
		{"as", "AS"},
		{"eu", "EU"},
		{"na", "NA"},
		{"invalid", "world"},
	}

	for _, tt := range tests {
		got := NormalizeLocation(tt.input)
		if got != tt.want {
			t.Errorf("NormalizeLocation(%q) = %q; want %q", tt.input, got, tt.want)
		}
	}
}

func TestIsRestrictedIPWithPolicy_SpecialV6Ranges(t *testing.T) {
	publicBlocked := []string{
		"::ffff:0:127.0.0.1",
		"::ffff:0:8.8.8.8",
		"2001:2::1",
		"2001:10::1",
		"2001:20::1",
		"3ffe::1",
	}
	for _, s := range publicBlocked {
		addr := netip.MustParseAddr(s)
		if !IsRestrictedIPWithPolicy(addr, PolicyPublic) {
			t.Errorf("expected %s to be restricted under PolicyPublic", s)
		}
	}

	if !IsRestrictedIPWithPolicy(netip.MustParseAddr("::ffff:0:127.0.0.1"), PolicyHomelab) {
		t.Error("expected SIIT loopback ::ffff:0:127.0.0.1 to be restricted under PolicyHomelab")
	}
	if IsRestrictedIPWithPolicy(netip.MustParseAddr("::ffff:0:192.168.1.10"), PolicyHomelab) {
		t.Error("expected SIIT LAN ::ffff:0:192.168.1.10 to be allowed under PolicyHomelab")
	}
}

func TestIsInternalHostname_And_HasInternalDNSSuffix(t *testing.T) {
	suffixCases := []struct {
		host       string
		wantSuffix bool
		wantIntern bool
	}{
		{"nas.local", true, true},
		{"NAS.LOCAL.", true, true},
		{"api.internal", true, true},
		{"router.home.arpa", true, true},
		{"dev.localhost.", true, true},
		{"box.localdomain", true, true},
		{"printer.lan", true, true},
		{"server.home", true, true},
		{"git.corp", true, true},
		{"localhost", false, true},
		{"DB-MASTER.", false, true},
		{"", false, false},
		{".", false, false},
		{"example.com", false, false},
		{"my.internal.example.com", false, false},
	}

	for _, tc := range suffixCases {
		if got := HasInternalDNSSuffix(tc.host); got != tc.wantSuffix {
			t.Errorf("HasInternalDNSSuffix(%q) = %v, want %v", tc.host, got, tc.wantSuffix)
		}
		if got := IsInternalHostname(tc.host); got != tc.wantIntern {
			t.Errorf("IsInternalHostname(%q) = %v, want %v", tc.host, got, tc.wantIntern)
		}
	}
}

func TestIsSafeTarget_InternalHostnames_PolicyPublicVsHomelab(t *testing.T) {
	ctx := context.Background()
	internalHosts := []string{
		"db-master",
		"localhost",
		"nas.local",
		"api.internal",
		"router.home.arpa.",
		"app.localhost",
		"host.localdomain",
		"printer.lan",
		"server.home",
		"intranet.corp",
	}

	t.Setenv("TARGET_POLICY", "public")
	for _, host := range internalHosts {
		if err := IsSafeTarget(ctx, host); !errors.Is(err, ErrRestrictedIP) {
			t.Errorf("PolicyPublic: IsSafeTarget(%q) = %v, want ErrRestrictedIP", host, err)
		}
	}

	origLookup := lookupNetIP
	lookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return nil, errors.New("no such host")
	}
	t.Cleanup(func() { lookupNetIP = origLookup })

	t.Setenv("TARGET_POLICY", "homelab")
	if err := IsSafeTarget(ctx, "nonexistent-homelab-host-xyz.lan"); errors.Is(err, ErrRestrictedIP) {
		t.Errorf("PolicyHomelab must not block .lan via IsInternalHostname, got ErrRestrictedIP: %v", err)
	}
}
