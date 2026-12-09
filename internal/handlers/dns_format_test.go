package handlers

import (
	"net/netip"
	"testing"

	"codeberg.org/miekg/dns"
)

func TestFormatRR_Types(t *testing.T) {
	tests := []struct {
		name     string
		rr       dns.RR
		expected string
	}{
		{
			name:     "A record",
			rr:       &dns.A{Addr: netip.MustParseAddr("1.2.3.4")},
			expected: "1.2.3.4",
		},
		{
			name:     "AAAA record",
			rr:       &dns.AAAA{Addr: netip.MustParseAddr("2001:db8::1")},
			expected: "2001:db8::1",
		},
		{
			name:     "CNAME record",
			rr:       &dns.CNAME{Target: "target.example.com."},
			expected: "target.example.com",
		},
		{
			name:     "NS record",
			rr:       &dns.NS{Ns: "ns1.example.com."},
			expected: "ns1.example.com",
		},
		{
			name:     "PTR record",
			rr:       &dns.PTR{Ptr: "ptr.example.com."},
			expected: "ptr.example.com",
		},
		{
			name:     "TXT record",
			rr:       &dns.TXT{Txt: []string{"v=spf1", "-all"}},
			expected: "v=spf1 -all",
		},
		{
			name:     "MX record",
			rr:       &dns.MX{Preference: 10, Mx: "mail.example.com."},
			expected: "10 mail.example.com",
		},
		{
			name: "SOA record",
			rr: &dns.SOA{
				Ns:      "ns.example.com.",
				Mbox:    "admin.example.com.",
				Serial:  2026112401,
				Refresh: 3600,
				Retry:   600,
				Expire:  1209600,
				Minttl:  300,
			},
			expected: "ns.example.com admin.example.com 2026112401 3600 600 1209600 300",
		},
		{
			name:     "CAA record",
			rr:       &dns.CAA{Flag: 0, Tag: "issue", Value: "letsencrypt.org"},
			expected: `0 issue "letsencrypt.org"`,
		},
		{
			name:     "SRV record",
			rr:       &dns.SRV{Priority: 10, Weight: 20, Port: 5060, Target: "sip.example.com."},
			expected: "10 20 5060 sip.example.com",
		},
		{
			name:     "DNSKEY record",
			rr:       &dns.DNSKEY{Flags: 257, Protocol: 3, Algorithm: 13, PublicKey: "base64key"},
			expected: "257 3 13 base64key",
		},
		{
			name:     "DS record",
			rr:       &dns.DS{KeyTag: 12345, Algorithm: 13, DigestType: 2, Digest: "ABCDEF1234"},
			expected: "12345 13 2 ABCDEF1234",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := formatRR(tt.rr)
			if got != tt.expected {
				t.Fatalf("formatRR() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestParseArpaIP(t *testing.T) {
	ip4, ok := parseArpaIP("1.0.168.192.in-addr.arpa.")
	if !ok || ip4.String() != "192.168.0.1" {
		t.Fatalf("parseArpaIP ipv4 = (%v, %v); want 192.168.0.1", ip4, ok)
	}

	ip6, ok := parseArpaIP("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")
	if !ok || ip6.String() != "2001:db8::1" {
		t.Fatalf("parseArpaIP ipv6 = (%v, %v); want 2001:db8::1", ip6, ok)
	}

	if _, ok := parseArpaIP("not-arpa.example.com"); ok {
		t.Fatal("expected false for non-arpa fqdn")
	}
	if _, ok := parseArpaIP("10.in-addr.arpa"); ok {
		t.Fatal("expected parseArpaIP to return false for partial prefix 10.in-addr.arpa")
	}
}

func TestParseArpaPrefix(t *testing.T) {
	tests := []struct {
		fqdn string
		want string
		ok   bool
	}{
		{"10.in-addr.arpa", "10.0.0.0/8", true},
		{"168.192.in-addr.arpa.", "192.168.0.0/16", true},
		{"1.0.168.192.in-addr.arpa", "192.168.0.1/32", true},
		{"254.169.in-addr.arpa", "169.254.0.0/16", true},
		{"8.e.f.ip6.arpa", "fe80::/12", true},
		{"d.f.ip6.arpa", "fd00::/8", true},
		{"999.10.in-addr.arpa", "", false},
		{"invalid.in-addr.arpa", "", false},
		{"g.ip6.arpa", "", false},
	}
	for _, tc := range tests {
		p, ok := parseArpaPrefix(tc.fqdn)
		if ok != tc.ok {
			t.Errorf("parseArpaPrefix(%q) ok=%v, want %v (prefix=%v)", tc.fqdn, ok, tc.ok, p)
			continue
		}
		if ok && p.String() != tc.want {
			t.Errorf("parseArpaPrefix(%q) = %q, want %q", tc.fqdn, p.String(), tc.want)
		}
	}
}
