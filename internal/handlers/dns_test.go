package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/sudo-Penguin-Lalala/netcheck/internal/engine"
)

func TestDnsHandler_A_Record(t *testing.T) {
	requireLive(t)
	body := []byte(`{"host": "one.one.one.one", "type": "A"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	DnsHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var res struct {
		Records  []string `json:"records"`
		TTL      uint32   `json:"ttl"`
		Resolver string   `json:"resolver"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("Failed to decode DNS response: %v", err)
	}

	if len(res.Records) == 0 {
		t.Fatal("Expected at least one A record for one.one.one.one")
	}

	found := false
	for _, r := range res.Records {
		if r == "1.1.1.1" || r == "1.0.0.1" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Expected 1.1.1.1 in records, got %v", res.Records)
	}
}

func TestDnsHandler_NXDOMAIN(t *testing.T) {
	requireLive(t)
	body := []byte(`{"host": "this-domain-definitely-does-not-exist-123456789.com", "type": "A"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	DnsHandler(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected status 400 for NXDOMAIN, got %d", rec.Code)
	}

	var res map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res["error"] != "nxdomain" {
		t.Errorf("Expected error 'nxdomain', got %q", res["error"])
	}
}

func TestRdnsHandler(t *testing.T) {
	requireLive(t)
	body := []byte(`{"ip": "1.1.1.1"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/rdns", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	RdnsHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected status 200 for rDNS 1.1.1.1, got %d: %s", rec.Code, rec.Body.String())
	}

	var res struct {
		IP       string `json:"ip"`
		Hostname string `json:"hostname"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("Failed to decode rDNS response: %v", err)
	}

	if res.Hostname != "one.one.one.one" {
		t.Errorf("Expected hostname 'one.one.one.one', got %q", res.Hostname)
	}
}

func TestValidateResolverSecurity_PinnedIP(t *testing.T) {
	ctx := t.Context()

	pinned, err := validateResolverSecurity(ctx, "8.8.8.8:53")
	if err != nil {
		t.Fatalf("Unexpected error for 8.8.8.8:53: %v", err)
	}
	if pinned != "8.8.8.8:53" {
		t.Errorf("Expected '8.8.8.8:53', got %q", pinned)
	}

	_, err = validateResolverSecurity(ctx, "127.0.0.1:53")
	if err == nil {
		t.Fatal("Expected error for loopback resolver 127.0.0.1:53, got nil")
	}

	if liveTestsEnabled() {
		resolved, err := validateResolverSecurity(ctx, "one.one.one.one:53")
		if err != nil {
			t.Fatalf("Failed to resolve one.one.one.one:53: %v", err)
		}
		host, port, err := net.SplitHostPort(resolved)
		if err != nil {
			t.Fatalf("Returned address %q is not host:port: %v", resolved, err)
		}
		if port != "53" {
			t.Errorf("Expected port 53, got %q", port)
		}
		if _, err := netip.ParseAddr(host); err != nil {
			t.Errorf("Returned host %q is not a pinned IP literal (DNS Rebinding risk): %v", host, err)
		}
	}
}

func TestRdnsHandler_SSRF_Blocked(t *testing.T) {
	body := []byte(`{"ip": "1.1.1.1", "server": "127.0.0.1:53"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/rdns", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	RdnsHandler(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("Expected status 403 Forbidden for loopback resolver, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestDnsHandler_NODATA(t *testing.T) {
	requireLive(t)
	body := []byte(`{"host": "one.one.one.one", "type": "SRV"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	DnsHandler(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected status 400 for NODATA, got %d", rec.Code)
	}

	var res map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if res["error"] != "no_answer" {
		t.Errorf("Expected error 'no_answer', got %q", res["error"])
	}
}

func TestNormalizeResolver(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"8.8.8.8", "8.8.8.8:53"},
		{"8.8.8.8:53", "8.8.8.8:53"},
		{"2606:4700:4700::1111", "[2606:4700:4700::1111]:53"},
		{"[2606:4700:4700::1111]", "[2606:4700:4700::1111]:53"},
		{"[2606:4700:4700::1111]:53", "[2606:4700:4700::1111]:53"},
		{"dns.google", "dns.google:53"},
		{"dns.google:853", "dns.google:853"},
	}

	for _, tc := range tests {
		got := normalizeResolver(tc.input)
		if got != tc.expected {
			t.Errorf("normalizeResolver(%q) = %q; want %q", tc.input, got, tc.expected)
		}
	}
}

func TestNormalizeResolver_IPv6NumericTail(t *testing.T) {
	got := normalizeResolver("2606:4700::1111:53")
	if got != "[2606:4700::1111:53]:53" {
		t.Errorf("normalizeResolver(2606:4700::1111:53) = %q; want [2606:4700::1111:53]:53", got)
	}
}

func TestRdnsHandler_PrivateIP_Forbidden(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")
	body := []byte(`{"ip": "10.0.0.1"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/rdns", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	RdnsHandler(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("Expected status 403 Forbidden for private target, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestValidateResolverSecurity_PolicyHomelab(t *testing.T) {
	t.Setenv("TARGET_POLICY", "homelab")
	ctx := t.Context()

	// In homelab, private LAN resolver 192.168.1.1:53 is allowed
	pinned, err := validateResolverSecurity(ctx, "192.168.1.1:53")
	if err != nil {
		t.Fatalf("Expected 192.168.1.1:53 to be allowed in homelab, got error: %v", err)
	}
	if pinned != "192.168.1.1:53" {
		t.Errorf("Expected '192.168.1.1:53', got %q", pinned)
	}

	// But loopback 127.0.0.1:53 is permanently blocked in homelab
	_, err = validateResolverSecurity(ctx, "127.0.0.1:53")
	if err == nil {
		t.Fatal("Expected error for loopback 127.0.0.1:53 in homelab, got nil")
	}

	// Link-local 169.254.169.254:53 is permanently blocked in homelab
	_, err = validateResolverSecurity(ctx, "169.254.169.254:53")
	if err == nil {
		t.Fatal("Expected error for link-local 169.254.169.254:53 in homelab, got nil")
	}

	// Alibaba IMDS 100.100.100.200:53 is permanently blocked in homelab
	_, err = validateResolverSecurity(ctx, "100.100.100.200:53")
	if err == nil {
		t.Fatal("Expected error for Alibaba IMDS 100.100.100.200:53 in homelab, got nil")
	}
}

func TestDnsHandler_PolicyPublic_SplitHorizonAndArpa(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")

	blockedCases := []struct {
		host  string
		rtype string
	}{
		{"router.home.arpa", "A"},
		{"printer.lan", "A"},
		{"intranet.corp", "A"},
		{"nas.home", "A"},
		{"1.0.0.127.in-addr.arpa", "TXT"},
		{"1.0.0.127.in-addr.arpa", "SOA"},
	}

	for _, tc := range blockedCases {
		body, _ := json.Marshal(map[string]string{"host": tc.host, "type": tc.rtype})
		req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		DnsHandler(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("host=%q type=%q: got %d, want 403 Forbidden: %s", tc.host, tc.rtype, rec.Code, rec.Body.String())
		}
	}

	// Public IPv6 literal should return 400 Bad Request, not 403 Forbidden
	body := []byte(`{"host": "2606:4700:4700::1111", "type": "A"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	DnsHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("public IPv6 literal in DnsHandler: got %d, want 400 Bad Request: %s", rec.Code, rec.Body.String())
	}
}

func TestHandleError_SanitizesDNSError(t *testing.T) {
	rec := httptest.NewRecorder()
	dnsErr := &net.DNSError{
		Err:    "no such host",
		Name:   "nonexistent.example",
		Server: "192.168.99.99:53",
	}
	HandleError(rec, dnsErr)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", rec.Code)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("192.168.99.99")) {
		t.Fatalf("expected resolver IP to be redacted from 502 body, got: %s", rec.Body.String())
	}
}

func TestValidateResolverWithSNI(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")
	ctx := t.Context()

	addr, sni, err := validateResolverWithSNI(ctx, "8.8.8.8:853")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if addr != "8.8.8.8:853" || sni != "" {
		t.Fatalf("expected (8.8.8.8:853, \"\"), got (%q, %q)", addr, sni)
	}

	addr6, sni6, err := validateResolverWithSNI(ctx, "[2606:4700:4700::1111]:853")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if addr6 != "[2606:4700:4700::1111]:853" || sni6 != "" {
		t.Fatalf("expected ([2606:4700:4700::1111]:853, \"\"), got (%q, %q)", addr6, sni6)
	}

	t.Setenv("TARGET_POLICY", "unrestricted")
	addrH, sniH, err := validateResolverWithSNI(ctx, "dot.example.test:853")
	if err != nil {
		t.Fatalf("unexpected error in unrestricted mode: %v", err)
	}
	if addrH != "dot.example.test:853" || sniH != "dot.example.test" {
		t.Fatalf("expected (dot.example.test:853, dot.example.test), got (%q, %q)", addrH, sniH)
	}
}

func TestDnsAndRdnsHandler_SanitizesResolverValidationError(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")
	orig := dnsResolverLookupNetIP
	dnsResolverLookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return nil, errors.New("lookup " + host + ": no such host")
	}
	t.Cleanup(func() { dnsResolverLookupNetIP = orig })

	t.Run("DnsHandler_UnresolvableServer", func(t *testing.T) {
		body := []byte(`{"host":"example.com","type":"A","server":"nonexistent-resolver-xyz.invalid:53"}`)
		req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		DnsHandler(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
		}
		respBody := rec.Body.String()
		for _, leak := range []string{"lookup ", "no such host", ":53", "nonexistent-resolver-xyz.invalid"} {
			if strings.Contains(respBody, leak) {
				t.Fatalf("response leaked internal DNS resolver details (%q): %s", leak, respBody)
			}
		}
		if !strings.Contains(respBody, "Invalid DNS resolver: unable to validate or resolve server") {
			t.Fatalf("expected generic sanitized message, got: %s", respBody)
		}
	})

	t.Run("RdnsHandler_UnresolvableServer", func(t *testing.T) {
		body := []byte(`{"ip":"8.8.8.8","server":"nonexistent-resolver-xyz.invalid:53"}`)
		req := httptest.NewRequest(http.MethodPost, "/api/rdns", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		RdnsHandler(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
		}
		respBody := rec.Body.String()
		for _, leak := range []string{"lookup ", "no such host", ":53", "nonexistent-resolver-xyz.invalid"} {
			if strings.Contains(respBody, leak) {
				t.Fatalf("response leaked internal DNS resolver details (%q): %s", leak, respBody)
			}
		}
		if !strings.Contains(respBody, "Invalid DNS resolver: unable to validate or resolve server") {
			t.Fatalf("expected generic sanitized message, got: %s", respBody)
		}
	})

	t.Run("InvalidPort_And_RestrictedIP", func(t *testing.T) {
		reqPort := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader([]byte(`{"host":"example.com","server":"8.8.8.8:6379"}`)))
		reqPort.Header.Set("Content-Type", "application/json")
		recPort := httptest.NewRecorder()
		DnsHandler(recPort, reqPort)
		if recPort.Code != http.StatusBadRequest || !strings.Contains(recPort.Body.String(), "only 53 or 853 allowed") {
			t.Fatalf("expected 400 invalid port message, got %d: %s", recPort.Code, recPort.Body.String())
		}

		reqPriv := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader([]byte(`{"host":"example.com","server":"127.0.0.1:53"}`)))
		reqPriv.Header.Set("Content-Type", "application/json")
		recPriv := httptest.NewRecorder()
		DnsHandler(recPriv, reqPriv)
		if recPriv.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for 127.0.0.1:53, got %d: %s", recPriv.Code, recPriv.Body.String())
		}
	})
}

func TestDnsHandler_ArpaZones_PolicyPublicAndHomelab(t *testing.T) {
	t.Run("PolicyPublic_BlocksPartialAndFullArpa", func(t *testing.T) {
		t.Setenv("TARGET_POLICY", "public")
		blocked := []string{
			"10.in-addr.arpa",
			"168.192.in-addr.arpa",
			"16.172.in-addr.arpa",
			"64.100.in-addr.arpa",
			"127.in-addr.arpa",
			"0.in-addr.arpa",
			"254.169.in-addr.arpa",
			"8.e.f.ip6.arpa",
			"d.f.ip6.arpa",
		}
		for _, host := range blocked {
			body, _ := json.Marshal(map[string]string{"host": host, "type": "PTR"})
			req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			DnsHandler(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("PolicyPublic: host=%q got %d, want 403 Forbidden: %s", host, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("PolicyHomelab_BlocksLoopbackLinkLocalIMDSArpa", func(t *testing.T) {
		t.Setenv("TARGET_POLICY", "homelab")
		permanentlyBlocked := []string{
			"127.in-addr.arpa",
			"1.0.0.127.in-addr.arpa",
			"0.in-addr.arpa",
			"254.169.in-addr.arpa",
			"254.169.254.169.in-addr.arpa",
			"200.100.100.100.in-addr.arpa",
			"16.129.63.168.in-addr.arpa",
			"8.e.f.ip6.arpa",
		}
		for _, host := range permanentlyBlocked {
			body, _ := json.Marshal(map[string]string{"host": host, "type": "PTR"})
			req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			DnsHandler(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("PolicyHomelab: host=%q got %d, want 403 Forbidden: %s", host, rec.Code, rec.Body.String())
			}
		}

		// Private LAN arpa zones should pass SSRF policy in homelab (fail later on unreachable/unconfigured server, not 403).
		for _, allowed := range []string{"10.in-addr.arpa", "168.192.in-addr.arpa"} {
			p, ok := parseArpaPrefix(allowed)
			if !ok || engine.IsRestrictedIPWithPolicy(p.Addr(), engine.PolicyHomelab) {
				t.Errorf("PolicyHomelab should allow %q (prefix=%v, ok=%v)", allowed, p, ok)
			}
		}
	})
}

func TestValidateResolverWithSNI_InternalHostnames_PolicyPublicVsHomelab(t *testing.T) {
	ctx := t.Context()
	t.Setenv("TARGET_POLICY", "public")

	for _, srv := range []string{
		"localhost:53",
		"db-master:53",
		"dns.local:53",
		"resolver.internal:853",
		"dns.HOME.ARPA.:53",
		"gw.lan:53",
		"box.home:53",
		"dc.corp:53",
	} {
		_, _, err := validateResolverWithSNI(ctx, srv)
		if !errors.Is(err, engine.ErrRestrictedIP) {
			t.Errorf("PolicyPublic: validateResolverWithSNI(%q) err = %v, want ErrRestrictedIP", srv, err)
		}
	}

	orig := dnsResolverLookupNetIP
	dnsResolverLookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return nil, errors.New("no such host")
	}
	t.Cleanup(func() { dnsResolverLookupNetIP = orig })

	t.Setenv("TARGET_POLICY", "homelab")
	_, _, err := validateResolverWithSNI(ctx, "nonexistent-homelab-dns.lan:53")
	if errors.Is(err, engine.ErrRestrictedIP) {
		t.Errorf("PolicyHomelab must not reject .lan via IsInternalHostname, got ErrRestrictedIP: %v", err)
	}
}

func TestRdnsHandler_And_IPLookupHandler_ZoneID_Returns403(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")

	for _, ip := range []string{
		"fe80::1%eth0",
		"2001:4860:4860::8888%eth0",
		"[2001:4860:4860::8888%25eth0]",
	} {
		body, _ := json.Marshal(map[string]string{"ip": ip})
		req := httptest.NewRequest(http.MethodPost, "/api/rdns", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		RdnsHandler(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("RdnsHandler(%q): got %d, want 403 Forbidden: %s", ip, rec.Code, rec.Body.String())
		}
	}

	for _, ip := range []string{
		"fe80::1%eth0",
		"2001:4860:4860::8888%eth0",
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/ip-lookup?ip="+url.QueryEscape(ip), nil)
		rec := httptest.NewRecorder()
		IPLookupHandler(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("IPLookupHandler(%q): got %d, want 403 Forbidden: %s", ip, rec.Code, rec.Body.String())
		}
	}
}
