package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtractClientIP_Defaults_FailClosed(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "")
	t.Setenv("TRUST_CF_HEADER", "")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("CF-Connecting-IP", "203.0.113.50")
	req.Header.Set("X-Forwarded-For", "203.0.113.55")
	if ip := ExtractClientIP(req); ip != "127.0.0.1" {
		t.Fatalf("expected fail-closed 127.0.0.1 when TRUSTED_PROXIES is empty, got %s", ip)
	}

	reqDocker := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDocker.RemoteAddr = "172.17.0.1:54321"
	reqDocker.Header.Set("CF-Connecting-IP", "203.0.113.52")
	if ip := ExtractClientIP(reqDocker); ip != "172.17.0.1" {
		t.Fatalf("expected fail-closed 172.17.0.1 when TRUSTED_PROXIES is empty, got %s", ip)
	}
}

func TestExtractClientIP_Wildcard(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "*")
	t.Setenv("TRUST_CF_HEADER", "1")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.99:54321"
	req.Header.Set("CF-Connecting-IP", "203.0.113.99")
	if ip := ExtractClientIP(req); ip != "203.0.113.99" {
		t.Fatalf("expected 203.0.113.99 with wildcard proxy and TRUST_CF_HEADER=1, got %s", ip)
	}
}

func TestExtractClientIP_HeadersPrecedence(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1,10.0.0.1")
	t.Setenv("TRUST_CF_HEADER", "1")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("CF-Connecting-IP", "203.0.113.1")
	req.Header.Set("X-Forwarded-For", "203.0.113.2, 10.0.0.1")
	if ip := ExtractClientIP(req); ip != "203.0.113.1" {
		t.Fatalf("expected CF-Connecting-IP to take precedence when TRUST_CF_HEADER=1, got %s", ip)
	}

	t.Setenv("TRUST_CF_HEADER", "0")
	reqNoCF := httptest.NewRequest(http.MethodGet, "/", nil)
	reqNoCF.RemoteAddr = "127.0.0.1:54321"
	reqNoCF.Header.Set("CF-Connecting-IP", "203.0.113.1")
	reqNoCF.Header.Set("X-Forwarded-For", "203.0.113.2, 10.0.0.1")
	if ip := ExtractClientIP(reqNoCF); ip != "203.0.113.2" {
		t.Fatalf("expected CF-Connecting-IP ignored when TRUST_CF_HEADER=0, got %s", ip)
	}

	reqMultiXFF := httptest.NewRequest(http.MethodGet, "/", nil)
	reqMultiXFF.RemoteAddr = "10.0.0.1:54321"
	reqMultiXFF.Header.Add("X-Forwarded-For", "1.1.1.1")
	reqMultiXFF.Header.Add("X-Forwarded-For", "198.51.100.77")
	if ip := ExtractClientIP(reqMultiXFF); ip != "198.51.100.77" {
		t.Fatalf("expected rightmost untrusted IP 198.51.100.77 across multi-header XFF, got %s", ip)
	}

	reqAllTrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqAllTrusted.RemoteAddr = "10.0.0.1:54321"
	reqAllTrusted.Header.Set("X-Forwarded-For", "127.0.0.1, 10.0.0.1")
	if ip := ExtractClientIP(reqAllTrusted); ip != "10.0.0.1" {
		t.Fatalf("expected fallback to peer 10.0.0.1 (never parts[0] 127.0.0.1), got %s", ip)
	}

	// Malformed rightmost/middle XFF entry must fail-closed to remoteHost
	reqBadXFF := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBadXFF.RemoteAddr = "10.0.0.1:54321"
	reqBadXFF.Header.Set("X-Forwarded-For", "203.0.113.9, garbage, 10.0.0.1")
	if ip := ExtractClientIP(reqBadXFF); ip != "10.0.0.1" {
		t.Fatalf("expected fail-closed 10.0.0.1 on malformed XFF entry, got %s", ip)
	}

	// Duplicate X-Real-IP headers must be ignored
	reqMultiXRI := httptest.NewRequest(http.MethodGet, "/", nil)
	reqMultiXRI.RemoteAddr = "10.0.0.1:54321"
	reqMultiXRI.Header.Add("X-Real-IP", "203.0.113.10")
	reqMultiXRI.Header.Add("X-Real-IP", "203.0.113.11")
	if ip := ExtractClientIP(reqMultiXRI); ip != "10.0.0.1" {
		t.Fatalf("expected duplicate X-Real-IP headers to be ignored, got %s", ip)
	}

	// Wildcard TRUSTED_PROXIES=* must preserve rightmost XFF client IP and never fall through to spoofed X-Real-IP
	t.Setenv("TRUSTED_PROXIES", "*")
	reqWildcard := httptest.NewRequest(http.MethodGet, "/", nil)
	reqWildcard.RemoteAddr = "10.0.0.1:54321"
	reqWildcard.Header.Set("X-Forwarded-For", "203.0.113.10, 198.51.100.7")
	reqWildcard.Header.Set("X-Real-IP", "192.0.2.99")
	if ip := ExtractClientIP(reqWildcard); ip != "198.51.100.7" {
		t.Fatalf("expected rightmost XFF 198.51.100.7 under TRUSTED_PROXIES=*, got %s", ip)
	}
}

func TestExtractClientIP_RejectsShort4In6CIDR(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "::ffff:0.0.0.0/0,::ffff:10.0.0.0/24")
	t.Setenv("TRUST_CF_HEADER", "1")

	for _, remote := range []string{"1.2.3.4:54321", "10.0.0.1:54321"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = remote
		req.Header.Set("CF-Connecting-IP", "203.0.113.88")
		req.Header.Set("X-Forwarded-For", "203.0.113.89")
		want, _, _ := strings.Cut(remote, ":")
		if got := ExtractClientIP(req); got != want {
			t.Fatalf("remote=%s: short 4in6 CIDR must be ignored, got %s want %s", remote, got, want)
		}
	}
}
