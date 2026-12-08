package middleware

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func FuzzExtractClientIP(f *testing.F) {
	seeds := []struct {
		mode       byte
		remoteAddr string
		cfIP       string
		xff        string
		xRealIP    string
	}{
		{0, "127.0.0.1:54321", "203.0.113.1", "198.51.100.1, 10.0.0.1", "192.0.2.60"},
		{1, "127.0.0.1:54321", "203.0.113.1", "198.51.100.1, 10.0.0.1", "192.0.2.60"},
		{3, "127.0.0.1:54321", "203.0.113.1", "198.51.100.1, 10.0.0.1", "192.0.2.60"},
		{3, "[::1]:54321", "203.0.113.2", "", ""},
		{1, "198.51.100.99:12345", "1.1.1.1", "8.8.8.8", "9.9.9.9"},
		{1, "172.17.0.1:54321", "", "203.0.113.5", ""},
		{0, "", "", "", ""},
		{3, "invalid-ip", "malformed", "not, an, ip", "[::1]:1234"},
		{1, "10.0.0.1:80", "::ffff:192.0.2.1", "::1, 127.0.0.1", ""},
		{3, "192.168.1.1:8080", "0177.0.0.1", "0x7f000001", "203.0.113.99"},
	}

	for _, s := range seeds {
		f.Add(s.mode, s.remoteAddr, s.cfIP, s.xff, s.xRealIP)
	}

	trustedList := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("10.0.0.0/8"),
	}

	f.Fuzz(func(t *testing.T, mode byte, remoteAddr, cfIP, xff, xRealIP string) {
		req := httptest.NewRequest(http.MethodGet, "/api/ip", nil)
		req.RemoteAddr = remoteAddr
		if cfIP != "" {
			req.Header.Set("CF-Connecting-IP", cfIP)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if xRealIP != "" {
			req.Header.Set("X-Real-IP", xRealIP)
		}

		useTrusted := (mode & 1) == 1
		trustCF := (mode & 2) != 0
		if useTrusted {
			t.Setenv("TRUSTED_PROXIES", "127.0.0.1,::1,10.0.0.0/8")
			if trustCF {
				t.Setenv("TRUST_CF_HEADER", "1")
			} else {
				t.Setenv("TRUST_CF_HEADER", "0")
			}
		} else {
			t.Setenv("TRUSTED_PROXIES", "")
			t.Setenv("TRUST_CF_HEADER", "0")
		}

		ip := ExtractClientIP(req)
		if strings.ContainsAny(ip, "\r\n") {
			t.Fatalf("ExtractClientIP returned unsafe control chars: %q", ip)
		}
		expectedHost, _, err := net.SplitHostPort(remoteAddr)
		if err != nil {
			expectedHost = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(remoteAddr), "["), "]")
		}
		expectedHost = strings.TrimSpace(expectedHost)
		if addr, err := netip.ParseAddr(expectedHost); err == nil {
			expectedHost = addr.WithZone("").Unmap().String()
		} else {
			expectedHost = ""
		}

		if expectedHost == "" {
			if ip != "" {
				t.Fatalf("invalid remoteAddr=%q must return empty string, got %q", remoteAddr, ip)
			}
			return
		}

		parsedOut, err := netip.ParseAddr(ip)
		if err != nil || parsedOut.Zone() != "" || parsedOut.Is4In6() || parsedOut.String() != ip {
			t.Fatalf("ExtractClientIP returned non-canonical IP %q (err=%v)", ip, err)
		}

		if !useTrusted || !isTrustedRemoteAddr(expectedHost, trustedList) {
			if ip != expectedHost {
				t.Fatalf("fail-closed violation (useTrusted=%v) for remoteAddr=%q: expected %q, got %q", useTrusted, remoteAddr, expectedHost, ip)
			}
			return
		}

		if !trustCF && xff == "" && xRealIP == "" && ip != expectedHost {
			t.Fatalf("CF-Connecting-IP bypassed TRUST_CF_HEADER=0: remote=%q cf=%q got=%q", expectedHost, cfIP, ip)
		}
	})
}
