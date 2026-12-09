package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/sudo-Penguin-Lalala/netcheck/internal/engine"
)

func newPostRequest(t *testing.T, path, body, contentType string) (*httptest.ResponseRecorder, *http.Request) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return httptest.NewRecorder(), req
}

func TestDecodeJSONBodyStrict(t *testing.T) {
	cases := []struct {
		name, body, ct string
		want           int
	}{
		{"text plain csrf", `{"host":"example.com"}`, "text/plain", http.StatusUnsupportedMediaType},
		{"no content type", `{"host":"example.com"}`, "", http.StatusUnsupportedMediaType},
		{"unknown field", `{"host":"example.com","evil":1}`, "application/json", http.StatusBadRequest},
		{"trailing data", `{"host":"example.com"} {"x":1}`, "application/json", http.StatusBadRequest},
		{"charset ok", `{"host":"example.com","port":443}`, "application/json; charset=utf-8", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TARGET_POLICY", "public")
			rec, req := newPostRequest(t, "/api/port", tc.body, tc.ct)
			// port case: use private host for charset-ok to avoid upstream; adjust body
			if tc.name == "charset ok" {
				rec, req = newPostRequest(t, "/api/port", `{"host":"127.0.0.1","port":443}`, tc.ct)
			}
			PortHandler(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("got %d want %d body=%s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestHomelabDNSInternalRequiresLocalResolver(t *testing.T) {
	t.Setenv("TARGET_POLICY", "homelab")
	rec, req := newPostRequest(t, "/api/dns", `{"host":"nas.lan","type":"A","server":"8.8.8.8"}`, "application/json")
	DnsHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("dns internal+public resolver got %d want 403 body=%s", rec.Code, rec.Body.String())
	}
	rec, req = newPostRequest(t, "/api/rdns", `{"ip":"192.168.1.10","server":"8.8.8.8"}`, "application/json")
	RdnsHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("rdns private+public resolver got %d want 403 body=%s", rec.Code, rec.Body.String())
	}
}

func TestWhoisHomelabInternalBlocked(t *testing.T) {
	t.Setenv("TARGET_POLICY", "homelab")
	rec, req := newPostRequest(t, "/api/whois", `{"target":"nas.lan"}`, "application/json")
	WhoisHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("whois homelab internal got %d want 403 body=%s", rec.Code, rec.Body.String())
	}
}

func TestGlobalpingErrorNotForwarded(t *testing.T) {
	rec := httptest.NewRecorder()
	HandleError(rec, &engine.GlobalpingError{StatusCode: 400, Code: "bad_input", Message: "target https://example.com/?token=SECRET rejected"})
	if strings.Contains(rec.Body.String(), "SECRET") {
		t.Fatalf("upstream secret leaked: %s", rec.Body.String())
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d want 400", rec.Code)
	}
}

func TestSetCookieNotInteresting(t *testing.T) {
	if _, ok := interestingHeaders["set-cookie"]; ok {
		t.Fatal("set-cookie must not be echoed")
	}
}

func TestHomelabDNSMixedResolverFallbackBlocked(t *testing.T) {
	t.Setenv("TARGET_POLICY", "homelab")
	orig := dnsResolverLookupNetIP
	t.Cleanup(func() { dnsResolverLookupNetIP = orig })
	// Resolver hostname resolves local IPv4 (primary) + public IPv6 (fallback):
	// internal query must not be allowed to fall back to the public resolver.
	dnsResolverLookupNetIP = func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("192.168.1.1"),
			netip.MustParseAddr("2606:4700:4700::1111"),
		}, nil
	}
	rec, req := newPostRequest(t, "/api/dns", `{"host":"nas.lan","type":"A","server":"resolver.example"}`, "application/json")
	DnsHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("dns internal+mixed resolver got %d want 403 body=%s", rec.Code, rec.Body.String())
	}
	rec, req = newPostRequest(t, "/api/rdns", `{"ip":"192.168.1.10","server":"resolver.example"}`, "application/json")
	RdnsHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("rdns private+mixed resolver got %d want 403 body=%s", rec.Code, rec.Body.String())
	}
	// Pairing helper: both-local and local-only pass, any public fails.
	if !resolverPairIsLocal("192.168.1.1:53", "[fd00::1]:53") || !resolverPairIsLocal("192.168.1.1:53", "") {
		t.Fatal("local primary (+local/no fallback) must pass pairing")
	}
	if resolverPairIsLocal("192.168.1.1:53", "[2606:4700:4700::1111]:53") || resolverPairIsLocal("8.8.8.8:53", "[fd00::1]:53") {
		t.Fatal("any public resolver in pair must fail pairing")
	}
}
