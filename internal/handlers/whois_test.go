package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWhoisHandler_LiveOrCached(t *testing.T) {
	requireLive(t)
	body := []byte(`{"target": "cloudflare.com"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/whois", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	WhoisHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var res WhoisResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("Failed to decode WHOIS response: %v", err)
	}

	if len(res.Nameservers) == 0 && res.Registrar == nil {
		t.Errorf("Expected populated registrar or nameservers, got %+v", res)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/api/whois", bytes.NewReader(body))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	WhoisHandler(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("Expected status 200 for cached WHOIS, got %d", rec2.Code)
	}
}

func TestWhois_NameserversNotNull(t *testing.T) {
	parsed := parseWhoisNameservers("no nameservers here")
	if parsed == nil {
		t.Fatal("parseWhoisNameservers should return non-nil empty slice")
	}

	res := WhoisResult{
		Nameservers: parsed,
	}
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("Failed to marshal WhoisResult: %v", err)
	}
	if bytes.Contains(data, []byte(`"nameservers":null`)) {
		t.Errorf("Expected 'nameservers:[]', got null in JSON: %s", string(data))
	}
}

func TestWhois_RejectSingleLabelAndIP(t *testing.T) {
	for _, target := range []string{"payroll-internal", "db-master", "1.1.1.1", "127.0.0.1"} {
		body, _ := json.Marshal(map[string]string{"target": target})
		req := httptest.NewRequest(http.MethodPost, "/api/whois", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()

		WhoisHandler(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("Expected 400 for target %q, got %d: %s", target, rec.Code, rec.Body.String())
		}
	}
}

func TestWhois_DisableRawWhoisEnv(t *testing.T) {
	t.Setenv("DISABLE_RAW_WHOIS", "1")
	if !isRawWhoisDisabled() {
		t.Fatal("expected isRawWhoisDisabled() to be true when DISABLE_RAW_WHOIS=1")
	}

	t.Setenv("DISABLE_RAW_WHOIS", "0")
	if isRawWhoisDisabled() {
		t.Fatal("expected isRawWhoisDisabled() to be false when DISABLE_RAW_WHOIS=0")
	}
}

func TestWhois_NegativeCache(t *testing.T) {
	target := "non-existent-negative-cached-domain-12345.com"
	negResult := WhoisResult{
		Raw: "No match for domain " + target,
	}

	if !isNoMatchResult(&negResult) {
		t.Fatal("expected isNoMatchResult to identify 'No match' as negative response")
	}

	whoisNegCache.Add(target, negResult)
	defer whoisNegCache.Remove(target)

	req := httptest.NewRequest(http.MethodPost, "/api/whois", bytes.NewReader([]byte(`{"target":"`+target+`"}`)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	WhoisHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 with negative cached payload, got %d", rec.Code)
	}

	var res WhoisResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("failed to decode: %v", err)
	}
	if !strings.Contains(res.Raw, "No match for domain") {
		t.Errorf("expected negative cached raw text, got %q", res.Raw)
	}
}

func TestWhois_TLDRateLimiter(t *testing.T) {
	lim := getTLDPort43Limiter("testtld")
	if lim == nil {
		t.Fatal("expected non-nil TLD rate limiter")
	}
	if lim.Burst() != 5 {
		t.Errorf("expected burst 5, got %d", lim.Burst())
	}
}

func TestWhois_InternalSuffixes_PolicyPublic(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")

	for _, target := range []string{
		"nas.local",
		"api.internal",
		"router.home.arpa",
		"dev.localhost",
		"box.localdomain",
		"printer.lan",
		"server.home",
		"git.corp",
		"PRINTER.LAN.",
	} {
		body, _ := json.Marshal(map[string]string{"target": target})
		req := httptest.NewRequest(http.MethodPost, "/api/whois", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		WhoisHandler(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Errorf("WhoisHandler(%q) under PolicyPublic = %d, want 403: %s", target, rec.Code, rec.Body.String())
		}
	}
}

func TestWhois_TimeoutAndScannerBuffer(t *testing.T) {
	if whoisTimeout <= 7*time.Second {
		t.Fatalf("whoisTimeout = %v, want > 7s (rawCtx) so stalled queries yield 504", whoisTimeout)
	}

	// Verify findWhoisField and parseWhoisNameservers handle lines > 64KB without hitting bufio.ErrTooLong.
	hugeComment := "Comment: " + strings.Repeat("x", 100*1024) + "\r\n"
	raw := hugeComment + "Registrar: Large Token Registrar\r\nName Server: ns1.largetoken.example\r\n"
	if got := findWhoisField(raw, "registrar"); got != "Large Token Registrar" {
		t.Fatalf("findWhoisField after >64KB line = %q, want %q", got, "Large Token Registrar")
	}
	ns := parseWhoisNameservers(raw)
	if len(ns) != 1 || ns[0] != "ns1.largetoken.example" {
		t.Fatalf("parseWhoisNameservers after >64KB line = %v, want [ns1.largetoken.example]", ns)
	}

	// Verify stalled port-43 server returns context.DeadlineExceeded when ctx expires before whoisTimeout.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(500 * time.Millisecond)
	}()

	t.Setenv("TARGET_POLICY", "unrestricted")
	origWhoisPort := isAllowedWhoisPort
	isAllowedWhoisPort = func(p string) bool { return p != "" }
	defer func() { isAllowedWhoisPort = origWhoisPort }()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = sendWhoisTCP(ctx, ln.Addr().String(), "example.com")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from stalled WHOIS peer, got %v", err)
	}
}
