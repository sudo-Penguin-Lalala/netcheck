package middleware

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProxyWarnThrottledRepeat(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	now := time.Unix(1_700_000_000, 0)
	oldNow := proxyWarnNow
	proxyWarnNow = func() time.Time { return now }
	defer func() { proxyWarnNow = oldNow }()

	mk := func(remote string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		return req
	}

	// Public peer + XFF: spoofer, no warning.
	t.Setenv("TRUSTED_PROXIES", "")
	proxyWarnLast.Store(0)
	ExtractClientIP(mk("203.0.113.1:1234"))
	if buf.Len() != 0 {
		t.Fatalf("public peer warned: %s", buf.String())
	}

	// Untrusted loopback peer + XFF: warn once, throttled inside 10m,
	// repeats once the interval elapses while misconfiguration persists.
	for i := 0; i < 3; i++ {
		ExtractClientIP(mk("127.0.0.1:1234"))
	}
	now = now.Add(9 * time.Minute)
	ExtractClientIP(mk("127.0.0.1:1234"))
	if n := strings.Count(buf.String(), "TRUSTED_PROXIES=127.0.0.1"); n != 1 {
		t.Fatalf("warning count inside interval=%d log=%s", n, buf.String())
	}
	now = now.Add(time.Minute) // exactly 10m after first warning
	ExtractClientIP(mk("127.0.0.1:1234"))
	if n := strings.Count(buf.String(), "TRUSTED_PROXIES=127.0.0.1"); n != 2 {
		t.Fatalf("warning count after interval=%d log=%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "All clients currently share one rate-limit bucket.") {
		t.Fatalf("warning missing shared-bucket consequence: %s", buf.String())
	}
	if strings.Contains(buf.String(), "203.0.113.9") {
		t.Fatal("header value leaked into log")
	}

	// Untrusted CGNAT peer (100.64.0.0/10, e.g. Tailscale) + XFF: warn.
	buf.Reset()
	proxyWarnLast.Store(0)
	ExtractClientIP(mk("100.64.1.2:1234"))
	if n := strings.Count(buf.String(), "TRUSTED_PROXIES=100.64.1.2"); n != 1 {
		t.Fatalf("CGNAT warning count=%d log=%s", n, buf.String())
	}
	// Just outside CGNAT range: public, no warning.
	buf.Reset()
	proxyWarnLast.Store(0)
	ExtractClientIP(mk("100.128.1.2:1234"))
	if buf.Len() != 0 {
		t.Fatalf("non-CGNAT 100.128 peer warned: %s", buf.String())
	}

	// Trusted peer: no warning.
	buf.Reset()
	proxyWarnLast.Store(0)
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1")
	ExtractClientIP(mk("127.0.0.1:1234"))
	if buf.Len() != 0 {
		t.Fatalf("trusted peer warned: %s", buf.String())
	}

	// Untrusted loopback, no forwarded headers: no warning.
	buf.Reset()
	proxyWarnLast.Store(0)
	t.Setenv("TRUSTED_PROXIES", "")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	ExtractClientIP(req)
	if buf.Len() != 0 {
		t.Fatalf("no-header peer warned: %s", buf.String())
	}
}

func TestIgnoredCFHeaderWarnThrottledRepeat(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	now := time.Unix(1_700_000_000, 0)
	oldNow := proxyWarnNow
	proxyWarnNow = func() time.Time { return now }
	defer func() { proxyWarnNow = oldNow }()

	t.Setenv("TRUSTED_PROXIES", "127.0.0.1")
	t.Setenv("TRUST_CF_HEADER", "")

	mkCF := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("CF-Connecting-IP", "203.0.113.42")
		return req
	}

	// Trusted peer + CF-Connecting-IP + TRUST_CF_HEADER unset: warn once per 10m.
	cfWarnLast.Store(0)
	for i := 0; i < 3; i++ {
		ExtractClientIP(mkCF())
	}
	now = now.Add(9 * time.Minute)
	ExtractClientIP(mkCF())
	if n := strings.Count(buf.String(), "TRUST_CF_HEADER=1"); n != 1 {
		t.Fatalf("CF warning count inside interval=%d log=%s", n, buf.String())
	}
	now = now.Add(time.Minute)
	ExtractClientIP(mkCF())
	if n := strings.Count(buf.String(), "TRUST_CF_HEADER=1"); n != 2 {
		t.Fatalf("CF warning count after interval=%d log=%s", n, buf.String())
	}
	if strings.Contains(buf.String(), "203.0.113.42") {
		t.Fatal("CF-Connecting-IP value leaked into log")
	}

	// Trusted peer without CF-Connecting-IP: no warning.
	buf.Reset()
	cfWarnLast.Store(0)
	reqNoCF := httptest.NewRequest(http.MethodGet, "/", nil)
	reqNoCF.RemoteAddr = "127.0.0.1:1234"
	reqNoCF.Header.Set("X-Forwarded-For", "203.0.113.42")
	ExtractClientIP(reqNoCF)
	if buf.Len() != 0 {
		t.Fatalf("no-CF peer warned: %s", buf.String())
	}

	// TRUST_CF_HEADER=1 set: no warning.
	buf.Reset()
	cfWarnLast.Store(0)
	t.Setenv("TRUST_CF_HEADER", "1")
	ExtractClientIP(mkCF())
	if buf.Len() != 0 {
		t.Fatalf("TRUST_CF_HEADER=1 warned: %s", buf.String())
	}
}
