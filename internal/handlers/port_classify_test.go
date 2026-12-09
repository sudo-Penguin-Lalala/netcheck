package handlers

import (
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sudo-Penguin-Lalala/netcheck/internal/engine"
)

func TestClassifyPort(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "invalid json",
			input:    "not a json",
			expected: "unknown",
		},
		{
			name:     "empty results",
			input:    `{"results":[]}`,
			expected: "unknown",
		},
		{
			name:     "open via tcp timing float",
			input:    `{"results":[{"result":{"timings":{"tcp":14.8}}}]}`,
			expected: "open",
		},
		{
			name:     "open via tcp timing zero",
			input:    `{"results":[{"result":{"timings":{"tcp":0}}}]}`,
			expected: "open",
		},
		{
			name:     "open signal other side closed",
			input:    `{"results":[{"result":{"rawOutput":"Error: other side closed connection"}}]}`,
			expected: "open",
		},
		{
			name:     "open signal socket hang up",
			input:    `{"results":[{"result":{"rawOutput":"socket hang up"}}]}`,
			expected: "open",
		},
		{
			name:     "open signal premature close",
			input:    `{"results":[{"result":{"rawOutput":"premature close"}}]}`,
			expected: "open",
		},
		{
			name:     "open signal uppercase econnreset",
			input:    `{"results":[{"result":{"rawOutput":"ECONNRESET received from remote"}}]}`,
			expected: "open",
		},
		{
			name:     "open signal epipe",
			input:    `{"results":[{"result":{"rawOutput":"Broken pipe: epipe"}}]}`,
			expected: "open",
		},
		{
			name:     "open signal parse error",
			input:    `{"results":[{"result":{"rawOutput":"HPE_INVALID_CONSTANT: parse error"}}]}`,
			expected: "open",
		},
		{
			name:     "open signal invalid http",
			input:    `{"results":[{"result":{"rawOutput":"invalid http response"}}]}`,
			expected: "open",
		},
		{
			name:     "open signal does not match the http",
			input:    `{"results":[{"result":{"rawOutput":"Response does not match the HTTP format"}}]}`,
			expected: "open",
		},
		{
			name:     "open signal expected http/",
			input:    `{"results":[{"result":{"rawOutput":"Expected HTTP/1.1 or HTTP/2"}}]}`,
			expected: "open",
		},
		{
			name:     "timeout signal etimedout",
			input:    `{"results":[{"result":{"rawOutput":"Connect failed: ETIMEDOUT"}}]}`,
			expected: "timeout",
		},
		{
			name:     "timeout signal timed out",
			input:    `{"results":[{"result":{"rawOutput":"Connection timed out"}}]}`,
			expected: "timeout",
		},
		{
			name:     "timeout signal generic timeout",
			input:    `{"results":[{"result":{"rawOutput":"Gateway timeout"}}]}`,
			expected: "timeout",
		},
		{
			name:     "closed default",
			input:    `{"results":[{"result":{"rawOutput":"Connection refused"}}]}`,
			expected: "closed",
		},
		{
			name:     "unknown empty raw",
			input:    `{"results":[{"result":{"rawOutput":""}}]}`,
			expected: "unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyPort([]byte(tt.input))
			if got != tt.expected {
				t.Fatalf("classifyPort() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestIsPrivateNetworkAddr(t *testing.T) {
	tests := []struct {
		addr     string
		expected bool
	}{
		{"192.168.1.1", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"100.64.0.1", true},
		{"100.127.255.255", true},
		{"100.128.0.1", false},
		{"8.8.8.8", false},
		{"fc00::1", true},
		{"fd00::1", true},
		{"::1", false},
		{"2001:4860:4860::8888", false},
	}

	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			addr := netip.MustParseAddr(tt.addr)
			if got := isPrivateNetworkAddr(addr); got != tt.expected {
				t.Fatalf("isPrivateNetworkAddr(%s) = %v, want %v", tt.addr, got, tt.expected)
			}
		})
	}

	if isPrivateNetworkAddr(netip.Addr{}) {
		t.Fatal("expected invalid addr to return false")
	}
}

func TestNumericConversionHelpers(t *testing.T) {
	if toInt(42) != 42 {
		t.Fatal("toInt(42) != 42")
	}
	if toInt(int64(100)) != 100 {
		t.Fatal("toInt(int64) failed")
	}
	if toInt(int64(-50)) != -50 {
		t.Fatal("toInt(negative int64) failed")
	}
	if toInt(float64(55.0)) != 55 {
		t.Fatal("toInt(float64) failed")
	}
	if toInt(math.NaN()) != 0 {
		t.Fatal("toInt(NaN) != 0")
	}
	if toInt(math.Inf(1)) != 0 {
		t.Fatal("toInt(Inf) != 0")
	}
	if toInt(float64(math.MaxFloat64)) != 0 {
		t.Fatal("toInt(huge float) != 0")
	}
	if toInt("123") != 123 {
		t.Fatal("toInt(string) failed")
	}
	if toInt("bad") != 0 {
		t.Fatal("toInt(bad string) != 0")
	}
	if toInt(nil) != 0 {
		t.Fatal("toInt(nil) != 0")
	}

	if toFloat(3.14) != 3.14 {
		t.Fatal("toFloat(float64) failed")
	}
	if toFloat(10) != 10.0 {
		t.Fatal("toFloat(int) failed")
	}
	if toFloat(int64(20)) != 20.0 {
		t.Fatal("toFloat(int64) failed")
	}
	if toFloat("42.5") != 42.5 {
		t.Fatal("toFloat(string) failed")
	}
	if toFloat("bad") != 0.0 {
		t.Fatal("toFloat(bad) != 0.0")
	}
	if toFloat(nil) != 0.0 {
		t.Fatal("toFloat(nil) != 0.0")
	}
}

func TestSslHandler_ValidationBoundaries(t *testing.T) {
	reqGet := httptest.NewRequest(http.MethodGet, "/api/ssl", nil)
	recGet := httptest.NewRecorder()
	SslHandler(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", recGet.Code)
	}

	reqBadPort := httptest.NewRequest(http.MethodPost, "/api/ssl", strings.NewReader(`{"target":"example.com","port":99999}`))
	reqBadPort.Header.Set("Content-Type", "application/json")
	recBadPort := httptest.NewRecorder()
	SslHandler(recBadPort, reqBadPort)
	if recBadPort.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for out-of-range port, got %d", recBadPort.Code)
	}

	// Port must be validated before DNS resolution so invalid ports return 400 even offline.
	reqOfflineBadPort := httptest.NewRequest(http.MethodPost, "/api/ssl", strings.NewReader(`{"target":"nonexistent-offline-domain.invalid","port":99999}`))
	reqOfflineBadPort.Header.Set("Content-Type", "application/json")
	recOfflineBadPort := httptest.NewRecorder()
	SslHandler(recOfflineBadPort, reqOfflineBadPort)
	if recOfflineBadPort.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for out-of-range port with unresolvable target, got %d: %s", recOfflineBadPort.Code, recOfflineBadPort.Body.String())
	}
}

func TestHttpHandler_ValidationBoundaries(t *testing.T) {
	reqGet := httptest.NewRequest(http.MethodGet, "/api/http", nil)
	recGet := httptest.NewRecorder()
	HttpHandler(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", recGet.Code)
	}

	reqFtp := httptest.NewRequest(http.MethodPost, "/api/http", strings.NewReader(`{"url":"ftp://example.com"}`))
	reqFtp.Header.Set("Content-Type", "application/json")
	recFtp := httptest.NewRecorder()
	HttpHandler(recFtp, reqFtp)
	if recFtp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ftp scheme, got %d", recFtp.Code)
	}

	reqJS := httptest.NewRequest(http.MethodPost, "/api/http", strings.NewReader(`{"url":"javascript:alert(1)"}`))
	reqJS.Header.Set("Content-Type", "application/json")
	recJS := httptest.NewRecorder()
	HttpHandler(recJS, reqJS)
	if recJS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for javascript scheme, got %d", recJS.Code)
	}
}

type fakeTimeoutErr struct{}

func (fakeTimeoutErr) Error() string   { return "i/o timeout" }
func (fakeTimeoutErr) Timeout() bool   { return true }
func (fakeTimeoutErr) Temporary() bool { return true }

func TestLocalPortCheck_States(t *testing.T) {
	origDial := portDialContext
	defer func() { portDialContext = origDial }()

	c1, c2 := net.Pipe()
	c2.Close()
	portDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return c1, nil
	}
	if got := localPortCheck(context.Background(), "192.168.1.10", 80, time.Second); got != "open" {
		t.Fatalf("expected open, got %q", got)
	}

	portDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, fakeTimeoutErr{}
	}
	if got := localPortCheck(context.Background(), "192.168.1.10", 80, time.Second); got != "timeout" {
		t.Fatalf("expected timeout, got %q", got)
	}

	portDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, engine.ErrRestrictedIP
	}
	if got := localPortCheck(context.Background(), "127.0.0.1", 80, time.Second); got != "closed" {
		t.Fatalf("expected closed on restricted IP, got %q", got)
	}

	portDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	if got := localPortCheck(context.Background(), "192.168.1.10", 80, time.Second); got != "closed" {
		t.Fatalf("expected closed on refused, got %q", got)
	}
}

func TestTracerouteAndMtr_EmptyHopsUpstreamFailure(t *testing.T) {
	cleanup := setupMockGlobalping(t)
	defer cleanup()
	t.Setenv("TARGET_POLICY", "unrestricted")

	reqT := httptest.NewRequest(http.MethodPost, "/api/traceroute", strings.NewReader(`{"host":"8.8.8.8","max_hops":15}`))
	reqT.Header.Set("Content-Type", "application/json")
	recT := httptest.NewRecorder()
	TracerouteHandler(recT, reqT)
	if recT.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for empty hops, got %d: %s", recT.Code, recT.Body.String())
	}

	reqNeg := httptest.NewRequest(http.MethodPost, "/api/traceroute", strings.NewReader(`{"host":"8.8.8.8","max_hops":-5}`))
	reqNeg.Header.Set("Content-Type", "application/json")
	recNeg := httptest.NewRecorder()
	TracerouteHandler(recNeg, reqNeg)
	if recNeg.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative max_hops, got %d", recNeg.Code)
	}

	reqM := httptest.NewRequest(http.MethodPost, "/api/mtr", strings.NewReader(`{"host":"8.8.8.8"}`))
	reqM.Header.Set("Content-Type", "application/json")
	recM := httptest.NewRecorder()
	MtrHandler(recM, reqM)
	if recM.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for empty hops in MTR, got %d: %s", recM.Code, recM.Body.String())
	}
}

func TestResolveAndCheckPortTarget_InternalHostnames(t *testing.T) {
	ctx := context.Background()
	t.Setenv("TARGET_POLICY", "public")

	for _, target := range []string{"db-master", "localhost", "nas.local", "printer.lan", "router.home.arpa"} {
		_, err := resolveAndCheckPortTarget(ctx, target)
		if !errors.Is(err, engine.ErrRestrictedIP) {
			t.Errorf("PolicyPublic: resolveAndCheckPortTarget(%q) = %v, want ErrRestrictedIP", target, err)
		}
	}

	t.Setenv("TARGET_POLICY", "homelab")
	// Stub resolution failure: sandbox DNS may answer .lan with a fake
	// restricted address, which is a different (also rejected) path.
	orig := portLookupNetIP
	t.Cleanup(func() { portLookupNetIP = orig })
	portLookupNetIP = func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return nil, &net.DNSError{IsNotFound: true}
	}
	_, err := resolveAndCheckPortTarget(ctx, "nonexistent-homelab-port.lan")
	if errors.Is(err, engine.ErrRestrictedIP) {
		t.Errorf("PolicyHomelab must not reject .lan via IsInternalHostname, got ErrRestrictedIP: %v", err)
	}
}

func TestResolveAndCheckPortTarget_HomelabInternalHostnameResolution(t *testing.T) {
	ctx := context.Background()
	t.Setenv("TARGET_POLICY", "homelab")

	orig := portLookupNetIP
	t.Cleanup(func() { portLookupNetIP = orig })

	stub := func(addrs ...string) {
		portLookupNetIP = func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			ips := make([]netip.Addr, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, netip.MustParseAddr(a))
			}
			return ips, nil
		}
	}

	// Internal names resolving to any public address: never Globalping.
	for _, target := range []string{"nas.lan", "db-master", "printer.local", "router.home.arpa"} {
		stub("93.184.216.34")
		if ip, err := resolveAndCheckPortTarget(ctx, target); !errors.Is(err, engine.ErrRestrictedIP) || ip != "" {
			t.Errorf("homelab %q -> public: got ip=%q err=%v, want ErrRestrictedIP", target, ip, err)
		}
		stub("192.168.1.10", "93.184.216.34")
		if ip, err := resolveAndCheckPortTarget(ctx, target); !errors.Is(err, engine.ErrRestrictedIP) || ip != "" {
			t.Errorf("homelab %q -> mixed: got ip=%q err=%v, want ErrRestrictedIP", target, ip, err)
		}
	}

	// All-local resolution still executes locally.
	stub("192.168.1.10", "fd00::10")
	if ip, err := resolveAndCheckPortTarget(ctx, "nas.lan"); err != nil || ip != "192.168.1.10" {
		t.Errorf("homelab nas.lan -> all-local: got ip=%q err=%v, want 192.168.1.10", ip, err)
	}
	stub("100.64.1.10")
	if ip, err := resolveAndCheckPortTarget(ctx, "db-master"); err != nil || ip != "100.64.1.10" {
		t.Errorf("homelab db-master -> CGNAT: got ip=%q err=%v, want 100.64.1.10", ip, err)
	}

	// Public hostname resolving public still falls through to Globalping.
	stub("93.184.216.34")
	if ip, err := resolveAndCheckPortTarget(ctx, "example.com"); err != nil || ip != "" {
		t.Errorf("homelab example.com -> public: got ip=%q err=%v, want empty/nil", ip, err)
	}
}
