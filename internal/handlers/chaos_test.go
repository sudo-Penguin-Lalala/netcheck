package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sudo-Penguin-Lalala/netcheck/internal/middleware"
)

func setupMockGlobalping(t *testing.T) func() {
	mockGP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "chaos-test-id"})
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "finished",
			"results": []map[string]any{
				{
					"result": map[string]any{
						"stats":     map[string]any{"total": 10, "rcv": 10, "loss": 0},
						"rawOutput": "chaos test output",
					},
				},
			},
		})
	}))

	t.Setenv("GLOBALPING_API", mockGP.URL)
	t.Cleanup(mockGP.Close)

	return func() {}
}

func TestChaos_MalformedJSONPayloads(t *testing.T) {
	cleanup := setupMockGlobalping(t)
	defer cleanup()

	whoisCache.Add("chaos-mock-target.com", WhoisResult{Raw: "mocked"})
	defer whoisCache.Remove("chaos-mock-target.com")

	endpoints := []struct {
		name    string
		handler http.HandlerFunc
		url     string
	}{
		{"Ping", PingHandler, "/api/ping"},
		{"Traceroute", TracerouteHandler, "/api/traceroute"},
		{"MTR", MtrHandler, "/api/mtr"},
		{"Port", PortHandler, "/api/port"},
		{"SSL", SslHandler, "/api/ssl"},
		{"HTTP", HttpHandler, "/api/http"},
		{"DNS", DnsHandler, "/api/dns"},
		{"rDNS", RdnsHandler, "/api/rdns"},
		{"WHOIS", WhoisHandler, "/api/whois"},
	}

	chaoticBodies := []struct {
		name string
		raw  string
	}{
		{"EmptyBody", ""},
		{"WhitespaceOnly", "   \t\r\n   "},
		{"StringLiteral", `"just a string"`},
		{"IntegerLiteral", `12345`},
		{"BooleanLiteral", `true`},
		{"NullLiteral", `null`},
		{"ArrayLiteral", `[1, 2, 3]`},
		{"EmptyObject", `{}`},
		{"UnterminatedObject", `{"target": "google.com"`},
		{"BrokenSyntax", `{target: "test"}`},
		{"NullByteInKey", `{"\u0000target": "google.com"}`},
		{"NullByteInValue", `{"target": "google.com\u0000evil.com"}`},
		{"ExtremeNesting", strings.Repeat(`{"a":`, 50) + `1` + strings.Repeat(`}`, 50)},
		{"TypeMismatch_TargetIsArray", `{"target": ["google.com"]}`},
		{"TypeMismatch_TargetIsInt", `{"target": 123456}`},
		{"TypeMismatch_PortIsString", `{"target": "google.com", "port": "eighty"}`},
		{"TypeMismatch_PortIsBool", `{"target": "google.com", "port": true}`},
		{"HugeGarbageField", `{"target": "google.com", "junk": "` + strings.Repeat("A", 16384) + `"}`},
	}

	for _, ep := range endpoints {
		for _, cb := range chaoticBodies {
			t.Run(ep.name+"_"+cb.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, ep.url, bytes.NewReader([]byte(cb.raw)))
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()

				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("PANIC on %s with payload %s: %v", ep.name, cb.name, r)
					}
				}()

				ep.handler(rec, req)

				if rec.Code == http.StatusInternalServerError {
					t.Errorf("HTTP 500 Internal Server Error returned on %s with %s: %s", ep.name, cb.name, rec.Body.String())
				}
			})
		}
	}
}

func TestChaos_WildTargetInputs(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")
	cleanup := setupMockGlobalping(t)
	defer cleanup()

	wildTargets := []struct {
		target     string
		expectCode int
	}{
		{"", http.StatusBadRequest},
		{" ", http.StatusBadRequest},
		{"google..com", http.StatusBadRequest},
		{"..", http.StatusBadRequest},
		{"...", http.StatusBadRequest},
		{".", http.StatusBadRequest},
		{"ftp://google.com", http.StatusBadRequest},
		{"file:///etc/passwd", http.StatusBadRequest},
		{"javascript:alert(1)", http.StatusBadRequest},
		{"//google.com", http.StatusBadRequest},
		{"://", http.StatusBadRequest},
		{":///", http.StatusBadRequest},
		{"[::1]:443", http.StatusForbidden},
		{"example.com; rm -rf /", http.StatusBadRequest},
		{"example.com && ping 8.8.8.8", http.StatusBadRequest},
		{"example.com | cat /etc/passwd", http.StatusBadRequest},
		{"example.com`id`", http.StatusBadRequest},
		{"example.com$(id)", http.StatusBadRequest},
		{strings.Repeat("a", 254) + ".com", http.StatusBadRequest},
		{strings.Repeat("a", 300) + ".com", http.StatusBadRequest},
		{"label-with-trailing-hyphen-.com", http.StatusBadRequest},
		{"-label-with-leading-hyphen.com", http.StatusBadRequest},
		{"0177.0.0.1", http.StatusForbidden},
		{"0x7f.0.0.1", http.StatusForbidden},
		{"2130706433", http.StatusForbidden},
		{"127.1", http.StatusForbidden},
		{"::ffff:127.0.0.1", http.StatusForbidden},
		{"64:ff9b::127.0.0.1", http.StatusForbidden},
		{"2002:7f00:0001::", http.StatusForbidden},
		{"169.254.169.254", http.StatusForbidden},
		{"10.0.0.1", http.StatusForbidden},
		{"192.168.1.1", http.StatusForbidden},
		{"172.16.0.1", http.StatusForbidden},
		{"224.0.0.1", http.StatusForbidden},
		{"240.0.0.1", http.StatusForbidden},
		{"255.255.255.255", http.StatusForbidden},
		{"0.0.0.0", http.StatusForbidden},
	}

	for _, tc := range wildTargets {
		t.Run("Target_"+tc.target, func(t *testing.T) {
			body, _ := json.Marshal(map[string]any{"target": tc.target, "port": 80})
			req := httptest.NewRequest(http.MethodPost, "/api/port", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("PANIC on target %q: %v", tc.target, r)
				}
			}()

			PortHandler(rec, req)

			if rec.Code != tc.expectCode {
				t.Errorf("Target %q: expected HTTP %d, got %d (%s)", tc.target, tc.expectCode, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestChaos_PortBoundaryTorture(t *testing.T) {
	t.Setenv("TARGET_POLICY", "unrestricted")
	cleanup := setupMockGlobalping(t)
	defer cleanup()

	wildPorts := []int{
		-65536,
		-1,
		0,
		1,
		80,
		443,
		65535,
		65536,
		70000,
		100000,
		2147483647,
		-2147483648,
	}

	for _, port := range wildPorts {
		t.Run(fmt.Sprintf("Port_%d", port), func(t *testing.T) {
			body, _ := json.Marshal(map[string]any{"target": "1.1.1.1", "port": port})
			req := httptest.NewRequest(http.MethodPost, "/api/port", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			PortHandler(rec, req)

			if port < 1 || port > 65535 {
				if rec.Code != http.StatusBadRequest {
					t.Errorf("PortHandler: Expected 400 for out-of-range port %d, got %d", port, rec.Code)
				}
			} else if rec.Code != http.StatusOK {
				t.Errorf("PortHandler: Expected 200 for valid port %d with mock Globalping, got %d: %s", port, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestChaos_DNSResolverTorture(t *testing.T) {
	chaoticServers := []struct {
		server       string
		expectStatus int
	}{
		{":53", http.StatusBadRequest},
		{"1.1.1.1:abc", http.StatusBadRequest},
		{"1.1.1.1:65536", http.StatusBadRequest},
		{"1.1.1.1:6379", http.StatusBadRequest},
		{"1.1.1.1:0", http.StatusBadRequest},
		{"1.1.1.1:-53", http.StatusBadRequest},
		{"999.999.999.999:53", http.StatusBadRequest},
		{"not-a-valid-hostname-at-all!!!:53", http.StatusBadRequest},
		{"127.0.0.1:53", http.StatusForbidden},
		{"127.0.0.53:53", http.StatusForbidden},
		{"169.254.169.254:53", http.StatusForbidden},
		{"10.255.255.255:53", http.StatusForbidden},
		{"[::1]:53", http.StatusForbidden},
		{"::1", http.StatusForbidden},
		{"[fe80::1]:53", http.StatusForbidden},
		{"64:ff9b::127.0.0.1:53", http.StatusForbidden},
		{"[64:ff9b::127.0.0.1]:53", http.StatusForbidden},
	}

	for _, cs := range chaoticServers {
		t.Run("DNS_Server_"+cs.server, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{
				"host":   "one.one.one.one",
				"type":   "A",
				"server": cs.server,
			})
			req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("PANIC on server %q: %v", cs.server, r)
				}
			}()

			DnsHandler(rec, req)

			if cs.expectStatus != 0 && rec.Code != cs.expectStatus {
				t.Errorf("Server %q: Expected status %d, got %d (%s)", cs.server, cs.expectStatus, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestChaos_IPLookupFuzzing(t *testing.T) {
	weirdIPs := []struct {
		ip         string
		expectCode int
	}{
		{"", http.StatusBadRequest},
		{"   ", http.StatusBadRequest},
		{"256.1.1.1", http.StatusBadRequest},
		{"1.2.3.4.5", http.StatusBadRequest},
		{"999.999.999.999", http.StatusBadRequest},
		{"::g", http.StatusBadRequest},
		{"2001:::1", http.StatusBadRequest},
		{"1.1.1.1%eth0", http.StatusBadRequest},
		{"1.1.1.1\r\nX-Injected: true", http.StatusBadRequest},
		{"1.1.1.1<script>alert(1)</script>", http.StatusBadRequest},
		{"127.0.0.1", http.StatusForbidden},
		{"10.0.0.1", http.StatusForbidden},
		{"192.168.1.1", http.StatusForbidden},
		{"::1", http.StatusForbidden},
		{"0.0.0.0", http.StatusForbidden},
		{"255.255.255.255", http.StatusForbidden},
	}

	for _, tc := range weirdIPs {
		t.Run("IP_"+tc.ip, func(t *testing.T) {
			targetURL := "/api/ip-lookup?ip=" + url.QueryEscape(tc.ip)
			req := httptest.NewRequest(http.MethodGet, targetURL, nil)
			rec := httptest.NewRecorder()

			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("PANIC on IP %q: %v", tc.ip, r)
				}
			}()

			IPLookupHandler(rec, req)

			if rec.Code != tc.expectCode {
				t.Errorf("IPLookupHandler for %q: expected %d, got %d (%s)", tc.ip, tc.expectCode, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestChaos_BodyLimitBomb(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/ping", PingHandler)
	handler := middleware.BodyLimit(1 << 20)(mux)

	hugePayload := []byte(`{"target": "` + strings.Repeat("a", 1500000) + `"}`)

	req := httptest.NewRequest(http.MethodPost, "/api/ping", bytes.NewReader(hugePayload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("PANIC on BodyLimitBomb: %v", r)
		}
	}()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("Expected 413 Payload Too Large, got %d", rec.Code)
	}
}

func TestChaos_RateLimitExhaustion(t *testing.T) {
	middleware.ResetRateLimitersForTest()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/test", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := middleware.RateLimit(mux)

	for i := range 2000 {
		ip := fmt.Sprintf("198.51.%d.%d", (i/256)%256, i%256)
		req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
		req.RemoteAddr = ip + ":12345"
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("RateLimiter failed on distinct IP %s: %d", ip, rec.Code)
		}
	}
}

func TestChaos_TokenAuthTorture(t *testing.T) {
	t.Setenv("AUTH_TOKEN", "super-secret-secure-token-12345")

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/secret", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := middleware.TokenAuth(mux)

	testTokens := []string{
		"",
		"s",
		"super",
		"super-secret-secure-token-12344",
		"super-secret-secure-token-12345",
		"super-secret-secure-token-123456",
		strings.Repeat("X", 100000),
	}

	for _, tok := range testTokens {
		req := httptest.NewRequest(http.MethodGet, "/api/secret", nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if tok == "super-secret-secure-token-12345" {
			if rec.Code != http.StatusOK {
				t.Errorf("Expected 200 for exact token, got %d", rec.Code)
			}
		} else {
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("Expected 401 for token %q, got %d", tok, rec.Code)
			}
		}
	}
}

func TestChaos_HighConcurrencySlamming(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("POST /api/ping", PingHandler)
	mux.HandleFunc("GET /api/ip", ClientIPHandler)

	handler := middleware.SecurityHeaders(middleware.BodyLimit(1 << 20)(middleware.RateLimit(mux)))

	var wg sync.WaitGroup
	concurrentRequests := 100

	start := make(chan struct{})

	for i := range concurrentRequests {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start

			clientIP := fmt.Sprintf("198.51.100.%d", id%10)

			reqH := httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
			reqH.RemoteAddr = clientIP + ":54321"
			recH := httptest.NewRecorder()
			handler.ServeHTTP(recH, reqH)
			if recH.Code != http.StatusOK {
				t.Errorf("Healthz failed under load: %d", recH.Code)
			}

			reqIP := httptest.NewRequest(http.MethodGet, "/api/ip", nil)
			reqIP.RemoteAddr = clientIP + ":54321"
			reqIP.Header.Set("Accept", "text/plain")
			recIP := httptest.NewRecorder()
			handler.ServeHTTP(recIP, reqIP)

			body := []byte(`{"target": "127.0.0.1"}`)
			reqP := httptest.NewRequest(http.MethodPost, "/api/ping", bytes.NewReader(body))
			reqP.Header.Set("Content-Type", "application/json")
			reqP.RemoteAddr = clientIP + ":54321"
			recP := httptest.NewRecorder()
			handler.ServeHTTP(recP, reqP)

			if recP.Code != http.StatusForbidden && recP.Code != http.StatusTooManyRequests {
				t.Errorf("Expected 403 or 429 under load, got %d", recP.Code)
			}
		}(i)
	}

	close(start)
	wg.Wait()
}

func TestChaos_PrematureClientDisconnection(t *testing.T) {
	t.Setenv("TARGET_POLICY", "public")
	origLookup := dnsResolverLookupNetIP
	dnsResolverLookupNetIP = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	t.Cleanup(func() { dnsResolverLookupNetIP = origLookup })

	for i := range 20 {
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(time.Duration(i*50) * time.Microsecond)
			cancel()
		}()

		req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader([]byte(`{"host":"example.com","type":"A","server":"resolver.example.com:53"}`)))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(ctx)
		rec := httptest.NewRecorder()

		done := make(chan struct{})
		go func() {
			DnsHandler(rec, req)
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Deadlock or hanging goroutine on client disconnect")
		}
	}
}
