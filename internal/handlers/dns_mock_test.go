package handlers

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

func TestDnsHandler_RFC8900_TruncatedFallback(t *testing.T) {
	var uConn *net.UDPConn
	var tListener *net.TCPListener
	var port int
	var err error
	for range 10 {
		uConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			continue
		}
		port = uConn.LocalAddr().(*net.UDPAddr).Port
		tListener, err = net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
		if err == nil {
			break
		}
		uConn.Close()
		uConn = nil
	}
	if uConn == nil || tListener == nil {
		t.Fatalf("Failed to bind matching UDP+TCP loopback port after retries: %v", err)
	}

	var udpQueries, tcpQueries atomic.Int32
	var receivedUDPSize atomic.Uint32
	var receivedDO atomic.Bool

	udpReady := make(chan struct{})
	udpServer := dns.NewServer()
	udpServer.Net = "udp"
	udpServer.PacketConn = uConn
	udpServer.NotifyStartedFunc = func(context.Context) { close(udpReady) }
	udpServer.Handler = dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		r.Options = 0
		_ = r.Unpack()
		udpQueries.Add(1)
		receivedUDPSize.Store(uint32(r.UDPSize))
		receivedDO.Store(r.Security)

		qName := "test-truncated.example.com."
		var qType uint16 = dns.TypeA
		if len(r.Question) > 0 {
			qName = r.Question[0].Header().Name
			qType = dns.RRToType(r.Question[0])
		}

		resp := dns.NewMsg(qName, qType)
		resp.ID = r.ID
		resp.Response = true
		resp.Truncated = true // Force TC=1 to trigger TCP fallback
		_, _ = resp.WriteTo(w)
	})
	go func() { _ = udpServer.ListenAndServe() }()
	defer func() { udpServer.Shutdown(context.Background()) }()

	tcpReady := make(chan struct{})
	tcpServer := dns.NewServer()
	tcpServer.Net = "tcp"
	tcpServer.Listener = tListener
	tcpServer.NotifyStartedFunc = func(context.Context) { close(tcpReady) }
	tcpServer.Handler = dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		tcpQueries.Add(1)
		qName := "test-truncated.example.com."
		var qType uint16 = dns.TypeA
		if len(r.Question) > 0 {
			qName = r.Question[0].Header().Name
			qType = dns.RRToType(r.Question[0])
		}

		resp := dns.NewMsg(qName, qType)
		resp.ID = r.ID
		resp.Response = true
		rr, err := dns.New(qName + " 300 IN A 198.51.100.42")
		if err == nil {
			resp.Answer = append(resp.Answer, rr)
		}
		_, _ = resp.WriteTo(w)
	})
	go func() { _ = tcpServer.ListenAndServe() }()
	defer func() { tcpServer.Shutdown(context.Background()) }()

	<-udpReady
	<-tcpReady

	resolverAddr := fmt.Sprintf("127.0.0.1:%d", port)
	t.Setenv("TARGET_POLICY", "unrestricted")
	origPortCheck := isAllowedResolverPort
	isAllowedResolverPort = func(p int) bool { return p >= 1 && p <= 65535 }
	defer func() { isAllowedResolverPort = origPortCheck }()

	body, _ := json.Marshal(map[string]string{
		"host":   "test-truncated.example.com",
		"type":   "A",
		"server": resolverAddr,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	DnsHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK after TCP fallback, got %d: %s", rec.Code, rec.Body.String())
	}

	var res struct {
		Records  []string `json:"records"`
		Resolver string   `json:"resolver"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}

	if len(res.Records) != 1 || res.Records[0] != "198.51.100.42" {
		t.Fatalf("Expected record '198.51.100.42', got %v", res.Records)
	}

	if udpQueries.Load() != 1 {
		t.Errorf("Expected exactly 1 UDP query, got %d", udpQueries.Load())
	}
	if tcpQueries.Load() != 1 {
		t.Errorf("Expected exactly 1 TCP fallback query, got %d", tcpQueries.Load())
	}

	// RFC 8900 verification: 1232 bytes buffer size & DNSSEC OK
	if receivedUDPSize.Load() != 1232 {
		t.Errorf("Expected EDNS0 UDP buffer size 1232 (RFC 8900), got %d", receivedUDPSize.Load())
	}
	if !receivedDO.Load() {
		t.Errorf("Expected EDNS0 DO (DNSSEC OK) bit to be set true")
	}
}

func TestFormatRR_Comprehensive(t *testing.T) {
	tests := []struct {
		name     string
		rawRR    string
		expected string
	}{
		{"A", "example.com. 300 IN A 1.2.3.4", "1.2.3.4"},
		{"AAAA", "example.com. 300 IN AAAA 2001:db8::1", "2001:db8::1"},
		{"MX", "example.com. 300 IN MX 10 mail.example.com.", "10 mail.example.com"},
		{"NS", "example.com. 300 IN NS ns1.example.com.", "ns1.example.com"},
		{"CNAME", "www.example.com. 300 IN CNAME example.com.", "example.com"},
		{"TXT", "example.com. 300 IN TXT \"v=spf1 -all\"", "v=spf1 -all"},
		{"CAA", "example.com. 300 IN CAA 0 issue \"letsencrypt.org\"", "0 issue \"letsencrypt.org\""},
		{"SRV", "_sip._tcp.example.com. 300 IN SRV 10 60 5060 bigbox.example.com.", "10 60 5060 bigbox.example.com"},
		{"PTR", "1.0.0.127.in-addr.arpa. 300 IN PTR localhost.", "localhost"},
		{"DNSKEY", "example.com. 300 IN DNSKEY 256 3 8 AwEAAa...", "256 3 8 AwEAAa..."},
		{"DS", "example.com. 300 IN DS 12345 8 2 49FD46E6C4B45C55D4DD", "12345 8 2 49FD46E6C4B45C55D4DD"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rr, err := dns.New(tc.rawRR)
			if err != nil {
				t.Fatalf("Failed to create RR %s: %v", tc.rawRR, err)
			}
			got := formatRR(rr)
			if got != tc.expected {
				t.Errorf("formatRR(%s) = %q; want %q", tc.name, got, tc.expected)
			}
		})
	}
}

func startMockTCPDNSServer(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	// Bind both UDP and TCP on same ephemeral port so standard UDP query works cleanly.
	uConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	port := uConn.LocalAddr().(*net.UDPAddr).Port

	ready := make(chan struct{})
	srv := dns.NewServer()
	srv.Net = "udp"
	srv.PacketConn = uConn
	srv.NotifyStartedFunc = func(context.Context) { close(ready) }
	srv.Handler = handler
	go func() { _ = srv.ListenAndServe() }()
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	<-ready

	return fmt.Sprintf("127.0.0.1:%d", port)
}

func TestSharedTLSClient_ReadTimeoutConfigured(t *testing.T) {
	if sharedTLSClient == nil || sharedTLSClient.Transport == nil {
		t.Fatal("sharedTLSClient.Transport must not be nil")
	}
	if sharedTLSClient.Transport.ReadTimeout <= 0 {
		t.Fatalf("sharedTLSClient.Transport.ReadTimeout = %v, want > 0", sharedTLSClient.Transport.ReadTimeout)
	}
	if sharedTLSClient.Transport.WriteTimeout <= 0 {
		t.Fatalf("sharedTLSClient.Transport.WriteTimeout = %v, want > 0", sharedTLSClient.Transport.WriteTimeout)
	}
	if sharedTLSClient.Transport.Dialer == nil {
		t.Fatal("sharedTLSClient.Transport.Dialer must not be nil")
	}
	if sharedTLSClient.Transport.TLSConfig == nil || sharedTLSClient.Transport.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("sharedTLSClient.Transport.TLSConfig must enforce MinVersion TLS 1.2")
	}
}

func TestExchangeDNS_DoT_MockServer_SNIAndRaceFree(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dot.local.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"dot.local.test"}, // No 127.0.0.1 IP SAN: requires ServerName=dot.local.test
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	portStr := fmt.Sprintf("%d", rawLn.Addr().(*net.TCPAddr).Port)

	var seenSNI atomic.Value
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			seenSNI.Store(hello.ServerName)
			return nil, nil
		},
	})

	ready := make(chan struct{})
	dotSrv := dns.NewServer()
	dotSrv.Net = "tcp"
	dotSrv.Listener = tlsLn
	dotSrv.NotifyStartedFunc = func(context.Context) { close(ready) }
	dotSrv.Handler = dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		qName := "example.com."
		qType := dns.TypeA
		if len(r.Question) > 0 {
			qName = r.Question[0].Header().Name
			qType = dns.RRToType(r.Question[0])
		}
		resp := dns.NewMsg(qName, qType)
		resp.ID = r.ID
		resp.Response = true
		rr, _ := dns.New(qName + " 60 IN A 93.184.216.34")
		if rr != nil {
			resp.Answer = append(resp.Answer, rr)
		}
		_, _ = resp.WriteTo(w)
	})
	go func() { _ = dotSrv.ListenAndServe() }()
	t.Cleanup(func() { dotSrv.Shutdown(context.Background()) })
	<-ready

	origClient := sharedTLSClient
	origDoTCheck := isDoTResolverPort
	t.Cleanup(func() {
		sharedTLSClient = origClient
		isDoTResolverPort = origDoTCheck
	})

	tr := dns.NewTransport()
	tr.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}
	mockClient := dns.NewClient()
	mockClient.Transport = tr
	sharedTLSClient = mockClient
	isDoTResolverPort = func(p string) bool { return p == portStr }

	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			m := dns.NewMsg("example.com.", dns.TypeA)
			m.RecursionDesired = true
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			resp, err := exchangeDNS(ctx, m, net.JoinHostPort("127.0.0.1", portStr), "dot.local.test")
			if err != nil {
				t.Errorf("DoT exchangeDNS failed: %v", err)
				return
			}
			if resp == nil || len(resp.Answer) != 1 {
				t.Errorf("expected 1 DoT answer, got %+v", resp)
			}
		})
	}
	wg.Wait()

	if gotSNI, _ := seenSNI.Load().(string); gotSNI != "dot.local.test" {
		t.Fatalf("server observed SNI %q, want %q", gotSNI, "dot.local.test")
	}
	if sharedTLSClient.Transport.TLSConfig.ServerName != "" {
		t.Fatalf("sharedTLSClient.TLSConfig.ServerName was mutated to %q", sharedTLSClient.Transport.TLSConfig.ServerName)
	}
}

func TestDnsHandler_UnderscoreOwnerNames_MockServer(t *testing.T) {
	resolverAddr := startMockTCPDNSServer(t, dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		qName := r.Question[0].Header().Name
		qType := dns.RRToType(r.Question[0])
		resp := dns.NewMsg(qName, qType)
		resp.ID = r.ID
		resp.Response = true
		var rr dns.RR
		if qType == dns.TypeSRV {
			rr, _ = dns.New(qName + " 300 IN SRV 10 60 5060 sip.example.com.")
		} else {
			rr, _ = dns.New(qName + ` 300 IN TXT "v=DMARC1; p=reject"`)
		}
		if rr != nil {
			resp.Answer = append(resp.Answer, rr)
		}
		_, _ = resp.WriteTo(w)
	}))

	t.Setenv("TARGET_POLICY", "unrestricted")
	origPortCheck := isAllowedResolverPort
	isAllowedResolverPort = func(p int) bool { return p >= 1 && p <= 65535 }
	t.Cleanup(func() { isAllowedResolverPort = origPortCheck })

	cases := []struct {
		host  string
		rtype string
	}{
		{"_dmarc.example.com", "TXT"},
		{"_sip._tcp.example.com", "SRV"},
		{"_acme-challenge.example.com", "TXT"},
		{"selector._domainkey.example.com", "TXT"},
	}
	for _, tc := range cases {
		body, _ := json.Marshal(map[string]string{"host": tc.host, "type": tc.rtype, "server": resolverAddr})
		req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		DnsHandler(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("host=%q type=%q: expected 200, got %d: %s", tc.host, tc.rtype, rec.Code, rec.Body.String())
		}
	}
}

func TestDnsHandler_NonSuccessRCODE_MockServer(t *testing.T) {
	var returnRcode atomic.Uint32
	resolverAddr := startMockTCPDNSServer(t, dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		qName := r.Question[0].Header().Name
		qType := dns.RRToType(r.Question[0])
		resp := dns.NewMsg(qName, qType)
		resp.ID = r.ID
		resp.Response = true
		resp.Rcode = uint16(returnRcode.Load())
		_, _ = resp.WriteTo(w)
	}))

	t.Setenv("TARGET_POLICY", "unrestricted")
	origPortCheck := isAllowedResolverPort
	isAllowedResolverPort = func(p int) bool { return p >= 1 && p <= 65535 }
	t.Cleanup(func() { isAllowedResolverPort = origPortCheck })

	tests := []struct {
		name       string
		rcode      uint16
		wantStatus int
		wantSubstr string
		forbidStr  string
	}{
		{"FORMERR", dns.RcodeFormatError, http.StatusBadGateway, "FORMERR", "NOERROR"},
		{"NOTIMPL", dns.RcodeNotImplemented, http.StatusBadGateway, "NOTIMPL", "NOERROR"},
		{"SERVFAIL", dns.RcodeServerFailure, http.StatusBadGateway, "SERVFAIL", "NOERROR"},
		{"REFUSED", dns.RcodeRefused, http.StatusBadGateway, "REFUSED", "NOERROR"},
		{"NXDOMAIN", dns.RcodeNameError, http.StatusBadRequest, `"nxdomain"`, "NOERROR"},
		{"NODATA", dns.RcodeSuccess, http.StatusBadRequest, `"no_answer"`, "FORMERR"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			returnRcode.Store(uint32(tc.rcode))
			body, _ := json.Marshal(map[string]string{"host": "example.com", "type": "A", "server": resolverAddr})
			req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			DnsHandler(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("rcode=%s: got %d, want %d: %s", tc.name, rec.Code, tc.wantStatus, rec.Body.String())
			}
			out := rec.Body.String()
			if !strings.Contains(out, tc.wantSubstr) {
				t.Errorf("rcode=%s: expected %q in body, got %s", tc.name, tc.wantSubstr, out)
			}
			if tc.forbidStr != "" && strings.Contains(out, tc.forbidStr) {
				t.Errorf("rcode=%s: forbidden %q in body: %s", tc.name, tc.forbidStr, out)
			}
		})
	}
}

func TestSharedDNSAndTLSClients_FiveSecondTimeouts(t *testing.T) {
	if sharedDNSClient == nil || sharedDNSClient.Transport == nil {
		t.Fatal("sharedDNSClient.Transport must not be nil")
	}
	if sharedDNSClient.Transport.ReadTimeout != 5*time.Second || sharedDNSClient.Transport.WriteTimeout != 5*time.Second {
		t.Fatalf("sharedDNSClient timeouts = (%v, %v), want (5s, 5s)",
			sharedDNSClient.Transport.ReadTimeout, sharedDNSClient.Transport.WriteTimeout)
	}
	if sharedTLSClient == nil || sharedTLSClient.Transport == nil {
		t.Fatal("sharedTLSClient.Transport must not be nil")
	}
	if sharedTLSClient.Transport.ReadTimeout != 5*time.Second || sharedTLSClient.Transport.WriteTimeout != 5*time.Second {
		t.Fatalf("sharedTLSClient timeouts = (%v, %v), want (5s, 5s)",
			sharedTLSClient.Transport.ReadTimeout, sharedTLSClient.Transport.WriteTimeout)
	}
	sniClient := tlsClientForServerName("dns.google")
	if sniClient.Transport.ReadTimeout != 5*time.Second || sniClient.Transport.WriteTimeout != 5*time.Second {
		t.Fatalf("tlsClientForServerName timeouts = (%v, %v), want (5s, 5s)",
			sniClient.Transport.ReadTimeout, sniClient.Transport.WriteTimeout)
	}
}

func TestDnsHandler_QTypeTTLPreference_MockServer(t *testing.T) {
	var mode atomic.Int32
	resolverAddr := startMockTCPDNSServer(t, dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) {
		qName := r.Question[0].Header().Name
		qType := dns.RRToType(r.Question[0])
		resp := dns.NewMsg(qName, qType)
		resp.ID = r.ID
		resp.Response = true

		switch mode.Load() {
		case 0: // CNAME(3600) followed by A(60)
			rr1, _ := dns.New(qName + " 3600 IN CNAME target.example.com.")
			rr2, _ := dns.New("target.example.com. 60 IN A 93.184.216.34")
			resp.Answer = append(resp.Answer, rr1, rr2)
		case 1: // CNAME-only fallback
			rr1, _ := dns.New(qName + " 3600 IN CNAME target.example.com.")
			resp.Answer = append(resp.Answer, rr1)
		case 2: // CNAME(3600) followed by A(0)
			rr1, _ := dns.New(qName + " 3600 IN CNAME target.example.com.")
			rr2, _ := dns.New("target.example.com. 0 IN A 93.184.216.34")
			resp.Answer = append(resp.Answer, rr1, rr2)
		}
		_, _ = resp.WriteTo(w)
	}))

	t.Setenv("TARGET_POLICY", "unrestricted")
	origPortCheck := isAllowedResolverPort
	isAllowedResolverPort = func(p int) bool { return p >= 1 && p <= 65535 }
	t.Cleanup(func() { isAllowedResolverPort = origPortCheck })

	cases := []struct {
		name       string
		mode       int32
		wantTTL    uint32
		wantRecord string
	}{
		{"PreferQTypeOverCNAME", 0, 60, "93.184.216.34"},
		{"FallbackToCNAMEWhenNoQType", 1, 3600, "target.example.com"},
		{"PreferZeroQTypeTTLOverCNAME", 2, 0, "93.184.216.34"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mode.Store(tc.mode)
			body, _ := json.Marshal(map[string]string{"host": "alias.example.com", "type": "A", "server": resolverAddr})
			req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			DnsHandler(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
			}
			var res struct {
				Records []string `json:"records"`
				TTL     uint32   `json:"ttl"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
				t.Fatalf("decode failed: %v", err)
			}
			if res.TTL != tc.wantTTL {
				t.Errorf("ttl = %d, want %d", res.TTL, tc.wantTTL)
			}
			if len(res.Records) != 1 || res.Records[0] != tc.wantRecord {
				t.Errorf("records = %v, want [%s]", res.Records, tc.wantRecord)
			}
		})
	}
}

func TestDnsHandler_UDPTimeout_Returns504(t *testing.T) {
	uConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer uConn.Close()

	t.Setenv("TARGET_POLICY", "unrestricted")
	origPortCheck := isAllowedResolverPort
	isAllowedResolverPort = func(p int) bool { return p >= 1 && p <= 65535 }
	t.Cleanup(func() { isAllowedResolverPort = origPortCheck })

	origClient := sharedDNSClient
	tr := dns.NewTransport()
	tr.ReadTimeout = 150 * time.Millisecond
	tr.WriteTimeout = 150 * time.Millisecond
	mockClient := dns.NewClient()
	mockClient.Transport = tr
	sharedDNSClient = mockClient
	t.Cleanup(func() { sharedDNSClient = origClient })

	body, _ := json.Marshal(map[string]string{"host": "example.com", "type": "A", "server": uConn.LocalAddr().String()})
	req := httptest.NewRequest(http.MethodPost, "/api/dns", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	DnsHandler(rec, req)

	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504 Gateway Timeout on UDP blackhole, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"error":"timeout"`) {
		t.Errorf("expected timeout error code, got %s", rec.Body.String())
	}
}
