package handlers

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWhoisHandler_Hermetic_RDAPSuccess(t *testing.T) {
	mockRDAP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/domain/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"entities": [
				{
					"roles": ["registrar"],
					"vcardArray": ["vcard", [
						["fn", {}, "text", "Hermetic Mock Registrar LLC"]
					]]
				}
			],
			"events": [
				{"eventAction": "registration", "eventDate": "2020-05-15T10:00:00Z"},
				{"eventAction": "expiration", "eventDate": "2030-05-15T10:00:00Z"}
			],
			"nameservers": [
				{"ldhName": "ns1.mock-hermetic.org."},
				{"ldhName": "ns2.mock-hermetic.org."}
			]
		}`))
	}))
	defer mockRDAP.Close()

	t.Setenv("RDAP_BASE_URL", mockRDAP.URL)
	t.Setenv("TARGET_POLICY", "unrestricted")

	target := "test-hermetic-rdap-success.org"
	whoisCache.Remove(target)
	t.Cleanup(func() { whoisCache.Remove(target) })
	body, _ := json.Marshal(map[string]string{"target": target})
	req := httptest.NewRequest(http.MethodPost, "/api/whois", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	WhoisHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var res WhoisResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if res.Registrar == nil || *res.Registrar != "Hermetic Mock Registrar LLC" {
		t.Errorf("Expected registrar 'Hermetic Mock Registrar LLC', got %v", res.Registrar)
	}
	if res.Created == nil || *res.Created != "2020-05-15T10:00:00Z" {
		t.Errorf("Expected created date '2020-05-15T10:00:00Z', got %v", res.Created)
	}
	if res.Expires == nil || *res.Expires != "2030-05-15T10:00:00Z" {
		t.Errorf("Expected expires date '2030-05-15T10:00:00Z', got %v", res.Expires)
	}
	if len(res.Nameservers) != 2 || res.Nameservers[0] != "ns1.mock-hermetic.org" {
		t.Errorf("Expected nameservers, got %v", res.Nameservers)
	}
}

func TestWhoisHandler_Hermetic_RDAP500_FallbackToRawWHOIS(t *testing.T) {
	mockRDAP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error": "internal rdap failure"}`))
	}))
	defer mockRDAP.Close()

	// Referral server simulating registrar port 43 WHOIS
	refListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to listen referral: %v", err)
	}
	defer refListener.Close()

	go func() {
		for {
			conn, err := refListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				_, _ = reader.ReadString('\n')
				rawWhois := "Registrar: Port43 Fallback Registrar\r\n" +
					"Creation Date: 2022-01-01\r\n" +
					"Registry Expiry Date: 2032-01-01\r\n" +
					"Name Server: ns1.fallback-port43.com\r\n" +
					"Name Server: ns2.fallback-port43.com\r\n"
				_, _ = io.WriteString(c, rawWhois)
			}(conn)
		}
	}()

	// Root IANA server referring query to refListener
	ianaListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to listen iana: %v", err)
	}
	defer ianaListener.Close()

	go func() {
		for {
			conn, err := ianaListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				_, _ = reader.ReadString('\n')
				// Send referral pointing to refListener
				refAddr := refListener.Addr().String()
				_, _ = io.WriteString(c, fmt.Sprintf("refer: %s\r\nwhois: %s\r\n", refAddr, refAddr))
			}(conn)
		}
	}()

	t.Setenv("RDAP_BASE_URL", mockRDAP.URL)
	t.Setenv("IANA_WHOIS_SERVER", ianaListener.Addr().String())
	t.Setenv("TARGET_POLICY", "unrestricted")
	origWhoisPort := isAllowedWhoisPort
	isAllowedWhoisPort = func(p string) bool { return p != "" }
	defer func() { isAllowedWhoisPort = origWhoisPort }()

	target := "test-hermetic-fallback-500.com"
	whoisCache.Remove(target)
	t.Cleanup(func() { whoisCache.Remove(target) })
	body, _ := json.Marshal(map[string]string{"target": target})
	req := httptest.NewRequest(http.MethodPost, "/api/whois", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	WhoisHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected status 200 on RDAP 500 fallback, got %d: %s", rec.Code, rec.Body.String())
	}

	var res WhoisResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if res.Registrar == nil || *res.Registrar != "Port43 Fallback Registrar" {
		t.Errorf("Expected registrar 'Port43 Fallback Registrar', got %v", res.Registrar)
	}
	if res.Created == nil || *res.Created != "2022-01-01" {
		t.Errorf("Expected created date '2022-01-01', got %v", res.Created)
	}
	if res.Expires == nil || *res.Expires != "2032-01-01" {
		t.Errorf("Expected expires date '2032-01-01', got %v", res.Expires)
	}
	if len(res.Nameservers) != 2 || res.Nameservers[0] != "ns1.fallback-port43.com" {
		t.Errorf("Expected nameservers, got %v", res.Nameservers)
	}
}

func TestWhoisHandler_Hermetic_RDAP429_FallbackToRawWHOIS(t *testing.T) {
	mockRDAP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error": "rate limited by rdap.org"}`))
	}))
	defer mockRDAP.Close()

	directListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to listen direct whois: %v", err)
	}
	defer directListener.Close()

	go func() {
		for {
			conn, err := directListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				_, _ = reader.ReadString('\n')
				rawWhois := "Registrar: Direct IANA Registrar\r\n" +
					"Creation Date: 2019-11-20\r\n" +
					"Registry Expiry Date: 2029-11-20\r\n" +
					"Name Server: ns1.iana-direct.com\r\n"
				_, _ = io.WriteString(c, rawWhois)
			}(conn)
		}
	}()

	t.Setenv("RDAP_BASE_URL", mockRDAP.URL)
	t.Setenv("IANA_WHOIS_SERVER", directListener.Addr().String())
	t.Setenv("TARGET_POLICY", "unrestricted")
	origWhoisPort := isAllowedWhoisPort
	isAllowedWhoisPort = func(p string) bool { return p != "" }
	defer func() { isAllowedWhoisPort = origWhoisPort }()

	target := "test-hermetic-fallback-429.com"
	whoisCache.Remove(target)
	t.Cleanup(func() { whoisCache.Remove(target) })
	body, _ := json.Marshal(map[string]string{"target": target})
	req := httptest.NewRequest(http.MethodPost, "/api/whois", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	WhoisHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected status 200 on RDAP 429 fallback, got %d: %s", rec.Code, rec.Body.String())
	}

	var res WhoisResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if res.Registrar == nil || *res.Registrar != "Direct IANA Registrar" {
		t.Errorf("Expected registrar 'Direct IANA Registrar', got %v", res.Registrar)
	}
	if len(res.Nameservers) != 1 || res.Nameservers[0] != "ns1.iana-direct.com" {
		t.Errorf("Expected nameservers, got %v", res.Nameservers)
	}
}

func TestWhoisHandler_Hermetic_DisableRawWhois_RDAP404(t *testing.T) {
	mockRDAP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errorCode":404,"title":"Domain not found"}`))
	}))
	defer mockRDAP.Close()

	target := "unregistered-rdap-404-test.org"
	whoisCache.Remove(target)
	whoisNegCache.Remove(target)
	defer whoisNegCache.Remove(target)

	t.Setenv("RDAP_BASE_URL", mockRDAP.URL)
	t.Setenv("DISABLE_RAW_WHOIS", "1")
	t.Setenv("TARGET_POLICY", "unrestricted")

	body, _ := json.Marshal(map[string]string{"target": target})
	req := httptest.NewRequest(http.MethodPost, "/api/whois", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	WhoisHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for RDAP 404 with DISABLE_RAW_WHOIS=1, got %d: %s", rec.Code, rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte(`"nameservers":null`)) {
		t.Errorf("expected non-null empty nameservers slice, got: %s", rec.Body.String())
	}

	var res WhoisResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if !isNoMatchResult(&res) {
		t.Errorf("expected isNoMatchResult=true for RDAP 404 result, got %+v", res)
	}
}
