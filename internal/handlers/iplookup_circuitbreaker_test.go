package handlers

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPrimaryCircuitBreaker_StateTransitions(t *testing.T) {
	recordPrimarySuccess()

	if !isPrimaryOpen() {
		t.Fatal("expected primary circuit to be open initially")
	}

	for i := 0; i < 4; i++ {
		recordPrimaryFailure()
		if !isPrimaryOpen() {
			t.Fatalf("circuit tripped prematurely at failure count %d", i+1)
		}
	}

	recordPrimaryFailure()
	if isPrimaryOpen() {
		t.Fatal("expected circuit to be closed (tripped) after 5 failures")
	}

	recordPrimaryFailure()
	if isPrimaryOpen() {
		t.Fatal("expected circuit to remain tripped on additional failures")
	}

	recordPrimarySuccess()
	if !isPrimaryOpen() {
		t.Fatal("expected circuit to recover immediately upon success")
	}
}

func TestPrimaryCircuitBreaker_Expiration(t *testing.T) {
	recordPrimarySuccess()

	primaryFailCount.Store(5)
	primaryCircuitUntil.Store(time.Now().Add(-100 * time.Millisecond).UnixNano())

	if !isPrimaryOpen() {
		t.Fatal("expected expired circuit breaker to automatically re-open")
	}

	if primaryFailCount.Load() != 0 {
		t.Fatalf("expected fail count reset to 0, got %d", primaryFailCount.Load())
	}
	if primaryCircuitUntil.Load() != 0 {
		t.Fatalf("expected circuit until reset to 0, got %d", primaryCircuitUntil.Load())
	}
}

func TestPrimaryCircuitBreaker_ConcurrentRaces(t *testing.T) {
	recordPrimarySuccess()
	defer recordPrimarySuccess()

	const workers = 8
	const iterations = 500

	var wg sync.WaitGroup
	wg.Add(workers * 3)

	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				recordPrimaryFailure()
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				recordPrimarySuccess()
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				_ = isPrimaryOpen()
			}
		}()
	}

	wg.Wait()
}

func TestClientIPHandler_PlainText(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1")
	t.Setenv("TRUST_CF_HEADER", "1")
	req1 := httptest.NewRequest(http.MethodGet, "/api/ip", nil)
	req1.RemoteAddr = "127.0.0.1:12345"
	req1.Header.Set("CF-Connecting-IP", "203.0.113.195")
	req1.Header.Set("Accept", "text/plain")
	rec1 := httptest.NewRecorder()
	ClientIPHandler(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec1.Code)
	}
	if !strings.Contains(rec1.Body.String(), "203.0.113.195") {
		t.Fatalf("expected client IP in body, got %q", rec1.Body.String())
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/ip", nil)
	req2.RemoteAddr = "198.51.100.50:54321"
	req2.Header.Set("User-Agent", "curl/8.5.0")
	rec2 := httptest.NewRecorder()
	ClientIPHandler(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec2.Code)
	}
	if !strings.Contains(rec2.Body.String(), "198.51.100.50") {
		t.Fatalf("expected client IP in body, got %q", rec2.Body.String())
	}

	req3 := httptest.NewRequest(http.MethodGet, "/api/ip?format=text", nil)
	req3.RemoteAddr = "192.0.2.1:8080"
	rec3 := httptest.NewRecorder()
	ClientIPHandler(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec3.Code)
	}
	if !strings.Contains(rec3.Body.String(), "192.0.2.1") {
		t.Fatalf("expected client IP in body, got %q", rec3.Body.String())
	}
}

func TestHeadersHandler_MethodNotAllowed(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/headers", nil)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	HeadersHandler(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 Method Not Allowed, got %d", rec.Code)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetchIPInfo_MockUpstreams_And_CGNAT(t *testing.T) {
	cgnat := fetchIPInfo(context.Background(), "100.64.10.5", true)
	if cgnat == nil || cgnat["country"] != "Private Network" {
		t.Fatalf("expected CGNAT self-check local placeholder, got %v", cgnat)
	}

	origClient := geoIPClientFunc
	defer func() { geoIPClientFunc = origClient }()

	primaryFailCount.Store(0)
	primaryCircuitUntil.Store(0)
	ipLookupCache.Purge()

	geoIPClientFunc = func() *http.Client {
		return &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Host, "ipwho.is") {
					return &http.Response{
						StatusCode: http.StatusInternalServerError,
						Body:       io.NopCloser(strings.NewReader(`{}`)),
						Header:     make(http.Header),
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body: io.NopCloser(strings.NewReader(
						`{"ip":"1.1.1.1","country_name":"Australia","region":"QLD","city":"Brisbane","asn":"AS13335","org":"Cloudflare"}`,
					)),
					Header: make(http.Header),
				}, nil
			}),
		}
	}

	info := fetchIPInfo(context.Background(), "1.1.1.1", false)
	if info == nil || info["asn"] != 13335 || info["org"] != "Cloudflare" {
		t.Fatalf("expected fallback GeoIP data for 1.1.1.1, got %v", info)
	}
}
