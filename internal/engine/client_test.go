package engine

import (
	"net/http"
	"net/url"
	"testing"
)

func TestGetHTTPClient_CheckRedirect(t *testing.T) {
	client := GetHTTPClient()
	if client == nil {
		t.Fatal("GetHTTPClient returned nil")
	}

	checkRedirect := client.CheckRedirect

	reqNonHTTP := &http.Request{URL: &url.URL{Scheme: "gopher", Host: "example.com"}}
	if err := checkRedirect(reqNonHTTP, nil); err == nil {
		t.Fatal("expected error for non-http/https scheme redirect")
	}

	reqValid := &http.Request{URL: &url.URL{Scheme: "https", Host: "example.com"}}
	via5 := make([]*http.Request, 5)
	for i := range via5 {
		via5[i] = reqValid
	}
	if err := checkRedirect(reqValid, via5); err == nil {
		t.Fatal("expected error after 5 redirects")
	}

	reqHTTP := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com"}}
	viaHTTPS := []*http.Request{{URL: &url.URL{Scheme: "https", Host: "example.com"}}}
	if err := checkRedirect(reqHTTP, viaHTTPS); err == nil {
		t.Fatal("expected error for scheme downgrade from https to http")
	}

	reqLoopback := &http.Request{URL: &url.URL{Scheme: "https", Host: "127.0.0.1"}}
	if err := checkRedirect(reqLoopback, nil); err == nil {
		t.Fatal("expected error for loopback IP redirect")
	}

	reqLoose := &http.Request{URL: &url.URL{Scheme: "https", Host: "0177.0.0.1"}}
	if err := checkRedirect(reqLoose, nil); err == nil {
		t.Fatal("expected error for loose IPv4 redirect")
	}

	reqPublic := &http.Request{URL: &url.URL{Scheme: "https", Host: "1.1.1.1"}}
	if err := checkRedirect(reqPublic, nil); err != nil {
		t.Fatalf("unexpected error for valid public redirect: %v", err)
	}

	// http -> https -> http must also be blocked as a downgrade
	viaHTTPThenHTTPS := []*http.Request{
		{URL: &url.URL{Scheme: "http", Host: "example.com"}},
		{URL: &url.URL{Scheme: "https", Host: "example.com"}},
	}
	if err := checkRedirect(reqHTTP, viaHTTPThenHTTPS); err == nil {
		t.Fatal("expected error for http -> https -> http downgrade redirect")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUserAgentTransport_DoesNotMutateRequest(t *testing.T) {
	var seenUA string
	tr := &userAgentTransport{
		base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenUA = r.Header.Get("User-Agent")
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		}),
	}

	// Non-nil empty Header must not be mutated.
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if _, err := tr.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := req.Header.Get("User-Agent"); got != "" {
		t.Fatalf("original request Header mutated: User-Agent=%q", got)
	}
	if seenUA != UserAgent {
		t.Fatalf("downstream User-Agent=%q, want %q", seenUA, UserAgent)
	}

	// Nil Header must not panic or mutate original.
	seenUA = ""
	reqNil := &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "https", Host: "example.com"}}
	if _, err := tr.RoundTrip(reqNil); err != nil {
		t.Fatalf("RoundTrip nil header: %v", err)
	}
	if reqNil.Header != nil {
		t.Fatalf("original nil Header mutated to %v", reqNil.Header)
	}
	if seenUA != UserAgent {
		t.Fatalf("downstream User-Agent for nil header=%q, want %q", seenUA, UserAgent)
	}
}
