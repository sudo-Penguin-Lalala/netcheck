package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	Version           = "2.1"
	defaultClientOnce sync.Once
	defaultClient     *http.Client
	UserAgent         string
)

func init() {
	ver := strings.TrimSpace(os.Getenv("NETCHECK_VERSION"))
	if ver == "" {
		ver = Version
	} else {
		Version = ver
	}
	UserAgent = "NetCheck/" + Version + " (+https://github.com/sudo-Penguin-Lalala/netcheck)"
}

type userAgentTransport struct {
	base http.RoundTripper
}

func (t *userAgentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header == nil || req.Header.Get("User-Agent") == "" {
		req = req.Clone(req.Context())
		if req.Header == nil {
			req.Header = make(http.Header)
		}
		req.Header.Set("User-Agent", UserAgent)
	}
	return t.base.RoundTrip(req)
}

func NewSSRFTransport() *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return SSRFDialContextWithPolicy(ctx, network, address, UpstreamPolicy())
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		MaxConnsPerHost:       128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
}

func GetHTTPClient() *http.Client {
	defaultClientOnce.Do(func() {
		defaultClient = &http.Client{
			Transport: &userAgentTransport{base: NewSSRFTransport()},
			Timeout:   35 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
					return fmt.Errorf("blocked non-http redirect scheme: %s", req.URL.Scheme)
				}
				if len(via) >= 5 {
					return errors.New("stopped after 5 redirects")
				}
				if req.URL.Scheme == "http" && slices.ContainsFunc(via, func(prev *http.Request) bool {
					return prev.URL.Scheme == "https"
				}) {
					return errors.New("disallowed scheme downgrade from https to http")
				}
				host := req.URL.Hostname()
				if ip, err := netip.ParseAddr(host); err == nil {
					ip = ip.WithZone("").Unmap()
					if IsRestrictedIPWithPolicy(ip, UpstreamPolicy()) {
						return ErrRestrictedIP
					}
				} else if ip, ok := ParseLooseIPv4(host); ok {
					ip = ip.WithZone("").Unmap()
					if IsRestrictedIPWithPolicy(ip, UpstreamPolicy()) {
						return ErrRestrictedIP
					}
				} else if UpstreamPolicy() == PolicyPublic && IsInternalHostname(host) {
					return ErrRestrictedIP
				}
				return nil
			},
		}
	})
	return defaultClient
}
