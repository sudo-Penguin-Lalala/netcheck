package engine

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestValidateAPIBase(t *testing.T) {
	ok := []string{"", "https://api.globalping.io/v1", "http://127.0.0.1:8080/v1", "http://localhost:8080"}
	for _, raw := range ok {
		if _, err := validateAPIBase(raw); err != nil {
			t.Errorf("validateAPIBase(%q) err=%v, want ok", raw, err)
		}
	}
	bad := []string{"http://api.globalping.io/v1", "https://user:pass@api.globalping.io/v1", "https://api.globalping.io/v1?x=1", "https://api.globalping.io/v1#frag", "ftp://api.globalping.io", "://nope"}
	for _, raw := range bad {
		if _, err := validateAPIBase(raw); err == nil {
			t.Errorf("validateAPIBase(%q) err=nil, want reject", raw)
		}
	}
}

func TestUpstreamDialerHomelabBlocksPrivate(t *testing.T) {
	t.Setenv("TARGET_POLICY", "homelab")
	if UpstreamPolicy() != PolicyPublic {
		t.Fatalf("UpstreamPolicy=%v want public", UpstreamPolicy())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := SSRFDialContextWithPolicy(ctx, "tcp", "192.168.1.1:443", UpstreamPolicy())
	if !errors.Is(err, ErrRestrictedIP) {
		t.Fatalf("upstream dial private err=%v want ErrRestrictedIP", err)
	}
	_, err = SSRFDialContextWithPolicy(ctx, "tcp", "nas.lan:443", UpstreamPolicy())
	if !errors.Is(err, ErrRestrictedIP) {
		t.Fatalf("upstream dial internal err=%v want ErrRestrictedIP", err)
	}
}
