package engine

import (
	"context"
	"errors"
	"testing"
)

func TestIsSafeRemoteTarget(t *testing.T) {
	ctx := context.Background()
	t.Setenv("TARGET_POLICY", "homelab")
	if err := IsSafeRemoteTarget(ctx, "1.1.1.1"); err != nil {
		t.Fatalf("homelab public: %v", err)
	}
	for _, target := range []string{"192.168.1.1", "10.0.0.5", "nas.lan", "fd00::1", "127.0.0.1"} {
		if err := IsSafeRemoteTarget(ctx, target); !errors.Is(err, ErrRestrictedIP) {
			t.Fatalf("homelab remote %q: err=%v want ErrRestrictedIP", target, err)
		}
		// Local policy still allows RFC1918 (port/DNS/rDNS path).
		if target == "192.168.1.1" {
			if err := IsSafeTarget(ctx, target); err != nil {
				t.Fatalf("homelab local %q: %v", target, err)
			}
		}
	}
	t.Setenv("TARGET_POLICY", "unrestricted")
	if err := IsSafeRemoteTarget(ctx, "192.168.1.1"); err != nil {
		t.Fatalf("unrestricted private: %v", err)
	}
	t.Setenv("TARGET_POLICY", "public")
	if err := IsSafeRemoteTarget(ctx, "192.168.1.1"); !errors.Is(err, ErrRestrictedIP) {
		t.Fatalf("public private: err=%v", err)
	}
}
