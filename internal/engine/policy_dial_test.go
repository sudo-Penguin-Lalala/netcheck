package engine

import (
	"context"
	"errors"
	"testing"
)

func TestDialerRejectsZone(t *testing.T) {
	_, err := SSRFDialContextWithPolicy(context.Background(), "tcp", "[2606:4700:4700::1111%eth0]:443", PolicyPublic)
	if !errors.Is(err, ErrRestrictedIP) {
		t.Fatalf("zoned dial err = %v, want ErrRestrictedIP", err)
	}
}

func TestInvalidPolicyFallsBackPublic(t *testing.T) {
	t.Setenv("TARGET_POLICY", "homelabb")
	t.Setenv("ALLOW_PRIVATE_TARGETS", "")
	if got := GetTargetPolicy(); got != PolicyPublic {
		t.Fatalf("invalid policy = %q, want public", got)
	}
}
