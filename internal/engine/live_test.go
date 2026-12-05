package engine

import (
	"os"
	"testing"
)

// Pin ambient operator env; tests override per-case with t.Setenv.
func TestMain(m *testing.M) {
	for _, k := range []string{
		"TARGET_POLICY", "ALLOW_PRIVATE_TARGETS",
		"GLOBALPING_TOKEN", "GLOBALPING_API",
	} {
		_ = os.Unsetenv(k)
	}
	os.Exit(m.Run())
}
