package handlers

import (
	"os"
	"testing"
)

// Live tests hit real DNS/WHOIS upstreams: opt-in only, so CI and default
// local runs stay hermetic. Enable with NETCHECK_LIVE_TESTS=1.
func liveTestsEnabled() bool { return os.Getenv("NETCHECK_LIVE_TESTS") == "1" }

func requireLive(t *testing.T) {
	t.Helper()
	if !liveTestsEnabled() {
		t.Skip("live network test: set NETCHECK_LIVE_TESTS=1 to run")
	}
}

// Pin ambient operator env so a dev box with homelab/auth/proxy settings
// cannot change test outcomes. Tests override per-case with t.Setenv.
func TestMain(m *testing.M) {
	for _, k := range []string{
		"TARGET_POLICY", "ALLOW_PRIVATE_TARGETS", "AUTH_TOKEN",
		"TRUSTED_PROXIES", "TRUST_CF_HEADER", "ALLOWED_ORIGINS",
		"GLOBALPING_TOKEN", "GLOBALPING_API", "DISABLE_RAW_WHOIS",
		"RDAP_BASE_URL", "IANA_WHOIS_SERVER",
	} {
		_ = os.Unsetenv(k)
	}
	os.Exit(m.Run())
}
