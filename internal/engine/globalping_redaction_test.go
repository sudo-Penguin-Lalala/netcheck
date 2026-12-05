package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })
	return &buf
}

func TestFailedMeasurementRawOutputNotEchoed(t *testing.T) {
	buf := captureLog(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "mid-1"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "failed",
			"results": []map[string]any{{"result": map[string]any{
				"rawOutput": "SECRET-BANNER https://user:pw@internal.test/x?token=s3cr3t#frag",
			}}},
		})
	}))
	defer server.Close()
	t.Setenv("GLOBALPING_API", server.URL)
	t.Setenv("TARGET_POLICY", "unrestricted")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := RunMeasurement(ctx, map[string]any{"target": "example.com", "type": "ping"})
	if err == nil {
		t.Fatal("expected error")
	}
	for _, leak := range []string{"SECRET-BANNER", "s3cr3t", "pw@", "internal.test"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("client error leaks %q: %v", leak, err)
		}
	}
	if !strings.Contains(err.Error(), "Globalping measurement failed") {
		t.Errorf("expected generic message, got %v", err)
	}
	for _, leak := range []string{"s3cr3t", "pw@", "frag"} {
		if strings.Contains(buf.String(), leak) {
			t.Errorf("log leaks %q: %s", leak, buf.String())
		}
	}
}

func TestSubmitRejectionLoggedSanitized(t *testing.T) {
	buf := captureLog(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad https://user:pw@x.test/p?token=s3cr3t#frag and https://y.test/q?key=s2"}`))
	}))
	defer server.Close()
	t.Setenv("GLOBALPING_API", server.URL)
	t.Setenv("TARGET_POLICY", "unrestricted")

	_, err := SubmitMeasurement(context.Background(), map[string]any{"target": "example.com"})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("client error leaks secret: %v", err)
	}
	for _, leak := range []string{"s3cr3t", "pw@", "key=s2", "frag"} {
		if strings.Contains(buf.String(), leak) {
			t.Errorf("submit log leaks %q: %s", leak, buf.String())
		}
	}
	if !strings.Contains(buf.String(), "rejected measurement") {
		t.Errorf("expected rejection logged, got %s", buf.String())
	}
}
