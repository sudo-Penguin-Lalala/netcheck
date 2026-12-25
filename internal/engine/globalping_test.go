package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGlobalpingRunMeasurement_Success(t *testing.T) {
	var pollCount atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodPost && r.URL.Path == "/measurements" {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "test-mid-123"})
			return
		}

		if r.Method == http.MethodGet && r.URL.Path == "/measurements/test-mid-123" {
			if pollCount.Add(1) < 3 {
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":     "test-mid-123",
					"status": "in-progress",
				})
				return
			}

			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":     "test-mid-123",
				"status": "finished",
				"results": []map[string]any{
					{
						"result": map[string]any{
							"rawOutput": "PING 1.1.1.1 56 data bytes",
						},
					},
				},
			})
			return
		}

		http.NotFound(w, r)
	}))
	defer server.Close()

	t.Setenv("GLOBALPING_API", server.URL)
	t.Setenv("TARGET_POLICY", "unrestricted")
	t.Setenv("ALLOW_PRIVATE_TARGETS", "1")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	payload := map[string]any{
		"target": "1.1.1.1",
		"type":   "ping",
	}

	resBytes, err := RunMeasurement(ctx, payload)
	if err != nil {
		t.Fatalf("RunMeasurement failed: %v", err)
	}

	var res map[string]any
	if err := json.Unmarshal(resBytes, &res); err != nil {
		t.Fatalf("Failed to parse returned JSON: %v", err)
	}

	if res["status"] != "finished" {
		t.Errorf("Expected status 'finished', got %v", res["status"])
	}

	if pollCount.Load() < 3 {
		t.Errorf("Expected at least 3 polls, got %d", pollCount.Load())
	}
}

func TestBuildLocations(t *testing.T) {
	if locs := BuildLocations("world"); locs != nil {
		t.Errorf("expected nil for world, got %+v", locs)
	}
	if locs := BuildLocations("WORLD"); locs != nil {
		t.Errorf("expected nil for WORLD, got %+v", locs)
	}

	continents := []string{"AS", "AF", "EU", "NA", "SA", "OC"}
	for _, c := range continents {
		locs := BuildLocations(c)
		if len(locs) != 1 {
			t.Fatalf("expected 1 location for %s, got %d", c, len(locs))
		}
		if locs[0].Continent != c || locs[0].Magic != "" {
			t.Errorf("expected Continent=%s and empty Magic, got %+v", c, locs[0])
		}

		b, err := json.Marshal(locs[0])
		if err != nil {
			t.Fatalf("marshal error: %v", err)
		}
		expectedJSON := `{"continent":"` + c + `"}`
		if string(b) != expectedJSON {
			t.Errorf("expected JSON %s, got %s", expectedJSON, string(b))
		}
	}
}

func TestGlobalpingError(t *testing.T) {
	err := &GlobalpingError{
		StatusCode: 429,
		Code:       "rate_limit_exceeded",
		Message:    "Too many requests",
	}
	expected := "[429 rate_limit_exceeded] Too many requests"
	if err.Error() != expected {
		t.Fatalf("expected error string %q, got %q", expected, err.Error())
	}
}

func TestSubmitMeasurement_SanitizesConnectionErrorAndPropagatesDeadline(t *testing.T) {
	// Bind an ephemeral port and close immediately to guarantee connection refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	t.Setenv("GLOBALPING_API", "http://"+closedAddr)
	t.Setenv("TARGET_POLICY", "unrestricted")

	_, err = SubmitMeasurement(context.Background(), map[string]any{"type": "ping", "target": "1.1.1.1"})
	if err == nil {
		t.Fatal("expected error for closed upstream, got nil")
	}
	var gpErr *GlobalpingError
	if !errors.As(err, &gpErr) {
		t.Fatalf("expected *GlobalpingError, got %T: %v", err, err)
	}
	if gpErr.StatusCode != http.StatusBadGateway {
		t.Errorf("expected 502, got %d", gpErr.StatusCode)
	}
	if strings.Contains(gpErr.Message, "127.0.0.1") || strings.Contains(gpErr.Message, "connection refused") {
		t.Errorf("connection error message leaked internal details: %q", gpErr.Message)
	}
	if gpErr.Message != "Globalping upstream connection failed" {
		t.Errorf("unexpected message %q", gpErr.Message)
	}

	// Expired context must propagate context.DeadlineExceeded so HandleError yields 504.
	expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, err = SubmitMeasurement(expiredCtx, map[string]any{"type": "ping", "target": "1.1.1.1"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
}

func TestRunMeasurement_CapsDeadlineAt50Seconds(t *testing.T) {
	if measurementTimeout != 50*time.Second {
		t.Fatalf("measurementTimeout = %v, want 50s (< 60s server WriteTimeout)", measurementTimeout)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/measurements" {
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "mid-cap-50s"})
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/measurements/mid-cap-50s" {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "mid-cap-50s", "status": "finished"})
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	t.Setenv("GLOBALPING_API", server.URL)
	t.Setenv("TARGET_POLICY", "unrestricted")

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if _, err := RunMeasurement(ctx, map[string]any{"target": "1.1.1.1", "type": "ping"}); err != nil {
		t.Fatalf("RunMeasurement failed: %v", err)
	}
}

func TestSubmitMeasurement_PropagatesCanceled(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]string{"id": "should-not-run"})
	}))
	defer server.Close()

	t.Setenv("GLOBALPING_API", server.URL)
	t.Setenv("TARGET_POLICY", "unrestricted")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := SubmitMeasurement(ctx, map[string]any{"type": "ping", "target": "1.1.1.1"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %T: %v", err, err)
	}
	if _, ok := errors.AsType[*GlobalpingError](err); ok {
		t.Fatalf("canceled SubmitMeasurement must not wrap as *GlobalpingError: %v", err)
	}
}

func TestPollMeasurement_ConsistentDeadlineError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "mid-expired", "status": "in-progress"})
	}))
	defer server.Close()

	t.Setenv("GLOBALPING_API", server.URL)
	t.Setenv("TARGET_POLICY", "unrestricted")

	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	_, err := PollMeasurement(ctx, "mid-expired")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded from expired PollMeasurement, got %T: %v", err, err)
	}
}
