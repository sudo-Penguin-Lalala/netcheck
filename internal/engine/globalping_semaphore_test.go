package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestRunMeasurement_SemaphoreCap(t *testing.T) {
	entered := make(chan struct{}, 16)
	release := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			entered <- struct{}{}
			<-release
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "x"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "finished", "results": []any{}})
	}))
	defer srv.Close()
	defer once.Do(func() { close(release) })
	t.Setenv("GLOBALPING_API", srv.URL)
	t.Setenv("TARGET_POLICY", "unrestricted") // loopback mock

	errs := make(chan error, 7)
	for i := 0; i < 7; i++ {
		go func() {
			_, err := RunMeasurement(context.Background(), map[string]any{"target": "1.1.1.1", "type": "ping"})
			errs <- err
		}()
	}

	for i := 0; i < 6; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d measurements admitted", i)
		}
	}
	// 7th must fail fast with 429 while the 6 are still blocked upstream.
	select {
	case err := <-errs:
		var gpErr *GlobalpingError
		if !errors.As(err, &gpErr) || gpErr.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("7th measurement err=%v, want 429 GlobalpingError", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("7th measurement queued instead of failing fast")
	}

	once.Do(func() { close(release) })
	for i := 0; i < 6; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("admitted measurement failed: %v", err)
		}
	}
	// Slot freed: next call admitted.
	if _, err := RunMeasurement(context.Background(), map[string]any{"target": "1.1.1.1", "type": "ping"}); err != nil {
		t.Fatalf("post-release measurement failed: %v", err)
	}
}
