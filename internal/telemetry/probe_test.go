package telemetry

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func TestProbeMuxHealthReadyAndMetrics(t *testing.T) {
	t.Parallel()

	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	m.ObserveWarmPoolAcquire("python3", "hit")

	healthyMux := NewProbeMux(
		promhttp.HandlerFor(reg, promhttp.HandlerOpts{}),
		ProbeCheck{Name: "postgres", Check: func(context.Context) error { return nil }},
	)

	// /healthz
	rec := httptest.NewRecorder()
	healthyMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("/healthz = %d %s", rec.Code, rec.Body.String())
	}

	// /readyz healthy
	rec = httptest.NewRecorder()
	healthyMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ready"`) {
		t.Fatalf("/readyz = %d %s", rec.Code, rec.Body.String())
	}

	// /metrics
	rec = httptest.NewRecorder()
	healthyMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "agent_sandbox_warmpool_requests_total") {
		t.Fatalf("/metrics = %d %s", rec.Code, rec.Body.String())
	}

	// /readyz unhealthy dependency
	unhealthyMux := NewProbeMux(nil, ProbeCheck{
		Name:  "redis",
		Check: func(context.Context) error { return errors.New("connection refused") },
	})
	rec = httptest.NewRecorder()
	unhealthyMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"redis"`) {
		t.Fatalf("unhealthy /readyz = %d %s", rec.Code, rec.Body.String())
	}
}

func TestProbeBindServesAndShutsDown(t *testing.T) {
	t.Parallel()

	var draining atomic.Bool
	mux := NewProbeMux(nil, ProbeCheck{
		Name: "draining",
		Check: func(context.Context) error {
			if draining.Load() {
				return errors.New("shutting down")
			}
			return nil
		},
	})

	addr, stop, err := Bind("127.0.0.1:0", mux, nil)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	defer stop()

	// 1. Healthy state: both /healthz and /readyz return 200.
	resp, err := http.Get("http://" + addr + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz (healthy): %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ready"`) {
		t.Fatalf("healthy /readyz = %d %s", resp.StatusCode, string(body))
	}

	// 2. Drain state (simulating SIGTERM before stop()): /readyz flips to 503
	// while the probe server stays alive and /healthz continues returning 200.
	draining.Store(true)
	resp, err = http.Get("http://" + addr + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz (draining): %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), `"draining"`) {
		t.Fatalf("draining /readyz = %d %s; want 503 draining", resp.StatusCode, string(body))
	}

	resp, err = http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz (draining): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("draining /healthz = %d; want 200", resp.StatusCode)
	}

	// 3. Explicit stop() closes the probe server cleanly as the final shutdown step.
	stop()
	if r, err := http.Get("http://" + addr + "/healthz"); err == nil {
		r.Body.Close()
		t.Fatal("expected probe server to reject connections after stop()")
	}
}
