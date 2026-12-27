package telemetry

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr, err := Bind(ctx, "127.0.0.1:0", NewProbeMux(nil), cancel)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok"`) {
		t.Fatalf("unexpected /healthz response: %d %s", resp.StatusCode, string(body))
	}
	cancel()
}
