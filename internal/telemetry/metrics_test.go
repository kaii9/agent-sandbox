package telemetry

import (
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestAllTargetMetricsRegisteredAndBoundedLabels(t *testing.T) {
	t.Parallel()

	reg := prometheus.NewPedanticRegistry()
	m := NewMetrics(reg)

	m.ObserveHTTP("POST", "/v1/sessions", 201, 18*time.Millisecond)
	m.ObserveGRPC("/sandbox.v1.SandboxNodeService/AllocateSandbox", "OK", 12*time.Millisecond)
	m.ObserveColdStart("python3", "warm_pool", "fake", 22*time.Millisecond)
	m.ObserveWarmPoolAcquire("python3", "hit")
	m.SetWarmPoolAvailable("python3", 4)
	m.SetActiveSessions("python3", 2)
	m.ExecStarted()
	m.ExecFinished("python3", "EXITED", "", 40*time.Millisecond)
	m.AddStreamBytes("stdout", 1024)
	m.ObserveStreamTruncated("python3")
	m.ObserveLeaseTransition("ACTIVE", "PAUSING", "ok")
	m.ObserveLeaseFenced("exec")
	m.ObserveLeaseTakeover()
	m.ObserveIdempotency("created")
	m.ObserveRateLimited("rpm")
	m.ObserveEgress("blocked_ip")

	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}

	gotNames := make(map[string]bool, len(families))
	for _, f := range families {
		name := f.GetName()
		if !strings.HasPrefix(name, "agent_sandbox_") {
			t.Errorf("metric %q missing agent_sandbox_ prefix", name)
		}
		gotNames[name] = true
	}

	required := []string{
		"agent_sandbox_http_requests_total",
		"agent_sandbox_http_request_duration_seconds",
		"agent_sandbox_grpc_requests_total",
		"agent_sandbox_grpc_request_duration_seconds",
		"agent_sandbox_cold_start_duration_seconds",
		"agent_sandbox_warmpool_requests_total",
		"agent_sandbox_warmpool_slots_available",
		"agent_sandbox_active_sessions",
		"agent_sandbox_exec_in_flight",
		"agent_sandbox_exec_runs_total",
		"agent_sandbox_exec_duration_seconds",
		"agent_sandbox_stream_output_bytes_total",
		"agent_sandbox_stream_truncated_total",
		"agent_sandbox_lease_transitions_total",
		"agent_sandbox_lease_fenced_total",
		"agent_sandbox_lease_takeovers_total",
		"agent_sandbox_idempotency_total",
		"agent_sandbox_rate_limited_total",
		"agent_sandbox_egress_requests_total",
	}
	for _, name := range required {
		if !gotNames[name] {
			t.Errorf("missing required metric %s", name)
		}
	}

	forbiddenLabels := map[string]bool{
		"session_id":  true,
		"tenant_id":   true,
		"exec_id":     true,
		"node_id":     true,
		"sandbox_ref": true,
		"lease_token": true,
		"path":        true,
		"domain":      true,
		"command":     true,
	}
	for _, f := range families {
		for _, metric := range f.GetMetric() {
			for _, lp := range metric.GetLabel() {
				if forbiddenLabels[lp.GetName()] {
					t.Errorf("metric %q uses forbidden high-cardinality label %q", f.GetName(), lp.GetName())
				}
			}
		}
	}

	if problems, err := testutil.CollectAndLint(reg, "agent_sandbox_http_requests_total"); err != nil || len(problems) > 0 {
		t.Fatalf("lint problems = %v, err = %v", problems, err)
	}
}
