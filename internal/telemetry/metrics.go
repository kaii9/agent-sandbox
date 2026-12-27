package telemetry

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics aggregates Control Plane and Sandbox Node Prometheus collectors
// under a single registry with strictly bounded label cardinality.
type Metrics struct {
	httpTotal            *prometheus.CounterVec
	httpDuration         *prometheus.HistogramVec
	grpcTotal            *prometheus.CounterVec
	grpcDuration         *prometheus.HistogramVec
	coldStartDuration    *prometheus.HistogramVec
	warmPoolRequests     *prometheus.CounterVec
	warmPoolAvailable    *prometheus.GaugeVec
	activeSessions       *prometheus.GaugeVec
	execInFlight         prometheus.Gauge
	execRunsTotal        *prometheus.CounterVec
	execDuration         *prometheus.HistogramVec
	streamOutputBytes    *prometheus.CounterVec
	streamTruncatedTotal *prometheus.CounterVec
	leaseTransitions     *prometheus.CounterVec
	leaseFencedTotal     *prometheus.CounterVec
	leaseTakeoversTotal  prometheus.Counter
	idempotencyTotal     *prometheus.CounterVec
	rateLimitedTotal     *prometheus.CounterVec
	egressRequestsTotal  *prometheus.CounterVec
}

// NewMetrics creates and registers all agent-sandbox collectors into reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := newMetrics()
	reg.MustRegister(
		m.httpTotal,
		m.httpDuration,
		m.grpcTotal,
		m.grpcDuration,
		m.coldStartDuration,
		m.warmPoolRequests,
		m.warmPoolAvailable,
		m.activeSessions,
		m.execInFlight,
		m.execRunsTotal,
		m.execDuration,
		m.streamOutputBytes,
		m.streamTruncatedTotal,
		m.leaseTransitions,
		m.leaseFencedTotal,
		m.leaseTakeoversTotal,
		m.idempotencyTotal,
		m.rateLimitedTotal,
		m.egressRequestsTotal,
	)
	return m
}

func newMetrics() *Metrics {
	return &Metrics{
		httpTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_sandbox_http_requests_total",
			Help: "Total HTTP/SSE/MCP requests served by the Control Plane.",
		}, []string{"method", "route", "status_class"}),

		httpDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "agent_sandbox_http_request_duration_seconds",
			Help:    "HTTP request duration in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"method", "route"}),

		grpcTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_sandbox_grpc_requests_total",
			Help: "Total internal Control Plane <-> Node gRPC requests by status code.",
		}, []string{"method", "code"}),

		grpcDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "agent_sandbox_grpc_request_duration_seconds",
			Help:    "Internal gRPC request duration in seconds.",
			Buckets: []float64{0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		}, []string{"method"}),

		coldStartDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "agent_sandbox_cold_start_duration_seconds",
			Help:    "Sandbox session allocation latency by template, allocation source, and runtime.",
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.15, 0.25, 0.5, 1, 2.5, 5},
		}, []string{"template", "source", "runtime"}),

		warmPoolRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_sandbox_warmpool_requests_total",
			Help: "Total Warm Pool acquisition attempts by template and outcome.",
		}, []string{"template", "result"}),

		warmPoolAvailable: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "agent_sandbox_warmpool_slots_available",
			Help: "Currently ready warm sandbox slots per template.",
		}, []string{"template"}),

		activeSessions: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "agent_sandbox_active_sessions",
			Help: "Currently active sandbox sessions per template.",
		}, []string{"template"}),

		execInFlight: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "agent_sandbox_exec_in_flight",
			Help: "Number of ExecStream commands currently executing.",
		}),

		execRunsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_sandbox_exec_runs_total",
			Help: "Total sandbox command executions by template, status, and error code.",
		}, []string{"template", "status", "error_code"}),

		execDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "agent_sandbox_exec_duration_seconds",
			Help:    "Sandbox command execution latency in seconds.",
			Buckets: []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 15, 30, 60},
		}, []string{"template", "status"}),

		streamOutputBytes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_sandbox_stream_output_bytes_total",
			Help: "Total bytes streamed from sandbox stdout/stderr.",
		}, []string{"stream"}),

		streamTruncatedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_sandbox_stream_truncated_total",
			Help: "Total sandbox executions truncated due to max output byte cap.",
		}, []string{"template"}),

		leaseTransitions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_sandbox_lease_transitions_total",
			Help: "Total Control Plane session state CAS transitions.",
		}, []string{"from", "to", "result"}),

		leaseFencedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_sandbox_lease_fenced_total",
			Help: "Total operations rejected due to stale or mismatched fencing token.",
		}, []string{"operation"}),

		leaseTakeoversTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "agent_sandbox_lease_takeovers_total",
			Help: "Total expired session leases reclaimed or taken over.",
		}),

		idempotencyTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_sandbox_idempotency_total",
			Help: "Total Idempotency-Key outcomes (created, replayed, conflict).",
		}, []string{"result"}),

		rateLimitedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_sandbox_rate_limited_total",
			Help: "Total requests rejected by tenant rate limits or active session quotas.",
		}, []string{"reason"}),

		egressRequestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "agent_sandbox_egress_requests_total",
			Help: "Total outbound requests processed by the controlled Egress proxy.",
		}, []string{"decision"}),
	}
}

func (m *Metrics) ObserveHTTP(method, route string, status int, d time.Duration) {
	m.httpTotal.WithLabelValues(method, route, statusClass(status)).Inc()
	m.httpDuration.WithLabelValues(method, route).Observe(d.Seconds())
}

func (m *Metrics) ObserveGRPC(method, code string, d time.Duration) {
	m.grpcTotal.WithLabelValues(method, code).Inc()
	m.grpcDuration.WithLabelValues(method).Observe(d.Seconds())
}

func (m *Metrics) ObserveColdStart(template, source, runtimeName string, d time.Duration) {
	m.coldStartDuration.WithLabelValues(template, source, runtimeName).Observe(d.Seconds())
}

func (m *Metrics) ObserveWarmPoolAcquire(template, result string) {
	m.warmPoolRequests.WithLabelValues(template, result).Inc()
}

func (m *Metrics) SetWarmPoolAvailable(template string, count float64) {
	m.warmPoolAvailable.WithLabelValues(template).Set(count)
}

func (m *Metrics) SetActiveSessions(template string, count float64) {
	m.activeSessions.WithLabelValues(template).Set(count)
}

func (m *Metrics) ExecStarted() {
	m.execInFlight.Inc()
}

func (m *Metrics) ExecFinished(template, status, errorCode string, d time.Duration) {
	m.execInFlight.Dec()
	if errorCode == "" {
		errorCode = "none"
	}
	m.execRunsTotal.WithLabelValues(template, status, errorCode).Inc()
	m.execDuration.WithLabelValues(template, status).Observe(d.Seconds())
}

func (m *Metrics) AddStreamBytes(stream string, n int64) {
	if n > 0 {
		m.streamOutputBytes.WithLabelValues(stream).Add(float64(n))
	}
}

func (m *Metrics) ObserveStreamTruncated(template string) {
	m.streamTruncatedTotal.WithLabelValues(template).Inc()
}

func (m *Metrics) ObserveLeaseTransition(from, to, result string) {
	m.leaseTransitions.WithLabelValues(from, to, result).Inc()
}

func (m *Metrics) ObserveLeaseFenced(operation string) {
	m.leaseFencedTotal.WithLabelValues(operation).Inc()
}

func (m *Metrics) ObserveLeaseTakeover() {
	m.leaseTakeoversTotal.Inc()
}

func (m *Metrics) ObserveIdempotency(result string) {
	m.idempotencyTotal.WithLabelValues(result).Inc()
}

func (m *Metrics) ObserveRateLimited(reason string) {
	m.rateLimitedTotal.WithLabelValues(reason).Inc()
}

func (m *Metrics) ObserveEgress(decision string) {
	m.egressRequestsTotal.WithLabelValues(decision).Inc()
}

func statusClass(status int) string {
	switch {
	case status >= 500:
		return "5xx"
	case status >= 400:
		return "4xx"
	case status >= 300:
		return "3xx"
	default:
		return "2xx"
	}
}
