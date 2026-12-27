package warmpool

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
)

const (
	defaultSlotTTL                 = 15 * time.Minute
	defaultSweepInterval           = 30 * time.Second
	defaultCreateTimeout           = 30 * time.Second
	defaultDestroyTimeout          = 10 * time.Second
	defaultMaxConcurrentRefills    = 2
	defaultMaxConcurrentColdStarts = 4
	defaultMaxColdStartWaiters     = 16
	defaultColdStartWaitTimeout    = 15 * time.Second
)

// TemplateConfig configures warm slot watermarks for a single sandbox template.
type TemplateConfig struct {
	Template domain.Template
	MinWarm  int
	MaxWarm  int
	SlotTTL  time.Duration
}

// Config configures a WarmPool Manager on a Sandbox Node.
type Config struct {
	NodeID                  string
	Templates               []TemplateConfig
	SweepInterval           time.Duration
	CreateTimeout           time.Duration
	DestroyTimeout          time.Duration
	MaxConcurrentRefills    int
	MaxConcurrentColdStarts int
	MaxColdStartWaiters     int
	ColdStartWaitTimeout    time.Duration
	// SpecFactory optionally customizes the SandboxSpec built for a template.
	SpecFactory func(template domain.Template, opts AcquireOptions) runtime.SandboxSpec
	// Now optionally overrides wall clock time for deterministic TTL tests.
	Now func() time.Time
	// Metrics optionally records Warm Pool and cold-start Prometheus metrics.
	Metrics *telemetry.Metrics
}

// AcquireOptions allows callers to request non-default policies (e.g. allowlist egress).
type AcquireOptions struct {
	EgressPolicy domain.EgressPolicy
	NetworkMode  string
	ProxyEnv     map[string]string
	Limits       *runtime.ResourceLimits
	Labels       map[string]string
}

// AcquireResult returns the allocated sandbox handle along with source and latency.
type AcquireResult struct {
	Handle   runtime.SandboxHandle
	Source   domain.SessionSource
	Duration time.Duration
}

type warmSlot struct {
	handle    runtime.SandboxHandle
	createdAt time.Time
}

// templateShard isolates per-template locking so Acquire/Refill/Sweep on one
// template never contends with other templates.
type templateShard struct {
	cfg      TemplateConfig
	mu       sync.Mutex
	slots    []warmSlot
	inFlight int
	refillCh chan struct{}
}

// Manager maintains per-template warm sandbox pools with bounded async refill,
// concurrency-limited cold-start fallback, and periodic TTL eviction.
type Manager struct {
	rt          runtime.SandboxRuntime
	cfg         Config
	nowFn       func() time.Time
	shards      map[domain.Template]*templateShard
	refillSem   chan struct{}
	coldSem     chan struct{}
	coldWaiters chan struct{}

	lifeMu   sync.RWMutex
	started  bool
	closed   bool
	bgCtx    context.Context
	bgCancel context.CancelFunc
	bgWG     sync.WaitGroup
}

// New validates cfg and creates a Manager. Call Start(ctx) to launch background
// refill and TTL sweeper workers.
func New(rt runtime.SandboxRuntime, cfg Config) (*Manager, error) {
	if rt == nil {
		return nil, domain.NewError(domain.ErrInvalidArgument, "runtime is required for warmpool")
	}
	if cfg.NodeID == "" {
		cfg.NodeID = "local-node"
	}
	if cfg.SweepInterval <= 0 {
		cfg.SweepInterval = defaultSweepInterval
	}
	if cfg.CreateTimeout <= 0 {
		cfg.CreateTimeout = defaultCreateTimeout
	}
	if cfg.DestroyTimeout <= 0 {
		cfg.DestroyTimeout = defaultDestroyTimeout
	}
	if cfg.MaxConcurrentRefills <= 0 {
		cfg.MaxConcurrentRefills = defaultMaxConcurrentRefills
	}
	if cfg.MaxConcurrentColdStarts <= 0 {
		cfg.MaxConcurrentColdStarts = defaultMaxConcurrentColdStarts
	}
	if cfg.MaxColdStartWaiters < 0 {
		cfg.MaxColdStartWaiters = 0
	}
	if cfg.MaxColdStartWaiters == 0 {
		cfg.MaxColdStartWaiters = defaultMaxColdStartWaiters
	}
	if cfg.ColdStartWaitTimeout <= 0 {
		cfg.ColdStartWaitTimeout = defaultColdStartWaitTimeout
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.SpecFactory == nil {
		nodeID := cfg.NodeID
		cfg.SpecFactory = func(template domain.Template, opts AcquireOptions) runtime.SandboxSpec {
			spec := runtime.DefaultSandboxSpec(template, nodeID)
			if opts.EgressPolicy.Mode != "" {
				spec.EgressPolicy = opts.EgressPolicy
			}
			if opts.NetworkMode != "" {
				spec.NetworkMode = opts.NetworkMode
			}
			if len(opts.ProxyEnv) > 0 {
				spec.ProxyEnv = make(map[string]string, len(opts.ProxyEnv))
				for k, v := range opts.ProxyEnv {
					spec.ProxyEnv[k] = v
				}
			}
			if opts.Limits != nil {
				spec.Limits = *opts.Limits
			}
			for k, v := range opts.Labels {
				spec.Labels[k] = v
			}
			return spec
		}
	}

	shards := make(map[domain.Template]*templateShard, len(cfg.Templates))
	for _, tc := range cfg.Templates {
		if !domain.IsValidTemplate(tc.Template) {
			return nil, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("invalid warmpool template %q", tc.Template))
		}
		if tc.MinWarm < 0 {
			return nil, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("min_warm for %s must be >= 0", tc.Template))
		}
		if tc.MaxWarm < tc.MinWarm {
			tc.MaxWarm = tc.MinWarm
		}
		if tc.SlotTTL <= 0 {
			tc.SlotTTL = defaultSlotTTL
		}
		if _, dup := shards[tc.Template]; dup {
			return nil, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("duplicate warmpool template %q", tc.Template))
		}
		shards[tc.Template] = &templateShard{
			cfg:      tc,
			slots:    make([]warmSlot, 0, tc.MaxWarm),
			refillCh: make(chan struct{}, 1),
		}
	}

	return &Manager{
		rt:          rt,
		cfg:         cfg,
		nowFn:       cfg.Now,
		shards:      shards,
		refillSem:   make(chan struct{}, cfg.MaxConcurrentRefills),
		coldSem:     make(chan struct{}, cfg.MaxConcurrentColdStarts),
		coldWaiters: make(chan struct{}, cfg.MaxColdStartWaiters),
	}, nil
}

// Start launches per-template async refill loops and the periodic TTL sweeper.
// Calling Start multiple times is a safe no-op.
func (m *Manager) Start(ctx context.Context) {
	m.lifeMu.Lock()
	defer m.lifeMu.Unlock()
	if m.started || m.closed {
		return
	}
	m.started = true
	m.bgCtx, m.bgCancel = context.WithCancel(ctx)

	for _, shard := range m.shards {
		m.bgWG.Add(1)
		go m.refillLoop(shard)
		if shard.cfg.MinWarm > 0 {
			triggerRefill(shard)
		}
	}

	m.bgWG.Add(1)
	go m.sweepLoop()
}

// Prewarm synchronously fills every configured template up to its MinWarm target
// (respecting MaxConcurrentRefills and ctx). Useful for startup readiness and benchmarks.
func (m *Manager) Prewarm(ctx context.Context) error {
	var firstErr error
	var errMu sync.Mutex
	var wg sync.WaitGroup

	for _, shard := range m.shards {
		for {
			if m.isClosed() || ctx.Err() != nil {
				break
			}
			shard.mu.Lock()
			need := shard.cfg.MinWarm - (len(shard.slots) + shard.inFlight)
			if need <= 0 {
				shard.mu.Unlock()
				break
			}
			shard.inFlight++
			shard.mu.Unlock()

			wg.Add(1)
			go func(sh *templateShard) {
				defer wg.Done()
				if err := m.createWarmSlot(ctx, sh); err != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					errMu.Unlock()
				}
			}(shard)
		}
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return firstErr
}

// Acquire claims a ready warm sandbox for template when available and compatible
// with opts, asynchronously triggering refill. When the pool is empty (or custom
// network/limits require a bespoke container), Acquire falls back to a semaphore-
// bounded cold start so bursts cannot avalanche the runtime daemon.
func (m *Manager) Acquire(ctx context.Context, template domain.Template, opts AcquireOptions) (AcquireResult, error) {
	if !domain.IsValidTemplate(template) {
		return AcquireResult{}, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("unsupported template %q", template))
	}
	if m.isClosed() {
		return AcquireResult{}, domain.NewError(domain.ErrNodeUnavailable, "warmpool is shutting down")
	}
	if err := ctx.Err(); err != nil {
		return AcquireResult{}, err
	}

	started := time.Now()
	rtName := m.rt.Info().OCIHandler

	// Warm Pool slots are pre-built with default deny_all networking and default limits.
	if canUseWarmPool(opts) {
		if shard, ok := m.shards[template]; ok {
			if handle, hit := m.popFreshSlot(shard); hit {
				dur := time.Since(started)
				if m.cfg.Metrics != nil {
					m.cfg.Metrics.ObserveWarmPoolAcquire(string(template), "hit")
					m.cfg.Metrics.ObserveColdStart(string(template), string(domain.SessionSourceWarmPool), rtName, dur)
				}
				return AcquireResult{
					Handle:   handle,
					Source:   domain.SessionSourceWarmPool,
					Duration: dur,
				}, nil
			}
		}
	}

	// Pool miss or custom policy: bounded cold-start fallback.
	release, err := m.acquireColdSlot(ctx)
	if err != nil {
		if m.cfg.Metrics != nil {
			m.cfg.Metrics.ObserveWarmPoolAcquire(string(template), "rejected")
		}
		return AcquireResult{}, err
	}
	defer release()

	if m.isClosed() {
		return AcquireResult{}, domain.NewError(domain.ErrNodeUnavailable, "warmpool is shutting down")
	}

	spec := m.cfg.SpecFactory(template, opts)
	handle, err := m.createAndStart(ctx, spec)
	if err != nil {
		if m.cfg.Metrics != nil {
			m.cfg.Metrics.ObserveWarmPoolAcquire(string(template), "cold_error")
		}
		return AcquireResult{}, err
	}

	// Also nudge background refill for this template if below watermark.
	if shard, ok := m.shards[template]; ok && shard.cfg.MinWarm > 0 {
		triggerRefill(shard)
	}

	dur := time.Since(started)
	if m.cfg.Metrics != nil {
		m.cfg.Metrics.ObserveWarmPoolAcquire(string(template), "miss_cold_fallback")
		m.cfg.Metrics.ObserveColdStart(string(template), string(domain.SessionSourceCold), rtName, dur)
	}
	return AcquireResult{
		Handle:   handle,
		Source:   domain.SessionSourceCold,
		Duration: dur,
	}, nil
}

// Status returns a snapshot of available/target warm slots per template for heartbeats.
func (m *Manager) Status() map[string]domain.WarmSlotSummary {
	out := make(map[string]domain.WarmSlotSummary, len(m.shards))
	for tmpl, shard := range m.shards {
		shard.mu.Lock()
		out[string(tmpl)] = domain.WarmSlotSummary{
			Available: len(shard.slots),
			TargetMin: shard.cfg.MinWarm,
			TargetMax: shard.cfg.MaxWarm,
		}
		shard.mu.Unlock()
	}
	return out
}

// ReconcileTemplate dynamically updates target min/max warm watermarks for an
// existing template shard (invoked by Control Plane ReconcileWarmPool directives)
// and triggers async refill if current availability is below the new targetMin.
func (m *Manager) ReconcileTemplate(template domain.Template, targetMin, targetMax int) bool {
	if targetMin < 0 {
		targetMin = 0
	}
	if targetMax < targetMin {
		targetMax = targetMin
	}
	shard, ok := m.shards[template]
	if !ok {
		return false
	}
	shard.mu.Lock()
	shard.cfg.MinWarm = targetMin
	shard.cfg.MaxWarm = targetMax
	needRefill := len(shard.slots)+shard.inFlight < shard.cfg.MinWarm
	shard.mu.Unlock()
	if needRefill && !m.isClosed() {
		triggerRefill(shard)
	}
	return true
}

// SweepExpired synchronously evicts warm slots older than SlotTTL across all
// templates, destroys them, and triggers refill. Returns the number evicted.
func (m *Manager) SweepExpired(ctx context.Context) int {
	now := m.nowFn()
	evicted := 0
	for _, shard := range m.shards {
		var stale []warmSlot
		shard.mu.Lock()
		kept := shard.slots[:0]
		for _, slot := range shard.slots {
			if now.Sub(slot.createdAt) >= shard.cfg.SlotTTL {
				stale = append(stale, slot)
			} else {
				kept = append(kept, slot)
			}
		}
		shard.slots = kept
		avail := len(shard.slots)
		needRefill := avail+shard.inFlight < shard.cfg.MinWarm
		shard.mu.Unlock()

		m.recordAvailable(shard.cfg.Template, avail)
		for _, slot := range stale {
			m.destroyBestEffort(ctx, slot.handle.Ref)
			evicted++
		}
		if needRefill && !m.isClosed() {
			triggerRefill(shard)
		}
	}
	return evicted
}

// Close stops background refill/sweeper loops, waits for in-flight container
// creations to settle, and destroys every remaining idle warm container.
func (m *Manager) Close(ctx context.Context) error {
	m.lifeMu.Lock()
	if m.closed {
		m.lifeMu.Unlock()
		return nil
	}
	m.closed = true
	cancel := m.bgCancel
	m.lifeMu.Unlock()

	if cancel != nil {
		cancel()
	}

	waitDone := make(chan struct{})
	go func() {
		m.bgWG.Wait()
		close(waitDone)
	}()

	var waitErr error
	select {
	case <-waitDone:
	case <-ctx.Done():
		waitErr = ctx.Err()
	}

	// Drain and destroy all remaining warm slots.
	var firstErr error
	for _, shard := range m.shards {
		shard.mu.Lock()
		remaining := append([]warmSlot(nil), shard.slots...)
		shard.slots = nil
		shard.mu.Unlock()
		m.recordAvailable(shard.cfg.Template, 0)

		for _, slot := range remaining {
			destroyCtx, destroyCancel := context.WithTimeout(context.Background(), m.cfg.DestroyTimeout)
			err := m.rt.Destroy(destroyCtx, slot.handle.Ref)
			destroyCancel()
			if err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if waitErr != nil {
		return waitErr
	}
	return firstErr
}

// SweepOrphans lists and destroys any leftover managed containers belonging to
// nodeID from a prior node crash. Call once during sandbox-node startup before
// starting the WarmPool.
func SweepOrphans(ctx context.Context, rt runtime.SandboxRuntime, nodeID string) (int, error) {
	if rt == nil || nodeID == "" {
		return 0, domain.NewError(domain.ErrInvalidArgument, "runtime and node_id are required for orphan sweep")
	}
	handles, err := rt.ListManaged(ctx, map[string]string{
		runtime.LabelManagedBy: runtime.ManagedByValue,
		runtime.LabelNodeID:    nodeID,
	})
	if err != nil {
		return 0, fmt.Errorf("list managed containers for node %s: %w", nodeID, err)
	}
	swept := 0
	var errs []error
	for _, h := range handles {
		if err := rt.Destroy(ctx, h.Ref); err != nil {
			errs = append(errs, fmt.Errorf("destroy orphan %s: %w", h.Ref, err))
			continue
		}
		swept++
	}
	return swept, errors.Join(errs...)
}

func (m *Manager) popFreshSlot(shard *templateShard) (runtime.SandboxHandle, bool) {
	now := m.nowFn()
	var expired []warmSlot

	shard.mu.Lock()
	var picked runtime.SandboxHandle
	found := false
	for len(shard.slots) > 0 {
		// Pop newest (LIFO) to minimize TTL edge races and preserve cache warmth.
		idx := len(shard.slots) - 1
		candidate := shard.slots[idx]
		shard.slots = shard.slots[:idx]
		if now.Sub(candidate.createdAt) >= shard.cfg.SlotTTL {
			expired = append(expired, candidate)
			continue
		}
		picked = candidate.handle
		found = true
		break
	}
	avail := len(shard.slots)
	needRefill := avail+shard.inFlight < shard.cfg.MinWarm
	shard.mu.Unlock()

	m.recordAvailable(shard.cfg.Template, avail)
	for _, stale := range expired {
		go m.destroyBestEffort(context.Background(), stale.handle.Ref)
	}
	if needRefill && !m.isClosed() {
		triggerRefill(shard)
	}
	return picked, found
}

func (m *Manager) refillLoop(shard *templateShard) {
	defer m.bgWG.Done()
	for {
		select {
		case <-m.bgCtx.Done():
			return
		case <-shard.refillCh:
		}

		for {
			if m.bgCtx.Err() != nil || m.isClosed() {
				return
			}
			shard.mu.Lock()
			need := shard.cfg.MinWarm - (len(shard.slots) + shard.inFlight)
			if need <= 0 {
				shard.mu.Unlock()
				break
			}
			shard.inFlight++
			shard.mu.Unlock()

			if err := m.createWarmSlot(m.bgCtx, shard); err != nil {
				if m.bgCtx.Err() != nil {
					return
				}
				slog.Warn("warmpool refill failed", "template", shard.cfg.Template, "error", err)
				// Back off briefly before next retry to avoid tight spin loops on runtime errors.
				timer := time.NewTimer(250 * time.Millisecond)
				select {
				case <-m.bgCtx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				break
			}
		}
	}
}

func (m *Manager) sweepLoop() {
	defer m.bgWG.Done()
	ticker := time.NewTicker(m.cfg.SweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.bgCtx.Done():
			return
		case <-ticker.C:
			m.SweepExpired(m.bgCtx)
		}
	}
}

func (m *Manager) createWarmSlot(ctx context.Context, shard *templateShard) error {
	defer func() {
		shard.mu.Lock()
		shard.inFlight--
		shard.mu.Unlock()
	}()

	select {
	case m.refillSem <- struct{}{}:
		defer func() { <-m.refillSem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	if m.isClosed() || ctx.Err() != nil {
		return context.Canceled
	}

	createCtx, cancel := context.WithTimeout(ctx, m.cfg.CreateTimeout)
	defer cancel()

	spec := m.cfg.SpecFactory(shard.cfg.Template, AcquireOptions{})
	handle, err := m.createAndStart(createCtx, spec)
	if err != nil {
		return err
	}

	now := m.nowFn()
	shard.mu.Lock()
	if m.isClosed() || len(shard.slots) >= shard.cfg.MaxWarm {
		shard.mu.Unlock()
		m.destroyBestEffort(context.Background(), handle.Ref)
		return nil
	}
	shard.slots = append(shard.slots, warmSlot{
		handle:    handle,
		createdAt: now,
	})
	avail := len(shard.slots)
	shard.mu.Unlock()

	m.recordAvailable(shard.cfg.Template, avail)
	return nil
}

func (m *Manager) createAndStart(ctx context.Context, spec runtime.SandboxSpec) (runtime.SandboxHandle, error) {
	handle, err := m.rt.Create(ctx, spec)
	if err != nil {
		return runtime.SandboxHandle{}, err
	}
	if err := m.rt.Start(ctx, handle.Ref); err != nil {
		m.destroyBestEffort(context.Background(), handle.Ref)
		return runtime.SandboxHandle{}, err
	}
	return handle, nil
}

func (m *Manager) acquireColdSlot(ctx context.Context) (func(), error) {
	select {
	case m.coldSem <- struct{}{}:
		return func() { <-m.coldSem }, nil
	default:
	}

	select {
	case m.coldWaiters <- struct{}{}:
	default:
		return nil, domain.NewError(domain.ErrCapacityExhausted, "cold-start queue saturated")
	}

	timer := time.NewTimer(m.cfg.ColdStartWaitTimeout)
	defer timer.Stop()

	select {
	case m.coldSem <- struct{}{}:
		<-m.coldWaiters
		return func() { <-m.coldSem }, nil
	case <-ctx.Done():
		<-m.coldWaiters
		return nil, ctx.Err()
	case <-timer.C:
		<-m.coldWaiters
		return nil, domain.NewError(domain.ErrCapacityExhausted, "timed out waiting for cold-start capacity")
	}
}

func (m *Manager) destroyBestEffort(ctx context.Context, ref string) {
	destroyCtx, cancel := context.WithTimeout(ctx, m.cfg.DestroyTimeout)
	defer cancel()
	if err := m.rt.Destroy(destroyCtx, ref); err != nil {
		slog.Warn("warmpool destroy failed", "sandbox_ref", ref, "error", err)
	}
}

func (m *Manager) recordAvailable(tmpl domain.Template, n int) {
	if m.cfg.Metrics != nil {
		m.cfg.Metrics.SetWarmPoolAvailable(string(tmpl), float64(n))
	}
}

func (m *Manager) isClosed() bool {
	m.lifeMu.RLock()
	closed := m.closed
	m.lifeMu.RUnlock()
	return closed
}

func triggerRefill(shard *templateShard) {
	select {
	case shard.refillCh <- struct{}{}:
	default:
	}
}

func canUseWarmPool(opts AcquireOptions) bool {
	if opts.EgressPolicy.Mode != "" && opts.EgressPolicy.Mode != domain.EgressModeDenyAll {
		return false
	}
	if opts.NetworkMode != "" && opts.NetworkMode != "none" {
		return false
	}
	if len(opts.ProxyEnv) > 0 {
		return false
	}
	if opts.Limits != nil {
		return false
	}
	if len(opts.Labels) > 0 {
		return false
	}
	return true
}
