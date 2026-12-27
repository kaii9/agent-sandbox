package warmpool_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus"
)

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestWarmPoolAcquireAsyncRefillBurstFallbackAndClose(t *testing.T) {
	t.Parallel()

	rt := runtime.NewFakeRuntime(runtime.FakeOptions{
		CreateDelay: 25 * time.Millisecond,
		StartDelay:  10 * time.Millisecond,
	})
	reg := prometheus.NewRegistry()
	metrics := telemetry.NewMetrics(reg)

	mgr, err := warmpool.New(rt, warmpool.Config{
		NodeID: "node-unit-1",
		Templates: []warmpool.TemplateConfig{
			{Template: domain.TemplatePython3, MinWarm: 2, MaxWarm: 3, SlotTTL: 5 * time.Minute},
		},
		MaxConcurrentRefills:    2,
		MaxConcurrentColdStarts: 2,
		MaxColdStartWaiters:     4,
		ColdStartWaitTimeout:    2 * time.Second,
		Metrics:                 metrics,
	})
	if err != nil {
		t.Fatalf("warmpool.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr.Start(ctx)

	// Wait until background prewarm reaches MinWarm=2.
	waitUntil(t, 2*time.Second, func() bool {
		return mgr.Status()["python3"].Available == 2
	}, "initial prewarm to reach 2 slots")

	// Burst 4 concurrent Acquire calls: 2 hit warm_pool, 2 fall back to cold start.
	results := make(chan warmpool.AcquireResult, 4)
	errs := make(chan error, 4)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, acqErr := mgr.Acquire(ctx, domain.TemplatePython3, warmpool.AcquireOptions{})
			results <- res
			errs <- acqErr
		}()
	}
	wg.Wait()
	close(results)
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("Acquire failed: %v", err)
		}
	}

	warmHits := 0
	coldFallbacks := 0
	acquiredRefs := make([]string, 0, 4)
	for res := range results {
		acquiredRefs = append(acquiredRefs, res.Handle.Ref)
		switch res.Source {
		case domain.SessionSourceWarmPool:
			warmHits++
		case domain.SessionSourceCold:
			coldFallbacks++
		default:
			t.Fatalf("unexpected source: %q", res.Source)
		}
	}
	if warmHits != 2 || coldFallbacks != 2 {
		t.Fatalf("warmHits=%d coldFallbacks=%d, want 2 and 2", warmHits, coldFallbacks)
	}

	// Background async refill should restore the pool back to MinWarm=2.
	waitUntil(t, 2*time.Second, func() bool {
		return mgr.Status()["python3"].Available == 2
	}, "async refill back to 2 slots")

	// Destroy the 4 acquired sessions, then close manager; zero containers may leak.
	for _, ref := range acquiredRefs {
		if err := rt.Destroy(ctx, ref); err != nil {
			t.Fatalf("destroy acquired %s: %v", ref, err)
		}
	}
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer closeCancel()
	if err := mgr.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if mgr.Status()["python3"].Available != 0 {
		t.Fatalf("expected 0 available slots after Close, got %+v", mgr.Status())
	}
	if rt.CreatedCount() != rt.DestroyedCount() {
		t.Fatalf("container leak: created=%d destroyed=%d", rt.CreatedCount(), rt.DestroyedCount())
	}
}

func TestWarmPoolColdStartBackpressureRejectsWhenSaturated(t *testing.T) {
	t.Parallel()

	rt := runtime.NewFakeRuntime(runtime.FakeOptions{
		CreateDelay: 120 * time.Millisecond,
	})
	mgr, err := warmpool.New(rt, warmpool.Config{
		NodeID: "node-sat",
		Templates: []warmpool.TemplateConfig{
			{Template: domain.TemplateGo125, MinWarm: 0, MaxWarm: 0},
		},
		MaxConcurrentColdStarts: 1,
		MaxColdStartWaiters:     1,
		ColdStartWaitTimeout:    40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close(context.Background())

	var rejected atomic.Int32
	var succeeded atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, acqErr := mgr.Acquire(context.Background(), domain.TemplateGo125, warmpool.AcquireOptions{})
			if acqErr != nil {
				if code, ok := domain.CodeOf(acqErr); ok && code == domain.ErrCapacityExhausted {
					rejected.Add(1)
					return
				}
				t.Errorf("unexpected error: %v", acqErr)
				return
			}
			succeeded.Add(1)
			_ = rt.Destroy(context.Background(), res.Handle.Ref)
		}()
	}
	wg.Wait()

	if succeeded.Load() < 1 || rejected.Load() < 2 {
		t.Fatalf("succeeded=%d rejected=%d, want >=1 succeeded and >=2 CAPACITY_EXHAUSTED", succeeded.Load(), rejected.Load())
	}
}

func TestWarmPoolTTLSweeperEvictsAndReplenishes(t *testing.T) {
	t.Parallel()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})
	mgr, err := warmpool.New(rt, warmpool.Config{
		NodeID: "node-ttl",
		Templates: []warmpool.TemplateConfig{
			{Template: domain.TemplateNode22, MinWarm: 2, MaxWarm: 2, SlotTTL: 5 * time.Minute},
		},
		SweepInterval: time.Hour,
		Now:           getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr.Start(ctx)
	defer mgr.Close(context.Background())

	if err := mgr.Prewarm(ctx); err != nil {
		t.Fatalf("Prewarm: %v", err)
	}
	beforeDestroyed := rt.DestroyedCount()

	// Advance clock past TTL and trigger sweep.
	advance(6 * time.Minute)
	evicted := mgr.SweepExpired(ctx)
	if evicted != 2 {
		t.Fatalf("evicted = %d, want 2", evicted)
	}
	if rt.DestroyedCount() < beforeDestroyed+2 {
		t.Fatalf("destroyed count = %d, want >= %d", rt.DestroyedCount(), beforeDestroyed+2)
	}

	// Refill worker should replace the 2 evicted slots automatically.
	waitUntil(t, 2*time.Second, func() bool {
		return mgr.Status()["node22"].Available == 2
	}, "replenish after TTL eviction")
}

func TestSweepOrphansRemovesOnlyTargetNodeContainers(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})

	// Simulate 2 leftover containers from node-crashed and 1 from node-healthy.
	for range 2 {
		h, err := rt.Create(ctx, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, "node-crashed"))
		if err != nil {
			t.Fatal(err)
		}
		_ = rt.Start(ctx, h.Ref)
	}
	other, err := rt.Create(ctx, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, "node-healthy"))
	if err != nil {
		t.Fatal(err)
	}
	_ = rt.Start(ctx, other.Ref)

	swept, err := warmpool.SweepOrphans(ctx, rt, "node-crashed")
	if err != nil || swept != 2 {
		t.Fatalf("SweepOrphans = %d, %v; want 2, nil", swept, err)
	}

	remCrashed, err := rt.ListManaged(ctx, map[string]string{runtime.LabelNodeID: "node-crashed"})
	if err != nil || len(remCrashed) != 0 {
		t.Fatalf("node-crashed remaining = %+v, %v", remCrashed, err)
	}
	remHealthy, err := rt.ListManaged(ctx, map[string]string{runtime.LabelNodeID: "node-healthy"})
	if err != nil || len(remHealthy) != 1 || remHealthy[0].Ref != other.Ref {
		t.Fatalf("node-healthy remaining = %+v, %v", remHealthy, err)
	}
}

func TestCloseFollowedBySweepOrphansRemovesUnstartedOrphan(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})
	mgr, err := warmpool.New(rt, warmpool.Config{
		NodeID: "node-shutdown",
		Templates: []warmpool.TemplateConfig{
			{Template: domain.TemplateBashAlpine, MinWarm: 2, MaxWarm: 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Prewarm(ctx); err != nil {
		t.Fatal(err)
	}

	// Simulate a container created in Docker daemon right as SIGTERM canceled
	// the refill HTTP request (unstarted, never appended to warmpool slots).
	if _, err := rt.Create(ctx, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, "node-shutdown")); err != nil {
		t.Fatal(err)
	}
	// Another node's container must remain untouched.
	other, err := rt.Create(ctx, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, "node-other"))
	if err != nil {
		t.Fatal(err)
	}

	if err := mgr.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	swept, err := warmpool.SweepOrphans(ctx, rt, "node-shutdown")
	if err != nil || swept != 1 {
		t.Fatalf("post-Close SweepOrphans = %d, %v; want 1, nil", swept, err)
	}
	rem, err := rt.ListManaged(ctx, map[string]string{runtime.LabelNodeID: "node-shutdown"})
	if err != nil || len(rem) != 0 {
		t.Fatalf("node-shutdown remaining after Close+SweepOrphans = %+v, %v; want 0", rem, err)
	}
	remOther, err := rt.ListManaged(ctx, map[string]string{runtime.LabelNodeID: "node-other"})
	if err != nil || len(remOther) != 1 || remOther[0].Ref != other.Ref {
		t.Fatalf("node-other remaining = %+v, %v; want 1", remOther, err)
	}
}
