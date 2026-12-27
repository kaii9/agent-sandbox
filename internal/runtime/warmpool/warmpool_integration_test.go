//go:build integration

package warmpool_test

import (
	"bytes"
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/docker"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
)

func TestDockerWarmPoolBurstRefillAndRestartOrphanSweep(t *testing.T) {
	if os.Getenv("TEST_DOCKER_RUNTIME") != "1" {
		t.Skip("TEST_DOCKER_RUNTIME=1 is not set; skipping live Docker WarmPool integration test")
	}
	rtName := os.Getenv("TEST_DOCKER_OCI_RUNTIME")
	if rtName == "" {
		rtName = "runc"
	}
	rt, err := docker.New(docker.Config{RuntimeName: rtName})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}
	ctx := context.Background()
	if err := rt.Ping(ctx); err != nil {
		t.Fatalf("docker ping: %v", err)
	}

	nodeID := "wp-node-" + time.Now().Format("150405.000")
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _ = warmpool.SweepOrphans(cleanCtx, rt, nodeID)
	})

	// 1. Simulate crash orphan leftover before node startup.
	orphan, err := rt.Create(ctx, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, nodeID))
	if err != nil {
		t.Fatalf("create orphan: %v", err)
	}
	if err := rt.Start(ctx, orphan.Ref); err != nil {
		t.Fatalf("start orphan: %v", err)
	}

	swept, err := warmpool.SweepOrphans(ctx, rt, nodeID)
	if err != nil || swept != 1 {
		t.Fatalf("startup SweepOrphans = %d, %v; want 1, nil", swept, err)
	}

	// 2. Start WarmPool with MinWarm=2, prewarm, then burst 3 concurrent Acquires.
	mgr, err := warmpool.New(rt, warmpool.Config{
		NodeID: nodeID,
		Templates: []warmpool.TemplateConfig{
			{Template: domain.TemplateBashAlpine, MinWarm: 2, MaxWarm: 2, SlotTTL: 5 * time.Minute},
		},
		MaxConcurrentRefills:    2,
		MaxConcurrentColdStarts: 2,
		ColdStartWaitTimeout:    15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	bgCtx, bgCancel := context.WithCancel(ctx)
	defer bgCancel()
	mgr.Start(bgCtx)
	defer mgr.Close(context.Background())

	if err := mgr.Prewarm(bgCtx); err != nil {
		t.Fatalf("Prewarm: %v", err)
	}
	if avail := mgr.Status()["bash-alpine"].Available; avail != 2 {
		t.Fatalf("available after Prewarm = %d, want 2", avail)
	}

	results := make(chan warmpool.AcquireResult, 3)
	errs := make(chan error, 3)
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, acqErr := mgr.Acquire(ctx, domain.TemplateBashAlpine, warmpool.AcquireOptions{})
			results <- res
			errs <- acqErr
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("burst Acquire error: %v", err)
		}
	}

	warmHits := 0
	coldFallbacks := 0
	var acquired []runtime.SandboxHandle
	for res := range results {
		acquired = append(acquired, res.Handle)
		if res.Source == domain.SessionSourceWarmPool {
			warmHits++
		} else if res.Source == domain.SessionSourceCold {
			coldFallbacks++
		}
	}
	if warmHits != 2 || coldFallbacks != 1 {
		t.Fatalf("warmHits=%d coldFallbacks=%d, want 2 and 1", warmHits, coldFallbacks)
	}

	// Verify an acquired warm container can execute immediately.
	var out bytes.Buffer
	execRes, err := rt.Exec(ctx, acquired[0].Ref, runtime.ExecSpec{
		ExecID:  "wp-exec-1",
		Command: []string{"echo", "warm-ready"},
		Timeout: 5 * time.Second,
	}, runtime.OutputSink{
		OnStdout: func(b []byte) error { out.Write(b); return nil },
	})
	if err != nil || execRes.ExitCode != 0 || out.String() != "warm-ready\n" {
		t.Fatalf("Exec on warm container = %+v, err=%v, out=%q", execRes, err, out.String())
	}

	// Wait for async refill to replenish back to MinWarm=2.
	waitUntil(t, 15*time.Second, func() bool {
		return mgr.Status()["bash-alpine"].Available == 2
	}, "async refill on live Docker")

	// Clean up acquired sessions + close pool -> verify 0 containers remain for nodeID.
	for _, h := range acquired {
		if err := rt.Destroy(ctx, h.Ref); err != nil {
			t.Fatalf("destroy acquired %s: %v", h.Ref, err)
		}
	}
	if err := mgr.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	remaining, err := rt.ListManaged(ctx, map[string]string{runtime.LabelNodeID: nodeID})
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected 0 remaining containers after Close, got %d (%v)", len(remaining), err)
	}
}
