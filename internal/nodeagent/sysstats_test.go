package nodeagent

import (
	"context"
	"math"
	"testing"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
)

func TestParseProcStatAndMeminfo(t *testing.T) {
	t.Parallel()

	stat1 := "cpu  1000 100 300 8000 600 0 0 0 0 0\ncpu0 500 50 150 4000 300 0 0 0 0 0\n"
	stat2 := "cpu  1250 100 450 8500 700 0 0 0 0 0\n"
	c1, ok := parseProcStat(stat1)
	if !ok || c1.total != 10000 || c1.idle != 8600 {
		t.Fatalf("parseProcStat(1) = %+v, %v", c1, ok)
	}
	c2, ok := parseProcStat(stat2)
	if !ok || c2.total != 11000 || c2.idle != 9200 {
		t.Fatalf("parseProcStat(2) = %+v, %v", c2, ok)
	}
	// Delta total = 1000, delta idle = 600 -> busy = 400 -> 40.0%
	cpuPct := clampPct(float64((c2.total-c1.total)-(c2.idle-c1.idle)) / float64(c2.total-c1.total) * 100.0)
	if math.Abs(cpuPct-40.0) > 0.001 {
		t.Fatalf("cpuPct = %.3f, want 40.0", cpuPct)
	}

	meminfo := "MemTotal:       16000000 kB\nMemFree:         2000000 kB\nMemAvailable:    4000000 kB\n"
	memPct, ok := parseProcMeminfo(meminfo)
	if !ok || math.Abs(memPct-75.0) > 0.001 {
		t.Fatalf("parseProcMeminfo = %.3f, %v; want 75.0", memPct, ok)
	}

	memFallback := "MemTotal:       10000000 kB\nMemFree:         2000000 kB\nBuffers:         1000000 kB\nCached:          2000000 kB\n"
	memPct2, ok := parseProcMeminfo(memFallback)
	if !ok || math.Abs(memPct2-50.0) > 0.001 {
		t.Fatalf("parseProcMeminfo fallback = %.3f, %v; want 50.0", memPct2, ok)
	}
}

func TestHandleDirectiveDrainReconcileWarmPoolAndDestroy(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})
	pool, err := warmpool.New(rt, warmpool.Config{
		NodeID: "dir-node",
		Templates: []warmpool.TemplateConfig{
			{Template: domain.TemplateBashAlpine, MinWarm: 1, MaxWarm: 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pool.Start(ctx)
	if err := pool.Prewarm(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })

	srv, err := NewServer(ServerConfig{
		NodeID:      "dir-node",
		GRPCAddr:    "127.0.0.1:8091",
		MaxSessions: 8,
	}, rt, pool, NewAdmission(4, 4, time.Second))
	if err != nil {
		t.Fatal(err)
	}

	hb := srv.BuildHeartbeat()
	if hb.GetCpuUsagePct() < 0 || hb.GetCpuUsagePct() > 100 || hb.GetMemUsagePct() < 0 || hb.GetMemUsagePct() > 100 {
		t.Fatalf("heartbeat resource percentages out of range: cpu=%v mem=%v", hb.GetCpuUsagePct(), hb.GetMemUsagePct())
	}

	// 1. ReconcileWarmPool directive raises target watermark and triggers async refill.
	srv.handleDirective(ctx, &sandboxv1.NodeDirective{
		DirectiveId: "d-reconcile",
		Action: &sandboxv1.NodeDirective_ReconcileWarmPool{
			ReconcileWarmPool: &sandboxv1.ReconcileWarmPoolDirective{
				Template:  string(domain.TemplateBashAlpine),
				TargetMin: 3,
				TargetMax: 5,
			},
		},
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := pool.Status()[string(domain.TemplateBashAlpine)]
		if st.TargetMin == 3 && st.TargetMax == 5 && st.Available >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	st := pool.Status()[string(domain.TemplateBashAlpine)]
	if st.TargetMin != 3 || st.TargetMax != 5 || st.Available < 3 {
		t.Fatalf("warmpool status after reconcile directive = %+v, want min=3 max=5 avail>=3", st)
	}

	// 2. DestroySandbox directive terminates an active session.
	tok, _ := domain.NewLeaseToken()
	alloc, err := srv.AllocateSandbox(ctx, &sandboxv1.AllocateRequest{
		SessionId: "s-dir", TenantId: "t-1", LeaseToken: tok, Template: string(domain.TemplateBashAlpine),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.handleDirective(ctx, &sandboxv1.NodeDirective{
		DirectiveId: "d-destroy",
		Action: &sandboxv1.NodeDirective_DestroySandbox{
			DestroySandbox: &sandboxv1.DestroySandboxDirective{
				SessionId:  "s-dir",
				LeaseToken: tok,
				SandboxRef: alloc.GetSandboxRef(),
				Reason:     "reclaim",
			},
		},
	})
	if srv.ActiveCount() != 0 {
		t.Fatalf("ActiveCount after destroy directive = %d, want 0", srv.ActiveCount())
	}

	// 3. Drain directive flips IsDraining() to true.
	if srv.IsDraining() {
		t.Fatal("expected IsDraining=false initially")
	}
	srv.handleDirective(ctx, &sandboxv1.NodeDirective{
		DirectiveId: "d-drain",
		Action:      &sandboxv1.NodeDirective_Drain{Drain: &sandboxv1.DrainDirective{Reason: "maintenance"}},
	})
	if !srv.IsDraining() {
		t.Fatal("expected IsDraining=true after Drain directive")
	}
}
