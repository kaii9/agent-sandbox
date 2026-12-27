package integration_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/controlapi"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/nodeagent"
	"github.com/kaii9/agent-sandbox/internal/ratelimit"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
	"github.com/kaii9/agent-sandbox/internal/scheduler"
	"github.com/kaii9/agent-sandbox/internal/store"
)

// Chaos-1: Simulate mid-exec node crash (`kill -9` equivalent: abrupt Stop +
// listener close), verify client SSE unblocks cleanly without hanging, heartbeat
// expires -> Scavenger reclaims session & releases tenant quota -> tenant can
// immediately allocate on a healthy surviving node.
func TestM5ChaosNodeCrashMidExecAndScavengerRecovery(t *testing.T) {
	t.Parallel()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 27, 20, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	execEntered := make(chan struct{}, 1)
	rt1 := runtime.NewFakeRuntime(runtime.FakeOptions{
		ExecHandler: func(ctx context.Context, _ string, _ runtime.ExecSpec, _ map[string][]byte, sink runtime.OutputSink) (runtime.ExecResult, error) {
			select {
			case execEntered <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return runtime.ExecResult{Status: domain.ExecStatusCanceled, ExitCode: -1}, nil
		},
	})
	rt2 := runtime.NewFakeRuntime(runtime.FakeOptions{})

	st := store.NewMemoryStore()
	lim := ratelimit.NewMemoryLimiter(120, 20, 1).WithClock(clock) // maxActive=1 so quota release is strictly proven!
	sched := scheduler.New(st, scheduler.Config{HeartbeatTimeout: 10 * time.Second, Now: clock})

	startNode := func(nodeID string, rt runtime.SandboxRuntime) (*nodeagent.Server, func()) {
		pool, err := warmpool.New(rt, warmpool.Config{
			NodeID: nodeID,
			Templates: []warmpool.TemplateConfig{
				{Template: domain.TemplateBashAlpine, MinWarm: 1, MaxWarm: 2},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		bgCtx, bgCancel := context.WithCancel(context.Background())
		pool.Start(bgCtx)
		_ = pool.Prewarm(bgCtx)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv, err := nodeagent.NewServer(nodeagent.ServerConfig{
			NodeID: nodeID, GRPCAddr: ln.Addr().String(), MaxSessions: 4,
		}, rt, pool, nodeagent.NewAdmission(4, 4, 2*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		grpcSrv := srv.NewGRPCServer()
		go func() { _ = grpcSrv.Serve(ln) }()
		var once sync.Once
		killHard := func() {
			once.Do(func() {
				grpcSrv.Stop()
				_ = ln.Close()
				bgCancel()
				_ = pool.Close(context.Background())
			})
		}
		t.Cleanup(killHard)
		return srv, killHard
	}

	node1, killNode1 := startNode("node-crash-target", rt1)
	node2, _ := startNode("node-survivor", rt2)

	// Register ONLY node-1 first so session 1 deterministically lands on node-1.
	_ = sched.RecordHeartbeat(context.Background(), node1.BuildHeartbeat())

	clients := scheduler.NewNodeClientPool("")
	t.Cleanup(func() { _ = clients.Close() })
	scav := scheduler.NewScavenger(st, sched, clients, lim, nil).WithClock(clock)

	apiSrv, err := controlapi.NewServer(st, sched, clients, controlapi.NewStaticKeyAuthenticator(map[string]string{
		"chaos-key": "chaos-tenant",
	}), lim, lim, controlapi.Config{})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(apiSrv.Router())
	t.Cleanup(httpSrv.Close)

	// Allocate session on node-1 (consumes tenant's 1/1 quota slot).
	resp := doReq(t, httpSrv.Client(), http.MethodPost, httpSrv.URL+"/v1/sessions", "chaos-key", nil, strings.NewReader(`{"template":"bash-alpine"}`))
	var created map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create on node-1 failed: %d %+v", resp.StatusCode, created)
	}
	sess1ID := created["session_id"].(string)

	// Start streaming exec on node-1; once inside Exec, kill node-1 abruptly!
	sseDone := make(chan []sseFrame, 1)
	go func() {
		r := doReq(t, httpSrv.Client(), http.MethodPost, httpSrv.URL+"/v1/sessions/"+sess1ID+"/exec", "chaos-key",
			map[string]string{"Accept": "text/event-stream", "Content-Type": "application/json"},
			strings.NewReader(`{"cmd":["hang"]}`))
		defer r.Body.Close()
		sseDone <- readSSEFrames(t, r.Body)
	}()

	select {
	case <-execEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for exec to start on node-1")
	}

	killNode1()

	select {
	case frames := <-sseDone:
		sawError := false
		for _, f := range frames {
			if f.Event == "error" {
				sawError = true
			}
		}
		if !sawError {
			t.Fatalf("expected SSE error event after abrupt node crash, got frames=%+v", frames)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SSE client hung after node crash")
	}

	// Advance clock past HeartbeatTimeout and register healthy survivor node-2.
	advance(15 * time.Second)
	_ = sched.RecordHeartbeat(context.Background(), node2.BuildHeartbeat())

	// Scavenger detects offline node-1, reclaims sess1 -> DESTROYED, and releases tenant's quota!
	reclaimed, err := scav.SweepOnce(context.Background())
	if err != nil || reclaimed != 1 {
		t.Fatalf("SweepOnce = %d, %v; want 1, nil", reclaimed, err)
	}

	// Tenant can now immediately allocate a new session on surviving node-2!
	resp2 := doReq(t, httpSrv.Client(), http.MethodPost, httpSrv.URL+"/v1/sessions", "chaos-key", nil, strings.NewReader(`{"template":"bash-alpine"}`))
	var created2 map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&created2)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusCreated || created2["state"] != "ACTIVE" {
		t.Fatalf("recovery create on survivor node-2 = %d %+v", resp2.StatusCode, created2)
	}
}

// Chaos-2: Sever 50 concurrent streaming SSE connections simultaneously and verify
// all 50 node-side executions cancel promptly with zero goroutine leaks.
func TestM5ChaosBulkSSEDisconnectCancelsAllExecsCleanly(t *testing.T) {
	t.Parallel()

	const batch = 50
	var activeExecs atomic.Int64
	var canceledExecs atomic.Int64

	rt := runtime.NewFakeRuntime(runtime.FakeOptions{
		ExecHandler: func(ctx context.Context, _ string, _ runtime.ExecSpec, _ map[string][]byte, sink runtime.OutputSink) (runtime.ExecResult, error) {
			activeExecs.Add(1)
			defer activeExecs.Add(-1)
			if sink.OnStdout != nil {
				_ = sink.OnStdout([]byte("started\n"))
			}
			<-ctx.Done()
			canceledExecs.Add(1)
			return runtime.ExecResult{Status: domain.ExecStatusCanceled, ExitCode: -1}, nil
		},
	})

	// Build a dedicated test node sized for >= 50 simultaneous ExecStream calls.
	st := store.NewMemoryStore()
	lim := ratelimit.NewMemoryLimiter(10000, 1000, batch+16)
	pool, err := warmpool.New(rt, warmpool.Config{
		NodeID: "chaos-bulk-node",
		Templates: []warmpool.TemplateConfig{
			{Template: domain.TemplateBashAlpine, MinWarm: 2, MaxWarm: 4},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	pool.Start(bgCtx)
	if err := pool.Prewarm(bgCtx); err != nil {
		t.Fatal(err)
	}
	nodeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeSrv, err := nodeagent.NewServer(nodeagent.ServerConfig{
		NodeID:      "chaos-bulk-node",
		GRPCAddr:    nodeLn.Addr().String(),
		MaxSessions: batch + 16,
	}, rt, pool, nodeagent.NewAdmission(batch+16, batch+16, 5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := nodeSrv.NewGRPCServer()
	go func() { _ = grpcSrv.Serve(nodeLn) }()

	sched := scheduler.New(st, scheduler.Config{HeartbeatTimeout: 30 * time.Second})
	if err := sched.RecordHeartbeat(bgCtx, nodeSrv.BuildHeartbeat()); err != nil {
		t.Fatal(err)
	}
	clients := scheduler.NewNodeClientPool("")
	apiSrv, err := controlapi.NewServer(st, sched, clients, controlapi.NewStaticKeyAuthenticator(map[string]string{
		"key-tenant-a": "tenant-a",
	}), lim, lim, controlapi.Config{})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(apiSrv.Router())
	t.Cleanup(func() {
		httpSrv.Close()
		_ = clients.Close()
		grpcSrv.Stop()
		_ = nodeLn.Close()
		bgCancel()
		_ = pool.Close(context.Background())
	})

	resp := doReq(t, httpSrv.Client(), http.MethodPost, httpSrv.URL+"/v1/sessions", "key-tenant-a", nil, strings.NewReader(`{"template":"bash-alpine"}`))
	var created map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create session = %d %+v", resp.StatusCode, created)
	}
	sessID := created["session_id"].(string)

	// Adjust transport pool for 50 parallel SSE connections.
	client := &http.Client{
		Transport: &http.Transport{MaxIdleConnsPerHost: batch * 2, MaxConnsPerHost: batch * 2},
	}

	baselineGoroutines := goruntime.NumGoroutine()
	cancels := make([]context.CancelFunc, batch)
	bodies := make([]ioCloser, batch)
	var readyWG sync.WaitGroup
	var errCount atomic.Int64
	for i := range batch {
		readyWG.Add(1)
		ctx, cancel := context.WithCancel(context.Background())
		cancels[i] = cancel
		go func(idx int) {
			defer readyWG.Done()
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, httpSrv.URL+"/v1/sessions/"+sessID+"/exec", strings.NewReader(`{"cmd":["hang"]}`))
			req.Header.Set("Authorization", "Bearer key-tenant-a")
			req.Header.Set("Accept", "text/event-stream")
			req.Header.Set("Content-Type", "application/json")
			r, err := client.Do(req)
			if err != nil || r.StatusCode != http.StatusOK {
				errCount.Add(1)
				if r != nil {
					r.Body.Close()
				}
				return
			}
			bodies[idx] = r.Body
			sc := bufio.NewScanner(r.Body)
			for sc.Scan() {
				if strings.HasPrefix(sc.Text(), "event: stdout") {
					break
				}
			}
		}(i)
	}
	readyWG.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("failed to open all %d concurrent SSE streams (errors=%d)", batch, errCount.Load())
	}
	if active := activeExecs.Load(); active != batch {
		t.Fatalf("activeExecs before bulk disconnect = %d, want %d", active, batch)
	}

	// Simultaneously sever all 50 streaming SSE connections!
	for i := range batch {
		cancels[i]()
		if bodies[i] != nil {
			_ = bodies[i].Close()
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (canceledExecs.Load() < batch || activeExecs.Load() != 0) {
		time.Sleep(10 * time.Millisecond)
	}
	if canceledExecs.Load() != batch || activeExecs.Load() != 0 {
		t.Fatalf("bulk SSE cancel: canceled=%d/%d active=%d", canceledExecs.Load(), batch, activeExecs.Load())
	}

	// Give runtime a moment to reap handlers and check goroutine stability.
	time.Sleep(100 * time.Millisecond)
	afterGoroutines := goruntime.NumGoroutine()
	if afterGoroutines > baselineGoroutines+30 {
		t.Fatalf("possible goroutine leak after bulk SSE disconnect: before=%d after=%d", baselineGoroutines, afterGoroutines)
	}
}

type ioCloser interface {
	Close() error
}

type flakyLimiter struct {
	inner   *ratelimit.MemoryLimiter
	failErr atomic.Value
}

func (f *flakyLimiter) SetFailure(err error) {
	if err == nil {
		f.failErr.Store("")
	} else {
		f.failErr.Store(err.Error())
	}
}

func (f *flakyLimiter) currentErr() error {
	if s, ok := f.failErr.Load().(string); ok && s != "" {
		return errors.New(s)
	}
	return nil
}

func (f *flakyLimiter) Allow(ctx context.Context, tenantID string) (ratelimit.Decision, error) {
	if err := f.currentErr(); err != nil {
		return ratelimit.Decision{}, err
	}
	return f.inner.Allow(ctx, tenantID)
}

func (f *flakyLimiter) AcquireSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) (ratelimit.QuotaDecision, error) {
	if err := f.currentErr(); err != nil {
		return ratelimit.QuotaDecision{}, err
	}
	return f.inner.AcquireSession(ctx, tenantID, sessionID, ttl)
}

func (f *flakyLimiter) RenewSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error {
	return f.inner.RenewSession(ctx, tenantID, sessionID, ttl)
}

func (f *flakyLimiter) ReleaseSession(ctx context.Context, tenantID, sessionID string) error {
	return f.inner.ReleaseSession(ctx, tenantID, sessionID)
}

func (f *flakyLimiter) ActiveCount(ctx context.Context, tenantID string) (int, error) {
	return f.inner.ActiveCount(ctx, tenantID)
}

// Chaos-3: Transient Redis/RateLimiter outage fails closed cleanly with 503
// NODE_UNAVAILABLE and recovers immediately when the dependency returns.
func TestM5ChaosTransientRedisOutageFailClosedAndRecover(t *testing.T) {
	t.Parallel()

	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})
	st := store.NewMemoryStore()
	flaky := &flakyLimiter{inner: ratelimit.NewMemoryLimiter(120, 20, 4)}

	pool, _ := warmpool.New(rt, warmpool.Config{
		NodeID:    "node-flaky",
		Templates: []warmpool.TemplateConfig{{Template: domain.TemplateBashAlpine, MinWarm: 1, MaxWarm: 2}},
	})
	bgCtx, bgCancel := context.WithCancel(context.Background())
	pool.Start(bgCtx)
	_ = pool.Prewarm(bgCtx)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	nodeSrv, _ := nodeagent.NewServer(nodeagent.ServerConfig{NodeID: "node-flaky", GRPCAddr: ln.Addr().String(), MaxSessions: 4}, rt, pool, nodeagent.NewAdmission(4, 4, time.Second))
	grpcSrv := nodeSrv.NewGRPCServer()
	go func() { _ = grpcSrv.Serve(ln) }()

	sched := scheduler.New(st, scheduler.Config{HeartbeatTimeout: 15 * time.Second})
	_ = sched.RecordHeartbeat(bgCtx, nodeSrv.BuildHeartbeat())
	clients := scheduler.NewNodeClientPool("")
	apiSrv, _ := controlapi.NewServer(st, sched, clients, controlapi.NewStaticKeyAuthenticator(map[string]string{"k": "t1"}), flaky, flaky, controlapi.Config{})
	httpSrv := httptest.NewServer(apiSrv.Router())

	t.Cleanup(func() {
		httpSrv.Close()
		bgCancel()
		_ = clients.Close()
		grpcSrv.Stop()
		_ = ln.Close()
		_ = pool.Close(context.Background())
	})

	// Simulate Redis outage -> must fail closed with 503 NODE_UNAVAILABLE.
	flaky.SetFailure(errors.New("redis: connection refused"))
	outageResp := doReq(t, httpSrv.Client(), http.MethodPost, httpSrv.URL+"/v1/sessions", "k", nil, strings.NewReader(`{"template":"bash-alpine"}`))
	var outBody map[string]any
	_ = json.NewDecoder(outageResp.Body).Decode(&outBody)
	outageResp.Body.Close()
	if outageResp.StatusCode != http.StatusServiceUnavailable || outBody["error_code"] != string(domain.ErrNodeUnavailable) {
		t.Fatalf("during Redis outage: status=%d body=%+v; want 503 NODE_UNAVAILABLE", outageResp.StatusCode, outBody)
	}

	// Restore Redis -> immediate recovery to 201 Created!
	flaky.SetFailure(nil)
	okResp := doReq(t, httpSrv.Client(), http.MethodPost, httpSrv.URL+"/v1/sessions", "k", nil, strings.NewReader(`{"template":"bash-alpine"}`))
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusCreated {
		t.Fatalf("post-recovery status = %d, want 201", okResp.StatusCode)
	}
}
