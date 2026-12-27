package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/controlapi"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/mcpserver"
	"github.com/kaii9/agent-sandbox/internal/nodeagent"
	"github.com/kaii9/agent-sandbox/internal/objectstore"
	"github.com/kaii9/agent-sandbox/internal/ratelimit"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
	"github.com/kaii9/agent-sandbox/internal/scheduler"
	"github.com/kaii9/agent-sandbox/internal/store"
)

func TestV11IdempotencyFailureRetryRateLimitsFileLeaseRenewAndSafeDestroy(t *testing.T) {
	t.Parallel()

	var clockMu sync.Mutex
	now := time.Now().UTC()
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

	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})
	st := store.NewMemoryStore()
	objStore := objectstore.NewMemoryStore()

	// Generous burst for setup; we'll test RPM exhaustion explicitly with a separate tenant key below.
	lim := ratelimit.NewMemoryLimiter(600, 100, 4).WithClock(clock)
	pool, err := warmpool.New(rt, warmpool.Config{
		NodeID: "v11-node-1",
		Templates: []warmpool.TemplateConfig{
			{Template: domain.TemplatePython3, MinWarm: 2, MaxWarm: 4},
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
		NodeID:      "v11-node-1",
		GRPCAddr:    nodeLn.Addr().String(),
		MaxSessions: 8,
		ObjectStore: objStore,
	}, rt, pool, nodeagent.NewAdmission(8, 8, 5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := nodeSrv.NewGRPCServer()
	go func() { _ = grpcSrv.Serve(nodeLn) }()

	sched := scheduler.New(st, scheduler.Config{HeartbeatTimeout: 30 * time.Second, Now: clock})
	clients := scheduler.NewNodeClientPool("")
	scav := scheduler.NewScavenger(st, sched, clients, lim, nil).WithClock(clock)

	apiSrv, err := controlapi.NewServer(st, sched, clients, controlapi.NewStaticKeyAuthenticator(map[string]string{
		"v11-key": "tenant-v11",
	}), lim, lim, controlapi.Config{
		DefaultLeaseDuration: 60 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(apiSrv.Router())

	t.Cleanup(func() {
		httpSrv.Close()
		bgCancel()
		_ = clients.Close()
		grpcSrv.Stop()
		_ = nodeLn.Close()
		_ = pool.Close(context.Background())
	})

	// 1. CreateSession fails because no node is registered yet -> Idempotency-Key MUST be released
	// so retrying with the exact same Idempotency-Key succeeds once node registers.
	failResp := doReq(t, httpSrv.Client(), http.MethodPost, httpSrv.URL+"/v1/sessions", "v11-key",
		map[string]string{"Idempotency-Key": "idem-retry-1"},
		strings.NewReader(`{"template":"python3"}`))
	failResp.Body.Close()
	if failResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("create with no nodes = %d, want 503", failResp.StatusCode)
	}

	// Register healthy node, then retry with the EXACT same Idempotency-Key.
	if err := sched.RecordHeartbeat(bgCtx, nodeSrv.BuildHeartbeat()); err != nil {
		t.Fatal(err)
	}
	okResp := doReq(t, httpSrv.Client(), http.MethodPost, httpSrv.URL+"/v1/sessions", "v11-key",
		map[string]string{"Idempotency-Key": "idem-retry-1"},
		strings.NewReader(`{"template":"python3"}`))
	var created map[string]any
	_ = json.NewDecoder(okResp.Body).Decode(&created)
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusCreated || created["state"] != string(domain.SessionStateActive) {
		t.Fatalf("retry after failed create = %d %+v; want 201 ACTIVE", okResp.StatusCode, created)
	}
	sessID := created["session_id"].(string)

	// 2. PutFile and GetFile renew session lease expiry.
	beforeSess, _, _ := st.GetSession(bgCtx, sessID, "tenant-v11")
	time.Sleep(25 * time.Millisecond)
	putResp := doReq(t, httpSrv.Client(), http.MethodPut, httpSrv.URL+"/v1/sessions/"+sessID+"/files?path=hello.txt", "v11-key", nil, strings.NewReader("lease-renew"))
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT file = %d", putResp.StatusCode)
	}
	afterPut, _, _ := st.GetSession(bgCtx, sessID, "tenant-v11")
	if !afterPut.LeaseExpiresAt.After(*beforeSess.LeaseExpiresAt) {
		t.Fatalf("PutFile did not renew lease: before=%v after=%v", beforeSess.LeaseExpiresAt, afterPut.LeaseExpiresAt)
	}
	time.Sleep(25 * time.Millisecond)
	getResp := doReq(t, httpSrv.Client(), http.MethodGet, httpSrv.URL+"/v1/sessions/"+sessID+"/files?path=hello.txt", "v11-key", nil, nil)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET file = %d", getResp.StatusCode)
	}
	afterGet, _, _ := st.GetSession(bgCtx, sessID, "tenant-v11")
	if !afterGet.LeaseExpiresAt.After(*afterPut.LeaseExpiresAt) {
		t.Fatalf("GetFile did not renew lease: before=%v after=%v", afterPut.LeaseExpiresAt, afterGet.LeaseExpiresAt)
	}

	// 3. Safe DestroySession: when online node returns non-NotFound DestroyErr,
	// session MUST stay in DESTROYING (not silently DESTROYED) and return 5xx;
	// once error clears & lease expires, Scavenger finalizes DESTROYED.
	rt.FailNextDestroy(errors.New("docker daemon transient io error"))
	delFailResp := doReq(t, httpSrv.Client(), http.MethodDelete, httpSrv.URL+"/v1/sessions/"+sessID, "v11-key", nil, nil)
	delFailResp.Body.Close()
	if delFailResp.StatusCode < 500 {
		t.Fatalf("DELETE with online DestroyErr = %d, want 5xx", delFailResp.StatusCode)
	}
	midSess, _, _ := st.GetSession(bgCtx, sessID, "tenant-v11")
	if midSess.State != domain.SessionStateDestroying {
		t.Fatalf("session state after failed online destroy = %s, want DESTROYING", midSess.State)
	}

	// Next destroy succeeds; advance past 30s DESTROYING lease, keep node fresh, run Scavenger -> DESTROYED.
	advance(45 * time.Second)
	_ = sched.RecordHeartbeat(bgCtx, nodeSrv.BuildHeartbeat())
	reclaimed, err := scav.SweepOnce(bgCtx)
	if err != nil || reclaimed != 1 {
		t.Fatalf("Scavenger SweepOnce = %d, %v; want 1, nil", reclaimed, err)
	}
	finalSess, _, _ := st.GetSession(bgCtx, sessID, "tenant-v11")
	if finalSess.State != domain.SessionStateDestroyed {
		t.Fatalf("session state after scavenger retry = %s, want DESTROYED", finalSess.State)
	}

	// 4. Verify RPM rate limiter covers Exec, PutFile, GetFile, Pause, Resume, and MCP tools.
	tightLim := ratelimit.NewMemoryLimiter(1, 1, 4).WithClock(clock)
	rlAPI, err := controlapi.NewServer(st, sched, clients, controlapi.NewStaticKeyAuthenticator(map[string]string{
		"rl-key": "tenant-rl",
	}), tightLim, tightLim, controlapi.Config{})
	if err != nil {
		t.Fatal(err)
	}
	rlSrv := httptest.NewServer(rlAPI.Router())
	defer rlSrv.Close()

	// Consume the 1 burst token by creating a session.
	cResp := doReq(t, rlSrv.Client(), http.MethodPost, rlSrv.URL+"/v1/sessions", "rl-key", nil, strings.NewReader(`{"template":"python3"}`))
	var cBody map[string]any
	_ = json.NewDecoder(cResp.Body).Decode(&cBody)
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusCreated {
		t.Fatalf("rl create = %d %+v", cResp.StatusCode, cBody)
	}
	rlSessID := cBody["session_id"].(string)

	// Immediate calls to Exec, PutFile, GetFile, Pause, Resume MUST all return 429 RATE_LIMITED.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/v1/sessions/" + rlSessID + "/exec", `{"cmd":["echo","hi"]}`},
		{http.MethodPut, "/v1/sessions/" + rlSessID + "/files?path=a.txt", "x"},
		{http.MethodGet, "/v1/sessions/" + rlSessID + "/files?path=a.txt", ""},
		{http.MethodPost, "/v1/sessions/" + rlSessID + "/pause", ""},
		{http.MethodPost, "/v1/sessions/" + rlSessID + "/resume", ""},
	} {
		r := doReq(t, rlSrv.Client(), tc.method, rlSrv.URL+tc.path, "rl-key", nil, strings.NewReader(tc.body))
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		r.Body.Close()
		if r.StatusCode != http.StatusTooManyRequests || m["error_code"] != string(domain.ErrRateLimited) {
			t.Fatalf("HTTP %s %s = %d %+v; want 429 RATE_LIMITED", tc.method, tc.path, r.StatusCode, m)
		}
	}

	// MCP tools share the exact same rate limiter and MUST also return RATE_LIMITED.
	if _, err := rlAPI.ExecForTenant(bgCtx, "tenant-rl", mcpserver.ExecInput{SessionID: rlSessID, Command: []string{"echo", "hi"}}); err == nil {
		t.Fatal("MCP ExecForTenant expected RATE_LIMITED")
	} else if code, _ := domain.CodeOf(err); code != domain.ErrRateLimited {
		t.Fatalf("MCP ExecForTenant code = %q, want RATE_LIMITED", code)
	}
	if _, _, err := rlAPI.ReadFileForTenant(bgCtx, "tenant-rl", rlSessID, "a.txt", 1024); err == nil {
		t.Fatal("MCP ReadFileForTenant expected RATE_LIMITED")
	} else if code, _ := domain.CodeOf(err); code != domain.ErrRateLimited {
		t.Fatalf("MCP ReadFileForTenant code = %q, want RATE_LIMITED", code)
	}
}
