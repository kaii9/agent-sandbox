package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/controlapi"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/nodeagent"
	"github.com/kaii9/agent-sandbox/internal/ratelimit"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
	"github.com/kaii9/agent-sandbox/internal/scheduler"
	"github.com/kaii9/agent-sandbox/internal/store"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type testStack struct {
	httpURL    string
	httpClient *http.Client
	rt         runtime.SandboxRuntime
	store      store.Store
	sched      *scheduler.Scheduler
	scav       *scheduler.Scavenger
}

func startFullStack(t *testing.T, rt runtime.SandboxRuntime, tmpl domain.Template, rpm, burst, maxActive int) *testStack {
	t.Helper()
	const svcToken = "m2-integration-svc-token"
	nodeID := "it-node-" + time.Now().Format("150405.000")

	reg := prometheus.NewRegistry()
	metrics := telemetry.NewMetrics(reg)
	st := store.NewMemoryStore()
	lim := ratelimit.NewMemoryLimiter(rpm, burst, maxActive)

	pool, err := warmpool.New(rt, warmpool.Config{
		NodeID: nodeID,
		Templates: []warmpool.TemplateConfig{
			{Template: tmpl, MinWarm: 2, MaxWarm: 3, SlotTTL: 5 * time.Minute},
		},
		Metrics: metrics,
	})
	if err != nil {
		t.Fatal(err)
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	pool.Start(bgCtx)
	if err := pool.Prewarm(bgCtx); err != nil {
		t.Fatalf("Prewarm: %v", err)
	}

	// Start Sandbox Node gRPC server.
	nodeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	adm := nodeagent.NewAdmission(8, 8, 5*time.Second)
	nodeSrv, err := nodeagent.NewServer(nodeagent.ServerConfig{
		NodeID:       nodeID,
		GRPCAddr:     nodeLn.Addr().String(),
		ServiceToken: svcToken,
		MaxSessions:  16,
		Metrics:      metrics,
	}, rt, pool, adm)
	if err != nil {
		t.Fatal(err)
	}
	nodeGRPC := nodeSrv.NewGRPCServer()
	go func() { _ = nodeGRPC.Serve(nodeLn) }()

	// Start Control Plane gRPC Heartbeat server + Scheduler + NodeClientPool.
	sched := scheduler.New(st, scheduler.Config{
		HeartbeatTimeout: 15 * time.Second,
		ServiceToken:     svcToken,
	})
	cpGRPCLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cpGRPC := grpc.NewServer()
	sandboxv1.RegisterSandboxNodeServiceServer(cpGRPC, scheduler.NewHeartbeatService(sched))
	go func() { _ = cpGRPC.Serve(cpGRPCLn) }()

	cpConn, err := grpc.NewClient(cpGRPCLn.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	go nodeSrv.RunHeartbeatLoop(bgCtx, sandboxv1.NewSandboxNodeServiceClient(cpConn), 100*time.Millisecond)

	// Wait until Scheduler observes initial heartbeat from Sandbox Node.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := sched.LookupNode(nodeID); ok {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, ok := sched.LookupNode(nodeID); !ok {
		t.Fatalf("node %s failed to register heartbeat with control plane", nodeID)
	}

	clients := scheduler.NewNodeClientPool(svcToken)
	scav := scheduler.NewScavenger(st, sched, clients, lim, metrics)

	auth := controlapi.NewStaticKeyAuthenticator(map[string]string{
		"key-tenant-a": "tenant-a",
		"key-tenant-b": "tenant-b",
	})
	apiSrv, err := controlapi.NewServer(st, sched, clients, auth, lim, lim, controlapi.Config{
		DefaultLeaseDuration: 60 * time.Second,
		Metrics:              metrics,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(apiSrv.Router())

	t.Cleanup(func() {
		httpSrv.Close()
		bgCancel()
		_ = cpConn.Close()
		cpGRPC.Stop()
		_ = cpGRPCLn.Close()
		_ = clients.Close()
		nodeSrv.BeginDrain()
		nodeGRPC.Stop()
		_ = nodeLn.Close()
		_ = pool.Close(context.Background())
		_, _ = warmpool.SweepOrphans(context.Background(), rt, nodeID)
	})

	return &testStack{
		httpURL:    httpSrv.URL,
		httpClient: httpSrv.Client(),
		rt:         rt,
		store:      st,
		sched:      sched,
		scav:       scav,
	}
}

func doReq(t *testing.T, client *http.Client, method, url, apiKey string, headers map[string]string, body io.Reader) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp
}

type sseFrame struct {
	Event string
	Data  map[string]any
}

func readSSEFrames(t *testing.T, r io.Reader) []sseFrame {
	t.Helper()
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var frames []sseFrame
	var curEvent string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: ") {
			curEvent = strings.TrimPrefix(line, "event: ")
		} else if strings.HasPrefix(line, "data: ") {
			var payload map[string]any
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &payload); err != nil {
				t.Fatalf("unmarshal SSE data %q: %v", line, err)
			}
			frames = append(frames, sseFrame{Event: curEvent, Data: payload})
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan SSE: %v", err)
	}
	return frames
}

func TestM2EndToEndStatefulExecIdempotencyCrossTenantQuotaAndCancel(t *testing.T) {
	t.Parallel()

	var canceledInRuntime atomic.Bool
	rt := runtime.NewFakeRuntime(runtime.FakeOptions{
		ExecHandler: func(ctx context.Context, _ string, spec runtime.ExecSpec, files map[string][]byte, sink runtime.OutputSink) (runtime.ExecResult, error) {
			switch spec.Command[0] {
			case "flood":
				chunk := bytes.Repeat([]byte("y\n"), 8192) // 16 KiB per write
				for range 256 {                            // 4 MiB total flood
					if ctx.Err() != nil {
						return runtime.ExecResult{Status: domain.ExecStatusCanceled, ExitCode: -1}, nil
					}
					if sink.OnStdout != nil {
						if err := sink.OnStdout(chunk); err != nil {
							return runtime.ExecResult{}, err
						}
					}
				}
				return runtime.ExecResult{Status: domain.ExecStatusExited, ExitCode: 0}, nil
			case "hang":
				<-ctx.Done()
				canceledInRuntime.Store(true)
				return runtime.ExecResult{Status: domain.ExecStatusCanceled, ExitCode: -1}, nil
			case "readfile":
				data, ok := files[spec.Command[1]]
				if !ok {
					if sink.OnStderr != nil {
						_ = sink.OnStderr([]byte("missing\n"))
					}
					return runtime.ExecResult{Status: domain.ExecStatusExited, ExitCode: 1}, nil
				}
				if sink.OnStdout != nil {
					_ = sink.OnStdout(data)
				}
				return runtime.ExecResult{Status: domain.ExecStatusExited, ExitCode: 0}, nil
			default:
				if sink.OnStdout != nil {
					_ = sink.OnStdout([]byte("ok\n"))
				}
				return runtime.ExecResult{Status: domain.ExecStatusExited, ExitCode: 0}, nil
			}
		},
	})

	stack := startFullStack(t, rt, domain.TemplatePython3, 120, 20, 2)

	// 1. Unauthorized rejected (401).
	resp := doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions", "", nil, strings.NewReader(`{"template":"python3"}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing auth status = %d, want 401", resp.StatusCode)
	}

	// 2. Create session with Idempotency-Key + replay + 409 conflict.
	resp = doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions", "key-tenant-a",
		map[string]string{"Idempotency-Key": "idem-create-1", "Content-Type": "application/json"},
		strings.NewReader(`{"template":"python3","ttl_sec":600}`))
	var created map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || created["state"] != "ACTIVE" || created["source"] != "warm_pool" {
		t.Fatalf("create = status=%d body=%+v", resp.StatusCode, created)
	}
	sessID := created["session_id"].(string)

	// Replay with exact same params returns 200 and same session_id.
	resp = doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions", "key-tenant-a",
		map[string]string{"Idempotency-Key": "idem-create-1", "Content-Type": "application/json"},
		strings.NewReader(`{"template":"python3","ttl_sec":600}`))
	var replayed map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&replayed)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || replayed["session_id"] != sessID {
		t.Fatalf("replay = status=%d body=%+v", resp.StatusCode, replayed)
	}

	// Same Idempotency-Key with altered params returns 409 IDEMPOTENCY_CONFLICT.
	resp = doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions", "key-tenant-a",
		map[string]string{"Idempotency-Key": "idem-create-1", "Content-Type": "application/json"},
		strings.NewReader(`{"template":"python3","ttl_sec":1200}`))
	var conflict map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&conflict)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict || conflict["error_code"] != string(domain.ErrIdempotencyConflict) {
		t.Fatalf("conflict = status=%d body=%+v", resp.StatusCode, conflict)
	}

	// 3. Cross-tenant access must be blocked (404).
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/v1/sessions/" + sessID, ""},
		{http.MethodPost, "/v1/sessions/" + sessID + "/exec", `{"cmd":["echo","hi"]}`},
		{http.MethodPut, "/v1/sessions/" + sessID + "/files?path=a.txt", "hijack"},
		{http.MethodGet, "/v1/sessions/" + sessID + "/files?path=a.txt", ""},
		{http.MethodDelete, "/v1/sessions/" + sessID, ""},
	} {
		r := doReq(t, stack.httpClient, tc.method, stack.httpURL+tc.path, "key-tenant-b", nil, strings.NewReader(tc.body))
		r.Body.Close()
		if r.StatusCode != http.StatusNotFound && r.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-tenant %s %s status = %d, want 403/404", tc.method, tc.path, r.StatusCode)
		}
	}

	// 4. PutFile -> Exec reads persisted file -> GetFile matches -> Path traversal rejected.
	resp = doReq(t, stack.httpClient, http.MethodPut, stack.httpURL+"/v1/sessions/"+sessID+"/files?path=../../etc/passwd",
		"key-tenant-a", nil, strings.NewReader("bad"))
	var trav map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&trav)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || trav["error_code"] != string(domain.ErrPathTraversal) {
		t.Fatalf("path traversal = status=%d body=%+v", resp.StatusCode, trav)
	}

	resp = doReq(t, stack.httpClient, http.MethodPut, stack.httpURL+"/v1/sessions/"+sessID+"/files?path=work/note.txt",
		"key-tenant-a", nil, strings.NewReader("stateful-workspace-ok"))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PutFile status = %d", resp.StatusCode)
	}

	// Exec JSON mode reads persisted file.
	resp = doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions/"+sessID+"/exec", "key-tenant-a",
		map[string]string{"Accept": "application/json", "Content-Type": "application/json"},
		strings.NewReader(`{"cmd":["readfile","work/note.txt"]}`))
	var execJSON map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&execJSON)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || execJSON["stdout"] != "stateful-workspace-ok" {
		t.Fatalf("exec JSON = status=%d body=%+v", resp.StatusCode, execJSON)
	}

	// 5. SSE bounded truncation on 4 MiB flood capped at 16 KiB.
	resp = doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions/"+sessID+"/exec", "key-tenant-a",
		map[string]string{"Accept": "text/event-stream", "Content-Type": "application/json"},
		strings.NewReader(`{"cmd":["flood"],"max_output_bytes":16384}`))
	frames := readSSEFrames(t, resp.Body)
	resp.Body.Close()
	var sawTrunc, sawExit bool
	var totalOut int
	for _, f := range frames {
		switch f.Event {
		case "stdout":
			totalOut += len(f.Data["data"].(string))
		case "truncated":
			sawTrunc = f.Data["error_code"] == string(domain.ErrOutputTruncated)
		case "exit":
			sawExit = f.Data["truncated"] == true
		}
	}
	if !sawTrunc || !sawExit || totalOut != 16384 {
		t.Fatalf("SSE flood: trunc=%v exit=%v totalOut=%d (want 16384)", sawTrunc, sawExit, totalOut)
	}

	// 6. SSE client disconnect cascades context.Cancel to Node runtime within <500ms.
	cancelCtx, cancelReq := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(cancelCtx, http.MethodPost, stack.httpURL+"/v1/sessions/"+sessID+"/exec", strings.NewReader(`{"cmd":["hang"]}`))
	req.Header.Set("Authorization", "Bearer key-tenant-a")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Content-Type", "application/json")
	hangResp, err := stack.httpClient.Do(req)
	if err != nil {
		t.Fatalf("start hang SSE: %v", err)
	}
	// Read first SSE start frame then disconnect client abruptly.
	sc := bufio.NewScanner(hangResp.Body)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "event: start") {
			break
		}
	}
	disconnectAt := time.Now()
	cancelReq()
	hangResp.Body.Close()

	waitDeadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(waitDeadline) && !canceledInRuntime.Load() {
		time.Sleep(5 * time.Millisecond)
	}
	if !canceledInRuntime.Load() {
		t.Fatalf("SSE client disconnect did not cancel runtime exec within 500ms (elapsed=%v)", time.Since(disconnectAt))
	}

	// 7. Per-tenant active session quota (maxActive=2) enforced; DELETE frees quota idempotently.
	resp = doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions", "key-tenant-a", nil, strings.NewReader(`{"template":"python3"}`))
	var sess2 map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&sess2)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("2nd session status = %d", resp.StatusCode)
	}
	// 3rd session exceeds maxActive=2 -> 429 QUOTA_EXCEEDED.
	resp = doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions", "key-tenant-a", nil, strings.NewReader(`{"template":"python3"}`))
	var quotaErr map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&quotaErr)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || quotaErr["error_code"] != string(domain.ErrQuotaExceeded) {
		t.Fatalf("3rd session = status=%d body=%+v; want 429 QUOTA_EXCEEDED", resp.StatusCode, quotaErr)
	}

	// Idempotent DELETE x2 returns 200 both times and frees quota slot.
	for attempt := range 2 {
		delResp := doReq(t, stack.httpClient, http.MethodDelete, stack.httpURL+"/v1/sessions/"+sessID, "key-tenant-a", nil, nil)
		delResp.Body.Close()
		if delResp.StatusCode != http.StatusOK {
			t.Fatalf("DELETE attempt %d status = %d, want 200", attempt+1, delResp.StatusCode)
		}
	}
	// Now creating another session succeeds!
	resp = doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions", "key-tenant-a", nil, strings.NewReader(`{"template":"python3"}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("post-delete create status = %d, want 201", resp.StatusCode)
	}
}
