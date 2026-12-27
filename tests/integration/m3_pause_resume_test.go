package integration_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/controlapi"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/nodeagent"
	"github.com/kaii9/agent-sandbox/internal/objectstore"
	"github.com/kaii9/agent-sandbox/internal/ratelimit"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
	"github.com/kaii9/agent-sandbox/internal/scheduler"
	"github.com/kaii9/agent-sandbox/internal/store"
	"github.com/kaii9/agent-sandbox/internal/workspace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func startSnapshotStack(t *testing.T, rt runtime.SandboxRuntime, objStore objectstore.Store, tmpl domain.Template, minWarm int) (string, *http.Client, *nodeagent.Server, string) {
	t.Helper()
	const svcToken = "m3-snap-token"
	nodeID := "snap-node-" + time.Now().Format("150405.000")

	st := store.NewMemoryStore()
	lim := ratelimit.NewMemoryLimiter(120, 20, 4)
	maxWarm := minWarm
	if maxWarm > 0 {
		maxWarm++
	}
	pool, err := warmpool.New(rt, warmpool.Config{
		NodeID: nodeID,
		Templates: []warmpool.TemplateConfig{
			{Template: tmpl, MinWarm: minWarm, MaxWarm: maxWarm, SlotTTL: 5 * time.Minute},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	pool.Start(bgCtx)
	if err := pool.Prewarm(bgCtx); err != nil {
		t.Fatalf("Prewarm: %v", err)
	}

	nodeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeSrv, err := nodeagent.NewServer(nodeagent.ServerConfig{
		NodeID:       nodeID,
		GRPCAddr:     nodeLn.Addr().String(),
		ServiceToken: svcToken,
		MaxSessions:  8,
		ObjectStore:  objStore,
	}, rt, pool, nodeagent.NewAdmission(8, 8, 5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	nodeGRPC := nodeSrv.NewGRPCServer()
	go func() { _ = nodeGRPC.Serve(nodeLn) }()

	sched := scheduler.New(st, scheduler.Config{HeartbeatTimeout: 15 * time.Second, ServiceToken: svcToken})
	cpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cpGRPC := grpc.NewServer()
	sandboxv1.RegisterSandboxNodeServiceServer(cpGRPC, scheduler.NewHeartbeatService(sched))
	go func() { _ = cpGRPC.Serve(cpLn) }()

	cpConn, err := grpc.NewClient(cpLn.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	go nodeSrv.RunHeartbeatLoop(bgCtx, sandboxv1.NewSandboxNodeServiceClient(cpConn), 100*time.Millisecond)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := sched.LookupNode(nodeID); ok {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	clients := scheduler.NewNodeClientPool(svcToken)
	apiSrv, err := controlapi.NewServer(st, sched, clients, controlapi.NewStaticKeyAuthenticator(map[string]string{
		"key-a": "tenant-a",
	}), lim, lim, controlapi.Config{})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(apiSrv.Router())

	t.Cleanup(func() {
		httpSrv.Close()
		bgCancel()
		_ = cpConn.Close()
		cpGRPC.Stop()
		_ = cpLn.Close()
		_ = clients.Close()
		nodeSrv.BeginDrain()
		nodeGRPC.Stop()
		_ = nodeLn.Close()
		_ = pool.Close(context.Background())
		_, _ = warmpool.SweepOrphans(context.Background(), rt, nodeID)
	})
	return httpSrv.URL, httpSrv.Client(), nodeSrv, nodeID
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestM3PauseResumeSHA256IntegrityAndSnapshotFailureRollback(t *testing.T) {
	t.Parallel()

	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})
	objStore := objectstore.NewMemoryStore()
	baseURL, client, nodeSrv, _ := startSnapshotStack(t, rt, objStore, domain.TemplatePython3, 2)

	// 1. Create session & write two workspace files.
	resp := doReq(t, client, http.MethodPost, baseURL+"/v1/sessions", "key-a", nil, strings.NewReader(`{"template":"python3"}`))
	var created map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d %+v", resp.StatusCode, created)
	}
	sessID := created["session_id"].(string)

	file1 := []byte("import json\nprint(json.dumps({'ok': True}))\n")
	file2 := []byte("col1,col2\n10,20\n30,40\n")
	r1 := doReq(t, client, http.MethodPut, baseURL+"/v1/sessions/"+sessID+"/files?path=src/app.py", "key-a", nil, strings.NewReader(string(file1)))
	r1.Body.Close()
	r2 := doReq(t, client, http.MethodPut, baseURL+"/v1/sessions/"+sessID+"/files?path=data/table.csv", "key-a", nil, strings.NewReader(string(file2)))
	r2.Body.Close()
	if r1.StatusCode != http.StatusOK || r2.StatusCode != http.StatusOK {
		t.Fatalf("PutFile statuses = %d, %d", r1.StatusCode, r2.StatusCode)
	}

	// 2. Inject snapshot upload failure: Pause must roll back PAUSING -> ACTIVE without losing container or files!
	objStore.FailNextPut(errors.New("simulated minio outage"))
	failPause := doReq(t, client, http.MethodPost, baseURL+"/v1/sessions/"+sessID+"/pause", "key-a", nil, nil)
	failPause.Body.Close()
	if failPause.StatusCode == http.StatusOK {
		t.Fatal("expected pause to fail when MinIO PutStream fails")
	}

	// Session must still be ACTIVE and files still readable after rollback!
	getSess := doReq(t, client, http.MethodGet, baseURL+"/v1/sessions/"+sessID, "key-a", nil, nil)
	var afterFail map[string]any
	_ = json.NewDecoder(getSess.Body).Decode(&afterFail)
	getSess.Body.Close()
	if afterFail["state"] != string(domain.SessionStateActive) || nodeSrv.ActiveCount() != 1 {
		t.Fatalf("after failed pause: state=%v activeCount=%d; want ACTIVE and 1", afterFail["state"], nodeSrv.ActiveCount())
	}

	// 3. Normal Pause succeeds: underlying active container count drops to 0!
	pauseResp := doReq(t, client, http.MethodPost, baseURL+"/v1/sessions/"+sessID+"/pause", "key-a", nil, nil)
	var paused map[string]any
	_ = json.NewDecoder(pauseResp.Body).Decode(&paused)
	pauseResp.Body.Close()
	if pauseResp.StatusCode != http.StatusOK || paused["state"] != string(domain.SessionStatePaused) || paused["snapshot_key"] == "" {
		t.Fatalf("pause = %d %+v", pauseResp.StatusCode, paused)
	}
	if nodeSrv.ActiveCount() != 0 {
		t.Fatalf("expected 0 active containers after pause, got %d", nodeSrv.ActiveCount())
	}

	// 4. Two concurrent Resume calls: strictly 1 succeeds, 1 is fenced (409).
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rr := doReq(t, client, http.MethodPost, baseURL+"/v1/sessions/"+sessID+"/resume", "key-a", nil, nil)
			rr.Body.Close()
			statuses <- rr.StatusCode
		}()
	}
	wg.Wait()
	close(statuses)
	okCount, conflictCount := 0, 0
	for stCode := range statuses {
		switch stCode {
		case http.StatusOK:
			okCount++
		case http.StatusConflict:
			conflictCount++
		}
	}
	if okCount != 1 || conflictCount != 1 {
		t.Fatalf("concurrent resume ok=%d conflict=%d, want 1 and 1", okCount, conflictCount)
	}

	// 5. Verify restored files match exact SHA-256!
	for path, want := range map[string][]byte{"src/app.py": file1, "data/table.csv": file2} {
		g := doReq(t, client, http.MethodGet, baseURL+"/v1/sessions/"+sessID+"/files?path="+path, "key-a", nil, nil)
		got, _ := io.ReadAll(g.Body)
		g.Body.Close()
		if g.StatusCode != http.StatusOK || sha256Hex(got) != sha256Hex(want) {
			t.Fatalf("restored %s SHA mismatch: status=%d gotSHA=%s wantSHA=%s", path, g.StatusCode, sha256Hex(got), sha256Hex(want))
		}
	}
}

func TestM3ResumeDetectsCorruptedSnapshotSHA256AndRollsBackToPaused(t *testing.T) {
	t.Parallel()

	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})
	objStore := objectstore.NewMemoryStore()
	baseURL, client, _, _ := startSnapshotStack(t, rt, objStore, domain.TemplatePython3, 2)

	// 1. Create session & write file.
	resp := doReq(t, client, http.MethodPost, baseURL+"/v1/sessions", "key-a", nil, strings.NewReader(`{"template":"python3"}`))
	var created map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d %+v", resp.StatusCode, created)
	}
	sessID := created["session_id"].(string)

	putResp := doReq(t, client, http.MethodPut, baseURL+"/v1/sessions/"+sessID+"/files?path=data/secret.txt", "key-a", nil, strings.NewReader("integrity-protected-payload"))
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT file = %d", putResp.StatusCode)
	}

	// 2. Pause -> persists snapshot_key + snapshot_sha256.
	pauseResp := doReq(t, client, http.MethodPost, baseURL+"/v1/sessions/"+sessID+"/pause", "key-a", nil, nil)
	var pauseOut map[string]any
	_ = json.NewDecoder(pauseResp.Body).Decode(&pauseOut)
	pauseResp.Body.Close()
	if pauseResp.StatusCode != http.StatusOK {
		t.Fatalf("Pause = %d %+v", pauseResp.StatusCode, pauseOut)
	}
	snapKey, _ := pauseOut["snapshot_key"].(string)
	snapSHA, _ := pauseOut["snapshot_sha256"].(string)
	if snapKey == "" || len(snapSHA) != 64 {
		t.Fatalf("Pause missing snapshot metadata: %+v", pauseOut)
	}

	// 3. Replace stored object with a DIFFERENT syntactically valid tar.zst archive
	// so ONLY the persisted ExpectedSha256 check can catch the tampering.
	var forgedTar bytes.Buffer
	tw := tar.NewWriter(&forgedTar)
	forgedPayload := []byte("tampered-evil-content")
	if err := tw.WriteHeader(&tar.Header{
		Name: "data/secret.txt",
		Mode: 0o644,
		Size: int64(len(forgedPayload)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(forgedPayload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var forgedZstd bytes.Buffer
	if _, err := workspace.CompressTarToZstd(context.Background(), &forgedTar, &forgedZstd, workspace.DefaultMaxArchiveBytes); err != nil {
		t.Fatalf("compress forged archive: %v", err)
	}
	if _, err := objStore.PutStream(context.Background(), snapKey, bytes.NewReader(forgedZstd.Bytes()), int64(forgedZstd.Len()), "application/zstd"); err != nil {
		t.Fatalf("overwrite forged snapshot: %v", err)
	}

	// 4. Resume MUST fail with SHA-256 mismatch error AND safely roll back state to PAUSED.
	resumeResp := doReq(t, client, http.MethodPost, baseURL+"/v1/sessions/"+sessID+"/resume", "key-a", nil, nil)
	var resumeErrBody map[string]any
	_ = json.NewDecoder(resumeResp.Body).Decode(&resumeErrBody)
	resumeResp.Body.Close()
	if resumeResp.StatusCode == http.StatusOK {
		t.Fatalf("Resume unexpectedly succeeded on forged snapshot: %+v", resumeErrBody)
	}
	msg, _ := resumeErrBody["message"].(string)
	if !strings.Contains(strings.ToLower(msg), "sha256") && !strings.Contains(strings.ToLower(msg), "checksum") && !strings.Contains(strings.ToLower(msg), "mismatch") {
		t.Fatalf("Resume error did not report SHA-256 mismatch: status=%d body=%+v", resumeResp.StatusCode, resumeErrBody)
	}

	getSess := doReq(t, client, http.MethodGet, baseURL+"/v1/sessions/"+sessID, "key-a", nil, nil)
	var sessState map[string]any
	_ = json.NewDecoder(getSess.Body).Decode(&sessState)
	getSess.Body.Close()
	if sessState["state"] != string(domain.SessionStatePaused) {
		t.Fatalf("state after failed tampered resume = %v, want PAUSED", sessState["state"])
	}
}
