//go:build integration

package integration_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/runtime/docker"
)

// TestM2DockerFullPipeline verifies M2 acceptance gates end-to-end across HTTP SSE
// -> Control Plane -> gRPC ExecStream -> Sandbox Node -> live Docker (runc) containers:
//  1. Multi-turn Exec sharing /workspace state + file API read/write + symlink escape block
//  2. SSE client mid-stream disconnect kills infinite-loop child process group within 500ms
//  3. 50 MiB output flood (`yes | head -c 52428800`) bounded truncation with stable heap memory
func TestM2DockerFullPipeline(t *testing.T) {
	if os.Getenv("TEST_DOCKER_RUNTIME") != "1" {
		t.Skip("TEST_DOCKER_RUNTIME=1 is not set; skipping live Docker M2 e2e test")
	}
	rtName := os.Getenv("TEST_DOCKER_OCI_RUNTIME")
	if rtName == "" {
		rtName = "runc"
	}
	rt, err := docker.New(docker.Config{RuntimeName: rtName})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}
	if err := rt.Ping(context.Background()); err != nil {
		t.Fatalf("docker ping: %v", err)
	}

	stack := startFullStack(t, rt, domain.TemplateBashAlpine, 120, 20, 4)

	// Create session (hits Warm Pool!).
	resp := doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions", "key-tenant-a",
		map[string]string{"Idempotency-Key": "docker-m2-1", "Content-Type": "application/json"},
		strings.NewReader(`{"template":"bash-alpine"}`))
	var sess map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&sess)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || sess["source"] != "warm_pool" {
		t.Fatalf("create session = status=%d body=%+v", resp.StatusCode, sess)
	}
	sessID := sess["session_id"].(string)

	// 1. Multi-turn Exec sharing /workspace state + File API.
	resp = doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions/"+sessID+"/exec", "key-tenant-a",
		map[string]string{"Accept": "application/json", "Content-Type": "application/json"},
		strings.NewReader(`{"cmd":["sh","-c","echo step1 > /workspace/chain.txt"]}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("turn 1 exec status = %d", resp.StatusCode)
	}

	resp = doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions/"+sessID+"/exec", "key-tenant-a",
		map[string]string{"Accept": "application/json", "Content-Type": "application/json"},
		strings.NewReader(`{"cmd":["sh","-c","echo step2 >> /workspace/chain.txt && cat /workspace/chain.txt"]}`))
	var turn2 map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&turn2)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || turn2["stdout"] != "step1\nstep2\n" {
		t.Fatalf("turn 2 exec = status=%d body=%+v", resp.StatusCode, turn2)
	}

	// Read back via GET /files.
	resp = doReq(t, stack.httpClient, http.MethodGet, stack.httpURL+"/v1/sessions/"+sessID+"/files?path=chain.txt", "key-tenant-a", nil, nil)
	fileBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(fileBytes) != "step1\nstep2\n" {
		t.Fatalf("GET /files = status=%d body=%q", resp.StatusCode, string(fileBytes))
	}

	// Symlink escape via GET /files blocked with PATH_TRAVERSAL.
	resp = doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions/"+sessID+"/exec", "key-tenant-a",
		map[string]string{"Accept": "application/json", "Content-Type": "application/json"},
		strings.NewReader(`{"cmd":["ln","-s","/etc/passwd","/workspace/leak.txt"]}`))
	resp.Body.Close()
	resp = doReq(t, stack.httpClient, http.MethodGet, stack.httpURL+"/v1/sessions/"+sessID+"/files?path=leak.txt", "key-tenant-a", nil, nil)
	var symErr map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&symErr)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || symErr["error_code"] != string(domain.ErrPathTraversal) {
		t.Fatalf("symlink escape = status=%d body=%+v; want 400 PATH_TRAVERSAL", resp.StatusCode, symErr)
	}

	// 2. SSE mid-stream disconnect kills infinite-loop child process group within 500ms.
	cancelCtx, cancelReq := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(cancelCtx, http.MethodPost, stack.httpURL+"/v1/sessions/"+sessID+"/exec",
		strings.NewReader(`{"cmd":["sh","-c","while true; do sleep 45; done"]}`))
	req.Header.Set("Authorization", "Bearer key-tenant-a")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Content-Type", "application/json")
	sseResp, err := stack.httpClient.Do(req)
	if err != nil {
		t.Fatalf("open infinite-loop SSE: %v", err)
	}
	scanner := bufio.NewScanner(sseResp.Body)
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "event: start") {
			break
		}
	}
	// Give the shell 100ms to spawn its `sleep 45` child process before disconnecting.
	time.Sleep(100 * time.Millisecond)

	disconnectStart := time.Now()
	cancelReq()
	sseResp.Body.Close()

	// Poll `ps` inside container: `sleep 45` must disappear within 500ms!
	killedWithinBudget := false
	var lastPS string
	for time.Since(disconnectStart) < 500*time.Millisecond {
		psResp := doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions/"+sessID+"/exec", "key-tenant-a",
			map[string]string{"Accept": "application/json", "Content-Type": "application/json"},
			strings.NewReader(`{"cmd":["ps","-o","pid,pgid,args"]}`))
		var psOut map[string]any
		_ = json.NewDecoder(psResp.Body).Decode(&psOut)
		psResp.Body.Close()
		lastPS, _ = psOut["stdout"].(string)
		if !strings.Contains(lastPS, "sleep 45") {
			killedWithinBudget = true
			t.Logf("infinite-loop process group terminated in %v after SSE disconnect", time.Since(disconnectStart))
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !killedWithinBudget {
		t.Fatalf("infinite-loop child process survived >500ms after SSE disconnect:\n%s", lastPS)
	}

	// 3. 50 MiB flood (`yes | head -c 52428800`) capped at 64 KiB with bounded heap memory.
	goruntime.GC()
	var beforeMem goruntime.MemStats
	goruntime.ReadMemStats(&beforeMem)

	floodResp := doReq(t, stack.httpClient, http.MethodPost, stack.httpURL+"/v1/sessions/"+sessID+"/exec", "key-tenant-a",
		map[string]string{"Accept": "text/event-stream", "Content-Type": "application/json"},
		strings.NewReader(`{"cmd":["sh","-c","yes | head -c 52428800"],"max_output_bytes":65536,"timeout_sec":20}`))
	frames := readSSEFrames(t, floodResp.Body)
	floodResp.Body.Close()

	goruntime.GC()
	var afterMem goruntime.MemStats
	goruntime.ReadMemStats(&afterMem)

	var totalOut int
	var sawTrunc, sawExit bool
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
	if !sawTrunc || !sawExit || totalOut != 65536 {
		t.Fatalf("50MiB flood SSE: trunc=%v exit=%v totalOut=%d (want 65536)", sawTrunc, sawExit, totalOut)
	}
	var heapGrowthMB float64
	if afterMem.HeapAlloc > beforeMem.HeapAlloc {
		heapGrowthMB = float64(afterMem.HeapAlloc-beforeMem.HeapAlloc) / (1024 * 1024)
	}
	t.Logf("50MiB flood capped to %d bytes; post-GC HeapAlloc delta = %.2f MiB", totalOut, heapGrowthMB)
	if heapGrowthMB > 20 {
		t.Fatalf("unexpected heap growth %.2f MiB during bounded 50 MiB flood", heapGrowthMB)
	}

	// Clean destroy via HTTP DELETE.
	delResp := doReq(t, stack.httpClient, http.MethodDelete, stack.httpURL+"/v1/sessions/"+sessID, "key-tenant-a", nil, nil)
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE session status = %d, want 200", delResp.StatusCode)
	}
}
