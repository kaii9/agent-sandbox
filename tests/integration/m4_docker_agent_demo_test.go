//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/mcpserver"
	"github.com/kaii9/agent-sandbox/internal/objectstore"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/docker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestM4DockerAgentSelfHealingMCPLoop runs the full M4 closed loop over native
// Streamable HTTP /mcp + live Docker (python:3.12-alpine) + live MinIO Pause/Resume:
//  1. Discover 5 typed MCP tools
//  2. Create python3 sandbox (Warm Pool hit)
//  3. Upload input CSV data (containing a zero-unit edge case) & read it back
//  4. Write initial Python script -> Exec fails with ZeroDivisionError (exit_code=1)
//  5. Agent parses stderr, self-heals script, re-runs -> exit_code=0 & produces output/report.json
//  6. Pause session (streams tar.zst to MinIO, active containers drop to 0)
//  7. Resume session into brand-new Warm Pool container -> re-verify & read output/report.json SHA-256
//  8. Destroy session cleanly via MCP
//
// When ARCHIVE_DEMO_TRACE=1 is set, writes the real captured trace transcript to
// docs/demos/agent-mcp-e2e-trace.md.
func TestM4DockerAgentSelfHealingMCPLoop(t *testing.T) {
	if os.Getenv("TEST_DOCKER_RUNTIME") != "1" || os.Getenv("TEST_MINIO_ENDPOINT") == "" {
		t.Skip("TEST_DOCKER_RUNTIME=1 and TEST_MINIO_ENDPOINT are required for live M4 Agent MCP loop")
	}
	rtName := os.Getenv("TEST_DOCKER_OCI_RUNTIME")
	if rtName == "" {
		rtName = "runc"
	}
	rt, err := docker.New(docker.Config{RuntimeName: rtName})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := rt.Ping(ctx); err != nil {
		t.Fatalf("docker ping: %v", err)
	}

	ak := os.Getenv("TEST_MINIO_ACCESS_KEY")
	if ak == "" {
		ak = "minioadmin"
	}
	sk := os.Getenv("TEST_MINIO_SECRET_KEY")
	if sk == "" {
		sk = "minioadmin"
	}
	minioStore, err := objectstore.NewMinIO(objectstore.MinIOConfig{
		Endpoint:  os.Getenv("TEST_MINIO_ENDPOINT"),
		AccessKey: ak,
		SecretKey: sk,
		Bucket:    "agent-sandbox-m4-demo",
		UseSSL:    false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := minioStore.EnsureBucket(ctx); err != nil {
		t.Fatalf("EnsureBucket: %v", err)
	}

	baseURL, httpClient, nodeSrv, nodeID := startSnapshotStack(t, rt, minioStore, domain.TemplatePython3, 2)
	agent := connectMCPClient(t, baseURL, "key-a")

	var trace bytes.Buffer
	logStep := func(step, title string, detail any) {
		raw, _ := json.MarshalIndent(detail, "", "  ")
		fmt.Fprintf(&trace, "## %s — %s\n\n- Timestamp (UTC): `%s`\n\n```json\n%s\n```\n\n",
			step, title, time.Now().UTC().Format(time.RFC3339Nano), string(raw))
	}

	fmt.Fprintf(&trace, "# Agent Sandbox M4 End-to-End MCP Self-Healing Trace\n\n")
	fmt.Fprintf(&trace, "- **Transport**: Native MCP Streamable HTTP (`/mcp`, `github.com/modelcontextprotocol/go-sdk`)\n")
	fmt.Fprintf(&trace, "- **Container Runtime**: Docker (`%s`, `python:3.12-alpine`, ReadOnlyRootfs + NonRoot `65532:65532` + `NetworkMode=none`)\n", rtName)
	fmt.Fprintf(&trace, "- **Snapshot Backend**: Live MinIO (`tar.zst` streaming)\n")
	fmt.Fprintf(&trace, "- **Linux gVisor (`runsc`) Production Gate**: `PENDING_LINUX_HOST` (this trace was recorded on local macOS Docker Desktop `runc`)\n\n---\n\n")

	// Step 1: Discover MCP tools.
	toolsRes, err := agent.ListTools(ctx, nil)
	if err != nil || len(toolsRes.Tools) != 5 {
		t.Fatalf("ListTools = %+v, err=%v", toolsRes, err)
	}
	toolNames := make([]string, 0, len(toolsRes.Tools))
	for _, tl := range toolsRes.Tools {
		toolNames = append(toolNames, tl.Name)
	}
	logStep("Step 1", "MCP `tools/list` Discovery", map[string]any{"tools": toolNames})

	// Step 2: Create python3 sandbox via MCP (Warm Pool hit).
	createRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_create",
		Arguments: map[string]any{
			"template":        "python3",
			"idempotency_key": "demo-agent-loop-001",
		},
	})
	if err != nil || createRes.IsError {
		t.Fatalf("sandbox_create = %+v, err=%v", createRes, err)
	}
	created := decodeStructured[mcpserver.CreateOutput](t, createRes)
	if created.Source != "warm_pool" {
		t.Fatalf("expected warm_pool hit, got %+v", created)
	}
	logStep("Step 2", "MCP `sandbox_create` (Warm Pool Hit)", created)

	// Step 3: Upload input CSV data containing a zero-unit edge row and inspect via read-only tool.
	csvData := "sku,revenue,units\nA-100,1200.0,10\nB-200,450.0,0\nC-300,900.0,15\n"
	wDataRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_write_file",
		Arguments: map[string]any{
			"session_id":   created.SessionID,
			"path":         "data/sales.csv",
			"content_utf8": csvData,
		},
	})
	if err != nil || wDataRes.IsError {
		t.Fatalf("write sales.csv = %+v, err=%v", wDataRes, err)
	}
	wData := decodeStructured[mcpserver.WriteFileOutput](t, wDataRes)

	rDataRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name:      "sandbox_read_file",
		Arguments: map[string]any{"session_id": created.SessionID, "path": "data/sales.csv"},
	})
	if err != nil || rDataRes.IsError {
		t.Fatalf("read sales.csv = %+v, err=%v", rDataRes, err)
	}
	logStep("Step 3", "MCP `sandbox_write_file` + `sandbox_read_file` (Input Dataset)", wData)

	// Step 4: Write buggy v1 Python analysis script & run -> triggers ZeroDivisionError!
	buggyScript := `import csv, json
rows = list(csv.DictReader(open("data/sales.csv")))
metrics = [{"sku": r["sku"], "unit_price": float(r["revenue"]) / int(r["units"])} for r in rows]
print(json.dumps(metrics))
`
	if _, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_write_file",
		Arguments: map[string]any{
			"session_id":   created.SessionID,
			"path":         "scripts/analyze.py",
			"content_utf8": buggyScript,
		},
	}); err != nil {
		t.Fatal(err)
	}

	bugExecRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_exec",
		Arguments: map[string]any{
			"session_id": created.SessionID,
			"command":    []string{"python3", "scripts/analyze.py"},
		},
	})
	if err != nil || bugExecRes.IsError {
		t.Fatalf("buggy exec transport error = %+v, %v", bugExecRes, err)
	}
	bugExec := decodeStructured[mcpserver.ExecOutput](t, bugExecRes)
	if bugExec.ExitCode == 0 || !strings.Contains(bugExec.Stderr, "ZeroDivisionError") {
		t.Fatalf("expected ZeroDivisionError exit!=0, got %+v", bugExec)
	}
	logStep("Step 4", "MCP `sandbox_exec` (Initial Run Fails with `ZeroDivisionError`)", bugExec)

	// Step 5: Agent inspects ZeroDivisionError in stderr, fixes analyze.py, re-runs & writes output/report.json.
	fixedScript := `import csv, json, os
os.makedirs("output", exist_ok=True)
rows = list(csv.DictReader(open("data/sales.csv")))
metrics = []
skipped = []
for r in rows:
    units = int(r["units"])
    rev = float(r["revenue"])
    if units == 0:
        skipped.append(r["sku"])
        continue
    metrics.append({"sku": r["sku"], "unit_price": round(rev / units, 2)})
report = {"processed": len(metrics), "skipped_zero_units": skipped, "items": metrics}
with open("output/report.json", "w") as f:
    json.dump(report, f, indent=2, sort_keys=True)
print(json.dumps(report, sort_keys=True))
`
	if _, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_write_file",
		Arguments: map[string]any{
			"session_id":   created.SessionID,
			"path":         "scripts/analyze.py",
			"content_utf8": fixedScript,
		},
	}); err != nil {
		t.Fatal(err)
	}

	fixedExecRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_exec",
		Arguments: map[string]any{
			"session_id": created.SessionID,
			"command":    []string{"python3", "scripts/analyze.py"},
		},
	})
	if err != nil || fixedExecRes.IsError {
		t.Fatalf("fixed exec = %+v, err=%v", fixedExecRes, err)
	}
	fixedExec := decodeStructured[mcpserver.ExecOutput](t, fixedExecRes)
	if fixedExec.ExitCode != 0 || !strings.Contains(fixedExec.Stdout, `"skipped_zero_units": ["B-200"]`) {
		t.Fatalf("expected self-healed exit 0 report, got %+v", fixedExec)
	}
	logStep("Step 5", "MCP `sandbox_write_file` + `sandbox_exec` (Agent Self-Heals & Generates Artifact)", fixedExec)

	// Capture pre-pause artifact SHA-256 via MCP sandbox_read_file.
	preReadRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name:      "sandbox_read_file",
		Arguments: map[string]any{"session_id": created.SessionID, "path": "output/report.json"},
	})
	if err != nil || preReadRes.IsError {
		t.Fatalf("pre-pause read = %+v, err=%v", preReadRes, err)
	}
	preRead := decodeStructured[mcpserver.ReadFileOutput](t, preReadRes)

	// Step 6: Pause session -> stream tar.zst to MinIO & release container.
	pauseHTTP := doReq(t, httpClient, http.MethodPost, baseURL+"/v1/sessions/"+created.SessionID+"/pause", "key-a", nil, nil)
	var paused map[string]any
	_ = json.NewDecoder(pauseHTTP.Body).Decode(&paused)
	pauseHTTP.Body.Close()
	if pauseHTTP.StatusCode != http.StatusOK || paused["state"] != "PAUSED" || nodeSrv.ActiveCount() != 0 {
		t.Fatalf("Pause failed: status=%d body=%+v active=%d", pauseHTTP.StatusCode, paused, nodeSrv.ActiveCount())
	}
	paused["node_active_sessions_after_pause"] = nodeSrv.ActiveCount()
	logStep("Step 6", "HTTP `POST /v1/sessions/{id}/pause` (Snapshot to MinIO, Container Released)", paused)

	// Step 7: Resume session -> claim fresh Warm Pool container & restore workspace from MinIO.
	resumeHTTP := doReq(t, httpClient, http.MethodPost, baseURL+"/v1/sessions/"+created.SessionID+"/resume", "key-a", nil, nil)
	var resumed map[string]any
	_ = json.NewDecoder(resumeHTTP.Body).Decode(&resumed)
	resumeHTTP.Body.Close()
	if resumeHTTP.StatusCode != http.StatusOK || resumed["state"] != "ACTIVE" {
		t.Fatalf("Resume failed: status=%d body=%+v", resumeHTTP.StatusCode, resumed)
	}
	logStep("Step 7", "HTTP `POST /v1/sessions/{id}/resume` (Restored into Fresh Warm Container)", resumed)

	// Step 8: Post-resume verification via MCP sandbox_exec & sandbox_read_file (exact SHA-256 match!).
	postReadRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name:      "sandbox_read_file",
		Arguments: map[string]any{"session_id": created.SessionID, "path": "output/report.json"},
	})
	if err != nil || postReadRes.IsError {
		t.Fatalf("post-resume read = %+v, err=%v", postReadRes, err)
	}
	postRead := decodeStructured[mcpserver.ReadFileOutput](t, postReadRes)
	if postRead.SHA256 != preRead.SHA256 || postRead.ContentUTF8 != preRead.ContentUTF8 {
		t.Fatalf("artifact SHA mismatch after Resume: pre=%s post=%s", preRead.SHA256, postRead.SHA256)
	}
	logStep("Step 8", "MCP `sandbox_read_file` Post-Resume Verification (Exact SHA-256 Match)", map[string]any{
		"path":            postRead.Path,
		"size_bytes":      postRead.SizeBytes,
		"pre_pause_sha":   preRead.SHA256,
		"post_resume_sha": postRead.SHA256,
		"sha256_match":    postRead.SHA256 == preRead.SHA256,
		"content_utf8":    postRead.ContentUTF8,
	})

	// Step 9: Destroy session via MCP.
	destroyRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name:      "sandbox_destroy",
		Arguments: map[string]any{"session_id": created.SessionID},
	})
	if err != nil || destroyRes.IsError {
		t.Fatalf("sandbox_destroy = %+v, err=%v", destroyRes, err)
	}
	destroyed := decodeStructured[mcpserver.DestroyOutput](t, destroyRes)
	logStep("Step 9", "MCP `sandbox_destroy` (Cleanup Complete)", destroyed)

	if os.Getenv("ARCHIVE_DEMO_TRACE") == "1" {
		outPath := filepath.Join("..", "..", "docs", "demos", "agent-mcp-e2e-trace.md")
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			t.Fatalf("mkdir docs/demos: %v", err)
		}
		if err := os.WriteFile(outPath, trace.Bytes(), 0o644); err != nil {
			t.Fatalf("write demo trace: %v", err)
		}
		t.Logf("archived real Agent MCP trace to %s (%d bytes)", outPath, trace.Len())
	}

	// Verify node active count is 0 (only WarmPool idle containers exist until Cleanup destroys them).
	if nodeSrv.ActiveCount() != 0 {
		t.Fatalf("expected 0 active sessions after destroy, got %d", nodeSrv.ActiveCount())
	}
	_ = runtime.LabelNodeID
	_ = nodeID
}
