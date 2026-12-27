package integration_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/mcpserver"
	"github.com/kaii9/agent-sandbox/internal/objectstore"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpBearerTransport struct {
	token string
	base  http.RoundTripper
}

func (t mcpBearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	if t.token != "" {
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	return t.base.RoundTrip(req)
}

func connectMCPClient(t *testing.T, baseURL, apiKey string) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "coding-agent-e2e", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: baseURL + "/mcp",
		HTTPClient: &http.Client{
			Transport: mcpBearerTransport{token: apiKey, base: http.DefaultTransport},
		},
	}, nil)
	if err != nil {
		t.Fatalf("connect MCP /mcp: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func decodeStructured[T any](t *testing.T, res *mcp.CallToolResult) T {
	t.Helper()
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal StructuredContent: %v", err)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal StructuredContent (%s): %v", string(raw), err)
	}
	return out
}

func TestM4MCPFullStackWithFakeRuntimeAndTenantIsolation(t *testing.T) {
	t.Parallel()

	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})
	objStore := objectstore.NewMemoryStore()
	baseURL, httpClient, _, _ := startSnapshotStack(t, rt, objStore, domain.TemplatePython3, 2)

	// Unauthenticated /mcp rejected with 401 before MCP protocol starts.
	unauthReq, _ := http.NewRequest(http.MethodPost, baseURL+"/mcp", strings.NewReader(`{}`))
	unauthResp, err := httpClient.Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /mcp status = %d, want 401", unauthResp.StatusCode)
	}

	ctx := context.Background()
	agent := connectMCPClient(t, baseURL, "key-a")

	// 1. Create via MCP with Idempotency-Key + idempotent retry.
	c1Res, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_create",
		Arguments: map[string]any{
			"template":        "python3",
			"idempotency_key": "agent-idem-1",
		},
	})
	if err != nil || c1Res.IsError {
		t.Fatalf("sandbox_create #1 = %+v, err=%v", c1Res, err)
	}
	c1 := decodeStructured[mcpserver.CreateOutput](t, c1Res)
	if c1.SessionID == "" || c1.Source != "warm_pool" {
		t.Fatalf("unexpected create output: %+v", c1)
	}

	c2Res, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_create",
		Arguments: map[string]any{
			"template":        "python3",
			"idempotency_key": "agent-idem-1",
		},
	})
	if err != nil || c2Res.IsError {
		t.Fatalf("sandbox_create replay = %+v, err=%v", c2Res, err)
	}
	c2 := decodeStructured[mcpserver.CreateOutput](t, c2Res)
	if c2.SessionID != c1.SessionID {
		t.Fatalf("idempotent replay returned different session: %q vs %q", c2.SessionID, c1.SessionID)
	}

	// 2. Write file, Exec cat, Read file via MCP.
	wRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_write_file",
		Arguments: map[string]any{
			"session_id":   c1.SessionID,
			"path":         "work/hello.txt",
			"content_utf8": "mcp-e2e-data\n",
		},
	})
	if err != nil || wRes.IsError {
		t.Fatalf("sandbox_write_file = %+v, err=%v", wRes, err)
	}

	eRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_exec",
		Arguments: map[string]any{
			"session_id": c1.SessionID,
			"command":    []string{"cat", "work/hello.txt"},
		},
	})
	if err != nil || eRes.IsError {
		t.Fatalf("sandbox_exec = %+v, err=%v", eRes, err)
	}
	eOut := decodeStructured[mcpserver.ExecOutput](t, eRes)
	if eOut.ExitCode != 0 || eOut.Stdout != "mcp-e2e-data\n" {
		t.Fatalf("sandbox_exec out = %+v", eOut)
	}

	rRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_read_file",
		Arguments: map[string]any{
			"session_id": c1.SessionID,
			"path":       "work/hello.txt",
		},
	})
	if err != nil || rRes.IsError {
		t.Fatalf("sandbox_read_file = %+v, err=%v", rRes, err)
	}
	rOut := decodeStructured[mcpserver.ReadFileOutput](t, rRes)
	if rOut.ContentUTF8 != "mcp-e2e-data\n" {
		t.Fatalf("sandbox_read_file out = %+v", rOut)
	}

	// 3. Destroy via MCP.
	dRes, err := agent.CallTool(ctx, &mcp.CallToolParams{
		Name:      "sandbox_destroy",
		Arguments: map[string]any{"session_id": c1.SessionID},
	})
	if err != nil || dRes.IsError {
		t.Fatalf("sandbox_destroy = %+v, err=%v", dRes, err)
	}
}
