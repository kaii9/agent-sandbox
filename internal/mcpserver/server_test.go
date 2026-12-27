package mcpserver_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/mcpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type ctxTenantKey struct{}

type stubBackend struct {
	lastTenant string
	files      map[string][]byte
}

func (b *stubBackend) CreateSessionForTenant(_ context.Context, tenantID string, in mcpserver.CreateInput) (mcpserver.CreateOutput, error) {
	b.lastTenant = tenantID
	if !domain.IsValidTemplate(domain.Template(in.Template)) {
		return mcpserver.CreateOutput{}, domain.NewError(domain.ErrInvalidArgument, "unsupported template")
	}
	return mcpserver.CreateOutput{SessionID: "sess-mcp-1", State: "ACTIVE", Source: "warm_pool", ColdStartMS: 9}, nil
}

func (b *stubBackend) ExecForTenant(_ context.Context, tenantID string, in mcpserver.ExecInput) (mcpserver.ExecOutput, error) {
	b.lastTenant = tenantID
	return mcpserver.ExecOutput{ExecID: "exec-1", ExitCode: 0, Stdout: "hello mcp\n", Status: "EXITED", DurationMS: 4}, nil
}

func (b *stubBackend) WriteFileForTenant(ctx context.Context, tenantID string, path string, data []byte) (mcpserver.WriteFileOutput, error) {
	b.lastTenant = tenantID
	if strings.Contains(path, "..") {
		return mcpserver.WriteFileOutput{}, domain.NewError(domain.ErrPathTraversal, "traversal rejected")
	}
	if b.files == nil {
		b.files = map[string][]byte{}
	}
	b.files[mcpserver.WriteSessionIDFromContext(ctx)+":"+path] = append([]byte(nil), data...)
	sum := sha256.Sum256(data)
	return mcpserver.WriteFileOutput{Path: path, SizeBytes: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}, nil
}

func (b *stubBackend) ReadFileForTenant(_ context.Context, tenantID, sessionID, path string, _ int64) ([]byte, string, error) {
	b.lastTenant = tenantID
	data, ok := b.files[sessionID+":"+path]
	if !ok {
		return nil, "", domain.NewError(domain.ErrInvalidArgument, "not found")
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

func (b *stubBackend) DestroySessionForTenant(_ context.Context, tenantID, sessionID string) (mcpserver.DestroyOutput, error) {
	b.lastTenant = tenantID
	return mcpserver.DestroyOutput{SessionID: sessionID, State: "DESTROYED", Destroyed: true}, nil
}

type bearerRoundTripper struct {
	token string
	base  http.RoundTripper
}

func (b bearerRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	cloned := r.Clone(r.Context())
	if b.token != "" {
		cloned.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.base.RoundTrip(cloned)
}

func TestStreamableHTTPMCPFiveTypedToolsAuthAndStructuredErrors(t *testing.T) {
	t.Parallel()

	backend := &stubBackend{}
	mcpHandler := mcpserver.NewStreamableHTTPHandler(backend, func(ctx context.Context) (string, bool) {
		v, ok := ctx.Value(ctxTenantKey{}).(string)
		return v, ok
	})

	authed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer key-tenant-mcp" {
			http.Error(w, `{"error_code":"UNAUTHORIZED"}`, http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), ctxTenantKey{}, "tenant-mcp")
		mcpHandler.ServeHTTP(w, r.WithContext(ctx))
	})
	srv := httptest.NewServer(authed)
	defer srv.Close()

	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: srv.URL,
		HTTPClient: &http.Client{
			Transport: bearerRoundTripper{token: "key-tenant-mcp", base: http.DefaultTransport},
		},
	}, nil)
	if err != nil {
		t.Fatalf("MCP client connect: %v", err)
	}
	defer session.Close()

	// 1. ListTools must expose exactly the 5 spec tools, with sandbox_read_file marked readOnlyHint=true.
	toolsRes, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(toolsRes.Tools) != 5 {
		t.Fatalf("got %d tools, want 5", len(toolsRes.Tools))
	}
	byName := map[string]*mcp.Tool{}
	for _, tool := range toolsRes.Tools {
		byName[tool.Name] = tool
	}
	for _, want := range []string{"sandbox_create", "sandbox_exec", "sandbox_write_file", "sandbox_read_file", "sandbox_destroy"} {
		if byName[want] == nil {
			t.Fatalf("missing required MCP tool %q", want)
		}
	}
	if byName["sandbox_read_file"].Annotations == nil || !byName["sandbox_read_file"].Annotations.ReadOnlyHint {
		t.Fatalf("sandbox_read_file must set readOnlyHint=true, got %+v", byName["sandbox_read_file"].Annotations)
	}

	// 2. Call sandbox_create -> inherits server-verified tenant-mcp.
	createRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "sandbox_create",
		Arguments: map[string]any{"template": "python3", "idempotency_key": "mcp-idem-1"},
	})
	if err != nil || createRes.IsError || backend.lastTenant != "tenant-mcp" {
		t.Fatalf("sandbox_create = %+v, err=%v, tenant=%q", createRes, err, backend.lastTenant)
	}

	// 3. Call sandbox_write_file (base64) + sandbox_read_file round-trip.
	writeRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_write_file",
		Arguments: map[string]any{
			"session_id":     "sess-mcp-1",
			"path":           "hello.txt",
			"content_base64": base64.StdEncoding.EncodeToString([]byte("hi from mcp")),
		},
	})
	if err != nil || writeRes.IsError {
		t.Fatalf("sandbox_write_file = %+v, err=%v", writeRes, err)
	}

	readRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "sandbox_read_file",
		Arguments: map[string]any{"session_id": "sess-mcp-1", "path": "hello.txt"},
	})
	if err != nil || readRes.IsError {
		t.Fatalf("sandbox_read_file = %+v, err=%v", readRes, err)
	}
	var readOut mcpserver.ReadFileOutput
	rawStructured, _ := json.Marshal(readRes.StructuredContent)
	_ = json.Unmarshal(rawStructured, &readOut)
	if readOut.ContentUTF8 != "hi from mcp" || readOut.SizeBytes != 11 {
		t.Fatalf("sandbox_read_file structured output = %+v", readOut)
	}

	// 4. Structured error code propagated cleanly on tool error (PATH_TRAVERSAL).
	badRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "sandbox_write_file",
		Arguments: map[string]any{
			"session_id":   "sess-mcp-1",
			"path":         "../../etc/passwd",
			"content_utf8": "bad",
		},
	})
	if err != nil || !badRes.IsError {
		t.Fatalf("expected IsError=true tool error, got res=%+v err=%v", badRes, err)
	}
	txt := badRes.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(txt, string(domain.ErrPathTraversal)) {
		t.Fatalf("expected PATH_TRAVERSAL in tool error, got %q", txt)
	}

	// 5. Call sandbox_exec and sandbox_destroy.
	execRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "sandbox_exec",
		Arguments: map[string]any{"session_id": "sess-mcp-1", "command": []string{"echo", "hello"}},
	})
	if err != nil || execRes.IsError {
		t.Fatalf("sandbox_exec = %+v, err=%v", execRes, err)
	}
	destroyRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "sandbox_destroy",
		Arguments: map[string]any{"session_id": "sess-mcp-1"},
	})
	if err != nil || destroyRes.IsError {
		t.Fatalf("sandbox_destroy = %+v, err=%v", destroyRes, err)
	}
}
