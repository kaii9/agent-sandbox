package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"unicode/utf8"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TenantExtractor extracts the server-authenticated tenant_id from request context.
type TenantExtractor func(ctx context.Context) (string, bool)

// Backend is implemented by the Control Plane core so MCP tools share the exact
// same rate-limiting, quotas, scheduling, fencing, and workspace guards as HTTP.
type Backend interface {
	CreateSessionForTenant(ctx context.Context, tenantID string, in CreateInput) (CreateOutput, error)
	ExecForTenant(ctx context.Context, tenantID string, in ExecInput) (ExecOutput, error)
	WriteFileForTenant(ctx context.Context, tenantID string, path string, data []byte) (WriteFileOutput, error)
	ReadFileForTenant(ctx context.Context, tenantID string, sessionID, path string, maxBytes int64) ([]byte, string, error)
	DestroySessionForTenant(ctx context.Context, tenantID string, sessionID string) (DestroyOutput, error)
}

// CreateInput defines typed arguments for the sandbox_create MCP tool.
type CreateInput struct {
	Template       string   `json:"template" jsonschema:"Sandbox runtime template: python3, node22, go1.25, or bash-alpine"`
	TTLSec         int      `json:"ttl_sec,omitempty" jsonschema:"Maximum session TTL in seconds (default 3600)"`
	AllowDomains   []string `json:"allow_domains,omitempty" jsonschema:"Optional outbound egress domain allowlist; omit for deny_all"`
	IdempotencyKey string   `json:"idempotency_key,omitempty" jsonschema:"Optional idempotency key for safe retries"`
}

// CreateOutput defines the structured result of sandbox_create.
type CreateOutput struct {
	SessionID   string `json:"session_id"`
	State       string `json:"state"`
	Source      string `json:"source,omitempty"`
	ColdStartMS int64  `json:"cold_start_ms"`
	ExpiresAt   string `json:"expires_at,omitempty"`
}

// ExecInput defines typed arguments for the sandbox_exec MCP tool.
type ExecInput struct {
	SessionID      string   `json:"session_id" jsonschema:"Active sandbox session ID"`
	Command        []string `json:"command" jsonschema:"Command and arguments to execute inside /workspace (e.g. [\"python3\", \"main.py\"])"`
	Cwd            string   `json:"cwd,omitempty" jsonschema:"Working directory inside container (default /workspace)"`
	TimeoutSec     int      `json:"timeout_sec,omitempty" jsonschema:"Execution timeout in seconds (default 60)"`
	MaxOutputBytes int64    `json:"max_output_bytes,omitempty" jsonschema:"Maximum combined stdout+stderr bytes before truncation"`
}

// ExecOutput defines the structured result of sandbox_exec.
type ExecOutput struct {
	ExecID     string `json:"exec_id"`
	ExitCode   int32  `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	DurationMS int64  `json:"duration_ms"`
	Status     string `json:"status"`
	ErrorCode  string `json:"error_code,omitempty"`
}

// WriteFileInput defines typed arguments for the sandbox_write_file MCP tool.
type WriteFileInput struct {
	SessionID     string `json:"session_id" jsonschema:"Active sandbox session ID"`
	Path          string `json:"path" jsonschema:"Relative file path under /workspace (path traversal rejected)"`
	ContentUTF8   string `json:"content_utf8,omitempty" jsonschema:"UTF-8 text file contents (mutually exclusive with content_base64)"`
	ContentBase64 string `json:"content_base64,omitempty" jsonschema:"Base64-encoded binary file contents (mutually exclusive with content_utf8)"`
}

// WriteFileOutput defines the structured result of sandbox_write_file.
type WriteFileOutput struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// ReadFileInput defines typed arguments for the read-only sandbox_read_file MCP tool.
type ReadFileInput struct {
	SessionID string `json:"session_id" jsonschema:"Active sandbox session ID"`
	Path      string `json:"path" jsonschema:"Relative file path under /workspace"`
	MaxBytes  int64  `json:"max_bytes,omitempty" jsonschema:"Maximum bytes to read (capped at 10 MiB)"`
}

// ReadFileOutput defines the structured result of sandbox_read_file.
type ReadFileOutput struct {
	Path          string `json:"path"`
	ContentUTF8   string `json:"content_utf8,omitempty"`
	ContentBase64 string `json:"content_base64"`
	SizeBytes     int64  `json:"size_bytes"`
	SHA256        string `json:"sha256"`
}

// DestroyInput defines typed arguments for the sandbox_destroy MCP tool.
type DestroyInput struct {
	SessionID string `json:"session_id" jsonschema:"Sandbox session ID to destroy (idempotent)"`
}

// DestroyOutput defines the structured result of sandbox_destroy.
type DestroyOutput struct {
	SessionID string `json:"session_id"`
	State     string `json:"state"`
	Destroyed bool   `json:"destroyed"`
}

// NewMCPServer builds an official MCP *mcp.Server exposing the 5 typed sandbox tools.
func NewMCPServer(backend Backend, extractTenant TenantExtractor) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "agent-sandbox",
		Version: "1.1.0",
	}, nil)

	boolPtr := func(v bool) *bool { return &v }

	// 1. sandbox_create
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "sandbox_create",
		Description: "Create an isolated stateful code sandbox session (prefers Warm Pool slots for fast startup).",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Create Sandbox Session",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(false),
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in CreateInput) (*mcp.CallToolResult, CreateOutput, error) {
		tenantID, err := requireTenant(ctx, extractTenant)
		if err != nil {
			return nil, CreateOutput{}, formatToolError(err)
		}
		out, err := backend.CreateSessionForTenant(ctx, tenantID, in)
		if err != nil {
			return nil, CreateOutput{}, formatToolError(err)
		}
		return nil, out, nil
	})

	// 2. sandbox_exec
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "sandbox_exec",
		Description: "Execute a command inside an active sandbox session's /workspace with timeout and bounded output capture.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Execute Command in Sandbox",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(true),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(true),
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ExecInput) (*mcp.CallToolResult, ExecOutput, error) {
		tenantID, err := requireTenant(ctx, extractTenant)
		if err != nil {
			return nil, ExecOutput{}, formatToolError(err)
		}
		out, err := backend.ExecForTenant(ctx, tenantID, in)
		if err != nil {
			return nil, ExecOutput{}, formatToolError(err)
		}
		return nil, out, nil
	})

	// 3. sandbox_write_file
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "sandbox_write_file",
		Description: "Write a UTF-8 or base64-encoded file into /workspace of an active sandbox session.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Write Sandbox Workspace File",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(true),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in WriteFileInput) (*mcp.CallToolResult, WriteFileOutput, error) {
		tenantID, err := requireTenant(ctx, extractTenant)
		if err != nil {
			return nil, WriteFileOutput{}, formatToolError(err)
		}
		if in.SessionID == "" {
			return nil, WriteFileOutput{}, formatToolError(domain.NewError(domain.ErrInvalidArgument, "session_id is required"))
		}
		if in.ContentUTF8 != "" && in.ContentBase64 != "" {
			return nil, WriteFileOutput{}, formatToolError(domain.NewError(domain.ErrInvalidArgument, "specify only one of content_utf8 or content_base64"))
		}
		var data []byte
		if in.ContentBase64 != "" {
			decoded, decErr := base64.StdEncoding.DecodeString(in.ContentBase64)
			if decErr != nil {
				return nil, WriteFileOutput{}, formatToolError(domain.WrapError(domain.ErrInvalidArgument, "invalid base64 content", decErr))
			}
			data = decoded
		} else {
			data = []byte(in.ContentUTF8)
		}
		// Pack session_id cleanly via WriteFileInput helper using context/method signature.
		out, err := backend.WriteFileForTenant(withSessionIDArg(ctx, in.SessionID), tenantID, in.Path, data)
		if err != nil {
			return nil, WriteFileOutput{}, formatToolError(err)
		}
		return nil, out, nil
	})

	// 4. sandbox_read_file (readOnlyHint: true)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "sandbox_read_file",
		Description: "Read a file from /workspace of an active sandbox session (read-only; blocks path traversal and symlink escapes).",
		Annotations: &mcp.ToolAnnotations{
			Title:          "Read Sandbox Workspace File",
			ReadOnlyHint:   true,
			IdempotentHint: true,
			OpenWorldHint:  boolPtr(false),
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ReadFileInput) (*mcp.CallToolResult, ReadFileOutput, error) {
		tenantID, err := requireTenant(ctx, extractTenant)
		if err != nil {
			return nil, ReadFileOutput{}, formatToolError(err)
		}
		raw, sha, err := backend.ReadFileForTenant(ctx, tenantID, in.SessionID, in.Path, in.MaxBytes)
		if err != nil {
			return nil, ReadFileOutput{}, formatToolError(err)
		}
		out := ReadFileOutput{
			Path:          in.Path,
			ContentBase64: base64.StdEncoding.EncodeToString(raw),
			SizeBytes:     int64(len(raw)),
			SHA256:        sha,
		}
		if utf8.Valid(raw) {
			out.ContentUTF8 = string(raw)
		}
		return nil, out, nil
	})

	// 5. sandbox_destroy
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "sandbox_destroy",
		Description: "Destroy a sandbox session and release its container and tenant quota (idempotent).",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Destroy Sandbox Session",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(true),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in DestroyInput) (*mcp.CallToolResult, DestroyOutput, error) {
		tenantID, err := requireTenant(ctx, extractTenant)
		if err != nil {
			return nil, DestroyOutput{}, formatToolError(err)
		}
		out, err := backend.DestroySessionForTenant(ctx, tenantID, in.SessionID)
		if err != nil {
			return nil, DestroyOutput{}, formatToolError(err)
		}
		return nil, out, nil
	})

	return srv
}

// NewStreamableHTTPHandler returns an http.Handler serving MCP Streamable HTTP on /mcp.
// Mount behind the Control Plane's Bearer authentication middleware so every MCP
// request inherits a verified tenant_id.
func NewStreamableHTTPHandler(backend Backend, extractTenant TenantExtractor) http.Handler {
	server := NewMCPServer(backend, extractTenant)
	return mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server {
		return server
	}, &mcp.StreamableHTTPOptions{
		Logger: slog.Default(),
	})
}

type writeSessionKey struct{}

func withSessionIDArg(ctx context.Context, sessionID string) context.Context {
	return context.WithValue(ctx, writeSessionKey{}, sessionID)
}

// WriteSessionIDFromContext retrieves the session_id passed to WriteFileForTenant.
func WriteSessionIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(writeSessionKey{}).(string)
	return id
}

func requireTenant(ctx context.Context, extract TenantExtractor) (string, error) {
	if extract == nil {
		return "", domain.NewError(domain.ErrUnauthorized, "tenant extractor not configured")
	}
	tenantID, ok := extract(ctx)
	if !ok || tenantID == "" {
		return "", domain.NewError(domain.ErrUnauthorized, "missing authenticated tenant_id")
	}
	return tenantID, nil
}

// formatToolError encodes unified structured error_code JSON into tool error text
// so Coding Agents can programmatically inspect error_code and self-correct.
func formatToolError(err error) error {
	if err == nil {
		return nil
	}
	code, ok := domain.CodeOf(err)
	if !ok {
		code = domain.ErrNodeUnavailable
	}
	payload, marshalErr := json.Marshal(map[string]string{
		"error_code": string(code),
		"message":    err.Error(),
	})
	if marshalErr != nil {
		return fmt.Errorf("%s: %w", code, err)
	}
	return errors.New(string(payload))
}
