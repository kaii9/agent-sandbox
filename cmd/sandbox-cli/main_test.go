package main

import (
	"bytes"
	"context"
	"encoding/json"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCLIZeroThirdPartyDependencies enforces the M4 invariant that cmd/sandbox-cli
// imports exclusively Go standard library packages (CGO_ENABLED=0 standalone binary).
func TestCLIZeroThirdPartyDependencies(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	for _, imp := range file.Imports {
		pkgPath := strings.Trim(imp.Path.Value, `"`)
		if strings.Contains(pkgPath, ".") {
			t.Errorf("cmd/sandbox-cli must have zero third-party imports, found %q", pkgPath)
		}
	}
}

func TestCLISubcommandsCreateExecSSECPPauseResumeDestroyBench(t *testing.T) {
	t.Parallel()

	storedFiles := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cli-key" {
			http.Error(w, `{"error_code":"UNAUTHORIZED"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sessions":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id": "sess-cli-1",
				"state":      "ACTIVE",
				"source":     "warm_pool",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sessions/sess-cli-1/exec":
			if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "event: start\nid: 1\ndata: {\"exec_id\":\"e1\",\"pid\":10}\n\n")
				_, _ = io.WriteString(w, "event: stdout\nid: 2\ndata: {\"data\":\"hello sse\\n\"}\n\n")
				_, _ = io.WriteString(w, "event: stderr\nid: 3\ndata: {\"data\":\"warn sse\\n\"}\n\n")
				_, _ = io.WriteString(w, "event: exit\nid: 4\ndata: {\"exit_code\":0}\n\n")
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"exit_code": 0, "stdout": "bench-ok\n"})
			}
		case r.Method == http.MethodPut && r.URL.Path == "/v1/sessions/sess-cli-1/files":
			data, _ := io.ReadAll(r.Body)
			storedFiles[r.URL.Query().Get("path")] = data
			_ = json.NewEncoder(w).Encode(map[string]any{"path": r.URL.Query().Get("path"), "size_bytes": len(data)})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sessions/sess-cli-1/files":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(storedFiles[r.URL.Query().Get("path")])
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sessions/sess-cli-1/pause":
			_ = json.NewEncoder(w).Encode(map[string]any{"session_id": "sess-cli-1", "state": "PAUSED"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sessions/sess-cli-1/resume":
			_ = json.NewEncoder(w).Encode(map[string]any{"session_id": "sess-cli-1", "state": "ACTIVE"})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/sessions/sess-cli-1":
			_ = json.NewEncoder(w).Encode(map[string]any{"session_id": "sess-cli-1", "state": "DESTROYED"})
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app := &cliApp{
			endpoint: srv.URL,
			apiKey:   "cli-key",
			client:   srv.Client(),
			stdout:   &out,
			stderr:   &errBuf,
		}
		code := app.run(context.Background(), args)
		return code, out.String(), errBuf.String()
	}

	// create
	code, out, errOut := runCLI("create", "--template", "python3", "--idempotency-key", "k1")
	if code != 0 || !strings.Contains(out, "sess-cli-1") {
		t.Fatalf("create code=%d out=%q err=%q", code, out, errOut)
	}

	// exec (live SSE)
	code, out, errOut = runCLI("exec", "sess-cli-1", "--", "echo", "hello")
	if code != 0 || out != "hello sse\n" || errOut != "warn sse\n" {
		t.Fatalf("exec code=%d out=%q err=%q", code, out, errOut)
	}

	// cp upload + download
	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "in.txt")
	dstPath := filepath.Join(tmpDir, "out.txt")
	if err := os.WriteFile(srcPath, []byte("cli-file-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut = runCLI("cp", srcPath, "sess-cli-1:data/in.txt"); code != 0 {
		t.Fatalf("cp upload code=%d err=%q", code, errOut)
	}
	if code, _, errOut = runCLI("cp", "sess-cli-1:data/in.txt", dstPath); code != 0 {
		t.Fatalf("cp download code=%d err=%q", code, errOut)
	}
	got, err := os.ReadFile(dstPath)
	if err != nil || string(got) != "cli-file-payload" {
		t.Fatalf("downloaded file = %q, %v", string(got), err)
	}

	// pause, resume, destroy, bench
	for _, cmd := range [][]string{
		{"pause", "sess-cli-1"},
		{"resume", "sess-cli-1"},
		{"destroy", "sess-cli-1"},
		{"bench", "--requests", "4", "--concurrency", "2"},
	} {
		if code, out, errOut := runCLI(cmd...); code != 0 {
			t.Fatalf("%v failed: code=%d out=%q err=%q", cmd, code, out, errOut)
		}
	}
}
