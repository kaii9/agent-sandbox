package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/runtime"
)

func encodeDockerFrame(streamType byte, payload []byte) []byte {
	out := make([]byte, 8+len(payload))
	out[0] = streamType
	binary.BigEndian.PutUint32(out[4:8], uint32(len(payload)))
	copy(out[8:], payload)
	return out
}

func TestDockerCreateInjectsHardenedRunscSecuritySpec(t *testing.T) {
	t.Parallel()

	var captured createContainerRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1.45/containers/create"):
			if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
				t.Errorf("decode create body: %v", err)
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(createContainerResponse{ID: "ctr-runsc-123"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1.45/containers/ctr-runsc-123/start":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1.45/containers/ctr-runsc-123"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "unexpected route "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer server.Close()

	seccompPath := filepath.Join(t.TempDir(), "seccomp.json")
	if err := os.WriteFile(seccompPath, []byte("{\n  \"defaultAction\": \"SCMP_ACT_ERRNO\",\n  \"syscalls\": []\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rt, err := New(Config{
		Host:           server.URL,
		RuntimeName:    "runsc",
		SeccompProfile: seccompPath,
		HTTPClient:     server.Client(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if info := rt.Info(); info.DriverName != "docker" || info.OCIHandler != "runsc" || !info.KernelIsolation {
		t.Fatalf("unexpected Info(): %+v", info)
	}

	spec := runtime.DefaultSandboxSpec(domain.TemplatePython3, "linux-node-01")
	handle, err := rt.Create(context.Background(), spec)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if handle.Ref != "ctr-runsc-123" || handle.RuntimeName != "runsc" {
		t.Fatalf("handle = %+v", handle)
	}

	// Verify hardened Section 5.5 parameters in Docker Engine API payload.
	if captured.Image != "python:3.12-alpine" {
		t.Errorf("Image = %q, want python:3.12-alpine", captured.Image)
	}
	if captured.User != "65532:65532" {
		t.Errorf("User = %q, want 65532:65532", captured.User)
	}
	if captured.HostConfig.Runtime != "runsc" {
		t.Errorf("Runtime = %q, want runsc", captured.HostConfig.Runtime)
	}
	if !captured.HostConfig.ReadonlyRootfs {
		t.Error("ReadonlyRootfs must be true")
	}
	if len(captured.HostConfig.CapDrop) != 1 || captured.HostConfig.CapDrop[0] != "ALL" {
		t.Errorf("CapDrop = %v, want [ALL]", captured.HostConfig.CapDrop)
	}
	if captured.HostConfig.NetworkMode != "none" {
		t.Errorf("NetworkMode = %q, want none", captured.HostConfig.NetworkMode)
	}
	if captured.HostConfig.Memory != runtime.DefaultMemoryBytes || captured.HostConfig.MemorySwap != runtime.DefaultMemoryBytes {
		t.Errorf("Memory=%d MemorySwap=%d, want equal %d", captured.HostConfig.Memory, captured.HostConfig.MemorySwap, runtime.DefaultMemoryBytes)
	}
	if captured.HostConfig.NanoCpus != runtime.DefaultNanoCPUs {
		t.Errorf("NanoCpus = %d, want %d", captured.HostConfig.NanoCpus, runtime.DefaultNanoCPUs)
	}
	if captured.HostConfig.PidsLimit == nil || *captured.HostConfig.PidsLimit != runtime.DefaultPidsLimit {
		t.Errorf("PidsLimit = %v, want %d", captured.HostConfig.PidsLimit, runtime.DefaultPidsLimit)
	}
	if !strings.Contains(captured.HostConfig.Tmpfs["/tmp"], "noexec,nosuid") {
		t.Errorf("/tmp tmpfs = %q, want noexec,nosuid", captured.HostConfig.Tmpfs["/tmp"])
	}
	if !strings.Contains(captured.HostConfig.Tmpfs["/workspace"], "uid=65532,gid=65532") {
		t.Errorf("/workspace tmpfs = %q, want uid=65532,gid=65532", captured.HostConfig.Tmpfs["/workspace"])
	}
	if captured.Labels[runtime.LabelManagedBy] != runtime.ManagedByValue || captured.Labels[runtime.LabelNodeID] != "linux-node-01" {
		t.Errorf("Labels = %v", captured.Labels)
	}
	secOpts := strings.Join(captured.HostConfig.SecurityOpt, ",")
	if !strings.Contains(secOpts, "no-new-privileges:true") || !strings.Contains(secOpts, `seccomp={"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}`) {
		t.Errorf("SecurityOpt = %v (expected compacted inline JSON, not file path)", captured.HostConfig.SecurityOpt)
	}

	if err := rt.Start(context.Background(), handle.Ref); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := rt.Destroy(context.Background(), handle.Ref); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
}

func TestDockerDemuxStreamAndOOMDetection(t *testing.T) {
	t.Parallel()

	var stream bytes.Buffer
	stream.Write(encodeDockerFrame(1, []byte("hello ")))
	stream.Write(encodeDockerFrame(2, []byte("warn\n")))
	stream.Write(encodeDockerFrame(1, []byte("world-extra-data")))

	var gotOut, gotErr bytes.Buffer
	outN, errN, truncated, err := demuxDockerStream(&stream, 12, runtime.OutputSink{
		OnStdout: func(b []byte) error { gotOut.Write(b); return nil },
		OnStderr: func(b []byte) error { gotErr.Write(b); return nil },
	})
	if err != nil {
		t.Fatalf("demuxDockerStream: %v", err)
	}
	if !truncated || outN+errN != 12 || gotOut.String() != "hello w" || gotErr.String() != "warn\n" {
		t.Fatalf("out=%q(%d) err=%q(%d) truncated=%v", gotOut.String(), outN, gotErr.String(), errN, truncated)
	}

	// Verify Exec detects container OOMKilled on exit code 137.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1.45/containers/ctr-oom/exec":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(execCreateResponse{ID: "exec-oom"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1.45/exec/exec-oom/start":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(encodeDockerFrame(2, []byte("Killed\n")))
		case r.Method == http.MethodGet && r.URL.Path == "/v1.45/exec/exec-oom/json":
			_ = json.NewEncoder(w).Encode(execInspectResponse{Running: false, ExitCode: 137, Pid: 42})
		case r.Method == http.MethodGet && r.URL.Path == "/v1.45/containers/ctr-oom/json":
			var resp containerInspectResponse
			resp.State.OOMKilled = true
			resp.State.ExitCode = 137
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.Error(w, "unexpected "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer server.Close()

	rt, err := New(Config{Host: server.URL, RuntimeName: "runc", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	res, err := rt.Exec(context.Background(), "ctr-oom", runtime.ExecSpec{
		ExecID:  "e-oom",
		Command: []string{"python3", "-c", "x='a'*10**9"},
	}, runtime.OutputSink{})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.Status != domain.ExecStatusOOMKilled || res.ErrorCode != domain.ErrOOMKilled || res.ExitCode != 137 {
		t.Fatalf("OOM ExecResult = %+v, want OOM_KILLED/137", res)
	}
}

func TestDockerListManagedAndUnsupportedRuntimeRejected(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{RuntimeName: "invalid-runtime"}); err == nil {
		t.Fatal("expected error for invalid runtime name")
	}

	var gotFilters string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1.45/containers/json" {
			gotFilters = r.URL.Query().Get("filters")
			_ = json.NewEncoder(w).Encode([]listContainerItem{{
				ID: "ctr-orphan-1",
				Labels: map[string]string{
					runtime.LabelManagedBy: runtime.ManagedByValue,
					runtime.LabelNodeID:    "node-x",
					runtime.LabelTemplate:  "bash-alpine",
				},
				Created: 1700000000,
			}})
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer server.Close()

	rt, err := New(Config{Host: server.URL, RuntimeName: "runc", HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	handles, err := rt.ListManaged(context.Background(), map[string]string{runtime.LabelNodeID: "node-x"})
	if err != nil {
		t.Fatalf("ListManaged: %v", err)
	}
	if len(handles) != 1 || handles[0].Ref != "ctr-orphan-1" || handles[0].Template != domain.TemplateBashAlpine {
		t.Fatalf("handles = %+v", handles)
	}
	if !strings.Contains(gotFilters, "managed-by=agent-sandbox") || !strings.Contains(gotFilters, "node-id=node-x") {
		t.Fatalf("unexpected docker label filters: %s", gotFilters)
	}
}

func TestDockerRunscOOMAndPidsExhaustedDetection(t *testing.T) {
	t.Parallel()

	t.Run("runsc OOM with exit 128 and WaitPID EOF classifies as OOM_KILLED not PIDS_EXHAUSTED", func(t *testing.T) {
		t.Parallel()
		pids := int64(64)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1.45/containers/ctr-runsc-oom/exec":
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(execCreateResponse{ID: "exec-runsc-oom"})
			case r.Method == http.MethodPost && r.URL.Path == "/v1.45/exec/exec-runsc-oom/start":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(encodeDockerFrame(2, []byte("waiting on pid 3: urpc method \"containerManager.WaitPID\" failed: EOF\n")))
			case r.Method == http.MethodGet && r.URL.Path == "/v1.45/exec/exec-runsc-oom/json":
				_ = json.NewEncoder(w).Encode(execInspectResponse{Running: false, ExitCode: 128, Pid: 0})
			case r.Method == http.MethodGet && r.URL.Path == "/v1.45/containers/ctr-runsc-oom/json":
				var resp containerInspectResponse
				resp.State.Running = false
				resp.State.OOMKilled = true
				resp.State.ExitCode = 137
				resp.HostConfig.Runtime = "runsc"
				resp.HostConfig.ReadonlyRootfs = true
				resp.HostConfig.Memory = 64 * 1024 * 1024
				resp.HostConfig.PidsLimit = &pids
				_ = json.NewEncoder(w).Encode(resp)
			default:
				http.Error(w, "unexpected "+r.URL.Path, http.StatusNotFound)
			}
		}))
		defer server.Close()

		rt, err := New(Config{Host: server.URL, RuntimeName: "runsc", HTTPClient: server.Client()})
		if err != nil {
			t.Fatal(err)
		}
		sec, err := rt.InspectSecurity(context.Background(), "ctr-runsc-oom")
		if err != nil || !sec.ReadonlyRootfs || sec.PidsLimit != 64 || !sec.OOMKilled {
			t.Fatalf("InspectSecurity = %+v, err=%v", sec, err)
		}

		res, err := rt.Exec(context.Background(), "ctr-runsc-oom", runtime.ExecSpec{
			ExecID:  "rt02-runsc",
			Command: []string{"awk", "BEGIN{}"},
		}, runtime.OutputSink{})
		if err != nil {
			t.Fatalf("Exec: %v", err)
		}
		if res.Status != domain.ExecStatusOOMKilled || res.ErrorCode != domain.ErrOOMKilled || res.ExitCode != 128 {
			t.Fatalf("runsc OOM ExecResult = %+v, want OOM_KILLED/128", res)
		}
	})

	t.Run("runsc fork bomb exit 126 BusyBox sh Out of memory classifies as PIDS_EXHAUSTED", func(t *testing.T) {
		t.Parallel()
		pids := int64(32)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1.45/containers/ctr-runsc-pids1/exec":
				var req execCreateRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				w.WriteHeader(http.StatusCreated)
				if len(req.Cmd) > 0 && req.Cmd[0] == "cat" {
					_ = json.NewEncoder(w).Encode(execCreateResponse{ID: "exec-cat-pids"})
				} else {
					_ = json.NewEncoder(w).Encode(execCreateResponse{ID: "exec-runsc-pids1"})
				}
			case r.Method == http.MethodPost && r.URL.Path == "/v1.45/exec/exec-runsc-pids1/start":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(encodeDockerFrame(2, []byte("_: line 0: sh: Out of memory\n_: line 0: rm: Out of memory\n")))
			case r.Method == http.MethodPost && r.URL.Path == "/v1.45/exec/exec-cat-pids/start":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(encodeDockerFrame(2, []byte("cat: can't open '/sys/fs/cgroup/pids.events': No such file or directory\n")))
			case r.Method == http.MethodGet && r.URL.Path == "/v1.45/exec/exec-runsc-pids1/json":
				_ = json.NewEncoder(w).Encode(execInspectResponse{Running: false, ExitCode: 126})
			case r.Method == http.MethodGet && r.URL.Path == "/v1.45/exec/exec-cat-pids/json":
				_ = json.NewEncoder(w).Encode(execInspectResponse{Running: false, ExitCode: 1})
			case r.Method == http.MethodGet && r.URL.Path == "/v1.45/containers/ctr-runsc-pids1/json":
				var resp containerInspectResponse
				resp.State.Running = true
				resp.State.OOMKilled = false
				resp.HostConfig.PidsLimit = &pids
				_ = json.NewEncoder(w).Encode(resp)
			default:
				http.Error(w, "unexpected "+r.URL.Path, http.StatusNotFound)
			}
		}))
		defer server.Close()

		rt, err := New(Config{Host: server.URL, RuntimeName: "runsc", HTTPClient: server.Client()})
		if err != nil {
			t.Fatal(err)
		}
		res, err := rt.Exec(context.Background(), "ctr-runsc-pids1", runtime.ExecSpec{
			ExecID:  "rt01-runsc-126",
			Command: []string{"sh", "-c", "forkbomb"},
		}, runtime.OutputSink{})
		if err != nil {
			t.Fatalf("Exec: %v", err)
		}
		if res.ErrorCode != domain.ErrPidsExhausted || res.Status != domain.ExecStatusExited || res.ExitCode != 126 {
			t.Fatalf("runsc PIDS (126) ExecResult = %+v, want PIDS_EXHAUSTED/126", res)
		}
	})

	t.Run("runsc fork bomb sentry abort exit 128 WaitPID EOF non-OOM classifies as PIDS_EXHAUSTED", func(t *testing.T) {
		t.Parallel()
		pids := int64(32)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1.45/containers/ctr-runsc-pids2/exec":
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(execCreateResponse{ID: "exec-runsc-pids2"})
			case r.Method == http.MethodPost && r.URL.Path == "/v1.45/exec/exec-runsc-pids2/start":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(encodeDockerFrame(2, []byte("waiting on pid 3: urpc method \"containerManager.WaitPID\" failed: EOF\n")))
			case r.Method == http.MethodGet && r.URL.Path == "/v1.45/exec/exec-runsc-pids2/json":
				_ = json.NewEncoder(w).Encode(execInspectResponse{Running: false, ExitCode: 128})
			case r.Method == http.MethodGet && r.URL.Path == "/v1.45/containers/ctr-runsc-pids2/json":
				var resp containerInspectResponse
				resp.State.Running = false
				resp.State.OOMKilled = false
				resp.State.ExitCode = 2
				resp.HostConfig.PidsLimit = &pids
				_ = json.NewEncoder(w).Encode(resp)
			default:
				http.Error(w, "unexpected "+r.URL.Path, http.StatusNotFound)
			}
		}))
		defer server.Close()

		rt, err := New(Config{Host: server.URL, RuntimeName: "runsc", HTTPClient: server.Client()})
		if err != nil {
			t.Fatal(err)
		}
		res, err := rt.Exec(context.Background(), "ctr-runsc-pids2", runtime.ExecSpec{
			ExecID:  "rt01-runsc-128",
			Command: []string{"sh", "-c", "forkbomb"},
		}, runtime.OutputSink{})
		if err != nil {
			t.Fatalf("Exec: %v", err)
		}
		if res.ErrorCode != domain.ErrPidsExhausted || res.Status != domain.ExecStatusExited || res.ExitCode != 128 {
			t.Fatalf("runsc PIDS (128) ExecResult = %+v, want PIDS_EXHAUSTED/128", res)
		}
	})

	t.Run("normal non-zero app error under runsc is NOT misclassified as OOM or PIDS", func(t *testing.T) {
		t.Parallel()
		pids := int64(64)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/v1.45/containers/ctr-runsc-err/exec":
				var req execCreateRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				w.WriteHeader(http.StatusCreated)
				if len(req.Cmd) > 0 && req.Cmd[0] == "cat" {
					_ = json.NewEncoder(w).Encode(execCreateResponse{ID: "exec-cat-err"})
				} else {
					_ = json.NewEncoder(w).Encode(execCreateResponse{ID: "exec-runsc-err"})
				}
			case r.Method == http.MethodPost && r.URL.Path == "/v1.45/exec/exec-runsc-err/start":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(encodeDockerFrame(2, []byte("ValueError: out of memory budget configured by user\n")))
			case r.Method == http.MethodPost && r.URL.Path == "/v1.45/exec/exec-cat-err/start":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(encodeDockerFrame(2, []byte("cat: can't open '/sys/fs/cgroup/pids.events'\n")))
			case r.Method == http.MethodGet && r.URL.Path == "/v1.45/exec/exec-runsc-err/json":
				_ = json.NewEncoder(w).Encode(execInspectResponse{Running: false, ExitCode: 1})
			case r.Method == http.MethodGet && r.URL.Path == "/v1.45/exec/exec-cat-err/json":
				_ = json.NewEncoder(w).Encode(execInspectResponse{Running: false, ExitCode: 1})
			case r.Method == http.MethodGet && r.URL.Path == "/v1.45/containers/ctr-runsc-err/json":
				var resp containerInspectResponse
				resp.State.Running = true
				resp.State.OOMKilled = false
				resp.HostConfig.PidsLimit = &pids
				_ = json.NewEncoder(w).Encode(resp)
			default:
				http.Error(w, "unexpected "+r.URL.Path, http.StatusNotFound)
			}
		}))
		defer server.Close()

		rt, err := New(Config{Host: server.URL, RuntimeName: "runsc", HTTPClient: server.Client()})
		if err != nil {
			t.Fatal(err)
		}
		res, err := rt.Exec(context.Background(), "ctr-runsc-err", runtime.ExecSpec{
			ExecID:  "normal-err",
			Command: []string{"python3", "app.py"},
		}, runtime.OutputSink{})
		if err != nil {
			t.Fatalf("Exec: %v", err)
		}
		if res.ErrorCode != "" || res.Status != domain.ExecStatusExited || res.ExitCode != 1 {
			t.Fatalf("normal error misclassified: %+v", res)
		}
	})
}

func TestDockerSeccompOptionResolution(t *testing.T) {
	t.Parallel()

	// Empty skips seccomp option.
	if got, err := resolveSeccompOption(""); err != nil || got != "" {
		t.Fatalf("empty = %q, %v", got, err)
	}
	// unconfined passes through verbatim.
	if got, err := resolveSeccompOption("unconfined"); err != nil || got != "seccomp=unconfined" {
		t.Fatalf("unconfined = %q, %v", got, err)
	}
	// Inline JSON is validated and compacted.
	if got, err := resolveSeccompOption(`{ "defaultAction": "SCMP_ACT_ERRNO" }`); err != nil || got != `seccomp={"defaultAction":"SCMP_ACT_ERRNO"}` {
		t.Fatalf("inline JSON = %q, %v", got, err)
	}
	// File path is read, validated, and compacted to inline JSON.
	tmpFile := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(tmpFile, []byte("{\n  \"defaultAction\": \"SCMP_ACT_ERRNO\"\n}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveSeccompOption(tmpFile); err != nil || got != `seccomp={"defaultAction":"SCMP_ACT_ERRNO"}` {
		t.Fatalf("file path = %q, %v", got, err)
	}
	// Missing file fails fast in New().
	if _, err := New(Config{RuntimeName: "runc", SeccompProfile: "/nonexistent/seccomp-missing.json"}); err == nil {
		t.Fatal("expected New() to fail-fast on missing seccomp profile file")
	}
	// Malformed JSON fails fast in New().
	badFile := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badFile, []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{RuntimeName: "runc", SeccompProfile: badFile}); err == nil {
		t.Fatal("expected New() to fail-fast on invalid seccomp JSON")
	}
}
