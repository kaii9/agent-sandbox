//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/docker"
)

func requireDockerRuntime(t *testing.T) *docker.Runtime {
	t.Helper()
	if os.Getenv("TEST_DOCKER_RUNTIME") != "1" {
		t.Skip("TEST_DOCKER_RUNTIME=1 is not set; skipping live Docker integration test")
	}
	rtName := os.Getenv("TEST_DOCKER_OCI_RUNTIME")
	if rtName == "" {
		rtName = "runc"
	}
	rt, err := docker.New(docker.Config{RuntimeName: rtName})
	if err != nil {
		t.Fatalf("docker.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rt.Ping(ctx); err != nil {
		t.Fatalf("docker daemon not reachable: %v", err)
	}
	return rt
}

func TestDockerHardenedContainerExecCancelWorkspaceAndSnapshot(t *testing.T) {
	rt := requireDockerRuntime(t)
	ctx := context.Background()

	nodeID := "it-node-" + time.Now().Format("150405.000")
	spec := runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, nodeID)

	handle, err := rt.Create(ctx, spec)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.Destroy(cleanCtx, handle.Ref)
	})

	if err := rt.Start(ctx, handle.Ref); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// 1. Verify container inspect ReadOnlyRootfs=true, NonRoot UID/GID (65532:65532),
	// EROFS on a world-writable rootfs directory (/var/tmp), and blocked /etc tampering
	// (EROFS on runc, or DAC Permission denied before EROFS on gVisor runsc).
	sec, err := rt.InspectSecurity(ctx, handle.Ref)
	if err != nil {
		t.Fatalf("InspectSecurity: %v", err)
	}
	if !sec.ReadonlyRootfs {
		t.Fatalf("InspectSecurity ReadonlyRootfs = false, want true (state=%+v)", sec)
	}

	var outBuf, errBuf bytes.Buffer
	res, err := rt.Exec(ctx, handle.Ref, runtime.ExecSpec{
		ExecID:  "check-sec",
		Command: []string{"sh", "-c", "id -u; id -g; touch /var/tmp/rofs-check 2>&1 || true; touch /etc/should-fail 2>&1 || true"},
		Timeout: 10 * time.Second,
	}, runtime.OutputSink{
		OnStdout: func(b []byte) error { outBuf.Write(b); return nil },
		OnStderr: func(b []byte) error { errBuf.Write(b); return nil },
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("security check exec = %+v, err=%v, stderr=%q", res, err, errBuf.String())
	}
	outStr := outBuf.String()
	hasEtcBlocked := strings.Contains(outStr, "/etc/should-fail: Read-only file system") ||
		strings.Contains(outStr, "/etc/should-fail: Permission denied")
	if !strings.Contains(outStr, "65532\n65532\n") ||
		!strings.Contains(outStr, "/var/tmp/rofs-check: Read-only file system") ||
		!hasEtcBlocked {
		t.Fatalf("unexpected security check output: %q", outStr)
	}

	// 2. Verify PutFile, GetFile, symlink escape rejection, and Snapshot/Restore.
	content := "hello from hardened alpine workspace\n"
	if _, err := rt.PutFile(ctx, handle.Ref, "data/hello.txt", strings.NewReader(content), 0o644); err != nil {
		t.Fatalf("PutFile: %v", err)
	}
	var readBack bytes.Buffer
	if _, err := rt.GetFile(ctx, handle.Ref, "data/hello.txt", &readBack); err != nil || readBack.String() != content {
		t.Fatalf("GetFile = %q, err=%v", readBack.String(), err)
	}

	// Symlink pointing outside /workspace must be rejected with PATH_TRAVERSAL.
	_, err = rt.Exec(ctx, handle.Ref, runtime.ExecSpec{
		ExecID:  "mk-symlink",
		Command: []string{"ln", "-s", "/etc/passwd", "/workspace/escape.txt"},
		Timeout: 5 * time.Second,
	}, runtime.OutputSink{})
	if err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	var escapeBuf bytes.Buffer
	if _, err := rt.GetFile(ctx, handle.Ref, "escape.txt", &escapeBuf); err == nil {
		t.Fatalf("symlink escape succeeded! read=%q", escapeBuf.String())
	} else if code, _ := domain.CodeOf(err); code != domain.ErrPathTraversal {
		t.Fatalf("symlink escape code = %q, want PATH_TRAVERSAL (err=%v)", code, err)
	}

	// Snapshot -> Restore into second container and verify content matches.
	var tarBuf bytes.Buffer
	if _, err := rt.SnapshotWorkspace(ctx, handle.Ref, &tarBuf); err != nil {
		t.Fatalf("SnapshotWorkspace: %v", err)
	}

	handle2, err := rt.Create(ctx, spec)
	if err != nil {
		t.Fatalf("Create #2: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.Destroy(cleanCtx, handle2.Ref)
	})
	if err := rt.Start(ctx, handle2.Ref); err != nil {
		t.Fatalf("Start #2: %v", err)
	}
	if _, err := rt.RestoreWorkspace(ctx, handle2.Ref, bytes.NewReader(tarBuf.Bytes())); err != nil {
		t.Fatalf("RestoreWorkspace: %v", err)
	}
	var restored bytes.Buffer
	if _, err := rt.GetFile(ctx, handle2.Ref, "data/hello.txt", &restored); err != nil || restored.String() != content {
		t.Fatalf("GetFile after restore = %q, err=%v", restored.String(), err)
	}

	// 3. Verify Exec context cancellation kills the process group rapidly (< 1.5s)
	// and leaves no surviving child processes from the cancelled loop.
	cancelCtx, cancel := context.WithCancel(ctx)
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	cancelStart := time.Now()
	cancelRes, err := rt.Exec(cancelCtx, handle.Ref, runtime.ExecSpec{
		ExecID:  "exec-cancel-loop",
		Command: []string{"sh", "-c", "while true; do sleep 30; done"},
	}, runtime.OutputSink{})
	cancelElapsed := time.Since(cancelStart)
	if err != nil || cancelRes.Status != domain.ExecStatusCanceled || cancelElapsed > 2*time.Second {
		t.Fatalf("cancel exec = %+v, err=%v, elapsed=%v", cancelRes, err, cancelElapsed)
	}
	var psBuf bytes.Buffer
	if _, err := rt.Exec(ctx, handle.Ref, runtime.ExecSpec{
		ExecID:  "check-ps",
		Command: []string{"ps", "-o", "pid,pgid,args"},
		Timeout: 5 * time.Second,
	}, runtime.OutputSink{
		OnStdout: func(b []byte) error { psBuf.Write(b); return nil },
	}); err != nil {
		t.Fatalf("ps check after cancel: %v", err)
	}
	if strings.Contains(psBuf.String(), "sleep 30") {
		t.Fatalf("leaked child process survived cancel:\n%s", psBuf.String())
	}

	// 4. Verify ListManaged finds both containers by node-id label.
	managed, err := rt.ListManaged(ctx, map[string]string{runtime.LabelNodeID: nodeID})
	if err != nil || len(managed) != 2 {
		t.Fatalf("ListManaged = %+v (len=%d), err=%v; want 2", managed, len(managed), err)
	}
}

func TestDockerSeccompProfileContainerStartAndExec(t *testing.T) {
	if os.Getenv("TEST_DOCKER_RUNTIME") != "1" {
		t.Skip("TEST_DOCKER_RUNTIME=1 is not set; skipping live Docker seccomp integration test")
	}
	rtName := os.Getenv("TEST_DOCKER_OCI_RUNTIME")
	if rtName == "" {
		rtName = "runc"
	}
	profilePath, err := filepath.Abs(filepath.Join("..", "..", "..", "deploy", "linux-host", "seccomp-sandbox.json"))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := docker.New(docker.Config{
		RuntimeName:    rtName,
		SeccompProfile: profilePath,
	})
	if err != nil {
		t.Fatalf("docker.New with seccomp profile: %v", err)
	}
	ctx := context.Background()
	if err := rt.Ping(ctx); err != nil {
		t.Fatalf("docker ping: %v", err)
	}

	nodeID := "it-seccomp-" + time.Now().Format("150405.000")
	handle, err := rt.Create(ctx, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, nodeID))
	if err != nil {
		t.Fatalf("Create with seccomp profile failed: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rt.Destroy(cleanCtx, handle.Ref)
	})
	if err := rt.Start(ctx, handle.Ref); err != nil {
		t.Fatalf("Start with seccomp profile failed: %v", err)
	}

	var out bytes.Buffer
	res, err := rt.Exec(ctx, handle.Ref, runtime.ExecSpec{
		ExecID:  "seccomp-smoke",
		Command: []string{"sh", "-c", "echo seccomp-inline-json-ok && id -u"},
		Timeout: 10 * time.Second,
	}, runtime.OutputSink{
		OnStdout: func(b []byte) error { out.Write(b); return nil },
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Exec under seccomp profile = %+v, err=%v", res, err)
	}
	if !strings.Contains(out.String(), "seccomp-inline-json-ok\n65532\n") {
		t.Fatalf("unexpected seccomp exec output: %q", out.String())
	}
}
