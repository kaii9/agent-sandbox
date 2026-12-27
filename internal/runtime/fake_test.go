package runtime_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/runtime"
)

func TestFakeRuntimeLifecycleWorkspaceSnapshotAndRestore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})

	if info := rt.Info(); info.DriverName != "fake" || info.KernelIsolation || !info.SupportsSnapshot {
		t.Fatalf("unexpected RuntimeInfo: %+v", info)
	}

	spec := runtime.DefaultSandboxSpec(domain.TemplatePython3, "node-01")
	if !spec.ReadOnlyRootfs || spec.User != "65532:65532" || spec.Limits.PidsLimit != 64 || spec.Limits.MemorySwapBytes != spec.Limits.MemoryBytes {
		t.Fatalf("default spec missing hardened security defaults: %+v", spec)
	}

	handle, err := rt.Create(ctx, spec)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := rt.Start(ctx, handle.Ref); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// PutFile & path traversal guard
	if _, err := rt.PutFile(ctx, handle.Ref, "../../etc/passwd", strings.NewReader("nope"), 0o644); err == nil {
		t.Fatal("path traversal was accepted")
	} else if code, _ := domain.CodeOf(err); code != domain.ErrPathTraversal {
		t.Fatalf("traversal code = %q, want PATH_TRAVERSAL", code)
	}

	payload := "print('hello sandbox')\n"
	if n, err := rt.PutFile(ctx, handle.Ref, "src/main.py", strings.NewReader(payload), 0o644); err != nil || n != int64(len(payload)) {
		t.Fatalf("PutFile = %d, %v", n, err)
	}

	// Exec reads the persisted workspace file
	var stdout bytes.Buffer
	var startedPID int64
	res, err := rt.Exec(ctx, handle.Ref, runtime.ExecSpec{
		ExecID:  "exec-1",
		Command: []string{"cat", "src/main.py"},
	}, runtime.OutputSink{
		OnStart:  func(pid int64) error { startedPID = pid; return nil },
		OnStdout: func(b []byte) error { _, err := stdout.Write(b); return err },
	})
	if err != nil || res.ExitCode != 0 || startedPID == 0 || stdout.String() != payload {
		t.Fatalf("Exec = %+v, err=%v, pid=%d, stdout=%q", res, err, startedPID, stdout.String())
	}

	// Snapshot -> Destroy -> Create new -> Restore -> Verify identical content
	var archive bytes.Buffer
	fileCount, err := rt.SnapshotWorkspace(ctx, handle.Ref, &archive)
	if err != nil || fileCount != 1 {
		t.Fatalf("SnapshotWorkspace = %d, %v", fileCount, err)
	}
	if err := rt.Destroy(ctx, handle.Ref); err != nil {
		t.Fatalf("Destroy: %v", err)
	}

	handle2, err := rt.Create(ctx, spec)
	if err != nil {
		t.Fatalf("Create #2: %v", err)
	}
	if err := rt.Start(ctx, handle2.Ref); err != nil {
		t.Fatalf("Start #2: %v", err)
	}
	restoredCount, err := rt.RestoreWorkspace(ctx, handle2.Ref, bytes.NewReader(archive.Bytes()))
	if err != nil || restoredCount != 1 {
		t.Fatalf("RestoreWorkspace = %d, %v", restoredCount, err)
	}
	var gotFile bytes.Buffer
	if _, err := rt.GetFile(ctx, handle2.Ref, "src/main.py", &gotFile); err != nil || gotFile.String() != payload {
		t.Fatalf("GetFile after restore = %q, %v", gotFile.String(), err)
	}

	// ListManaged filters by node-id label
	managed, err := rt.ListManaged(ctx, map[string]string{
		runtime.LabelManagedBy: runtime.ManagedByValue,
		runtime.LabelNodeID:    "node-01",
	})
	if err != nil || len(managed) != 1 || managed[0].Ref != handle2.Ref {
		t.Fatalf("ListManaged = %+v, %v", managed, err)
	}
}

func TestFakeRuntimeExecCancelTimeoutTruncationAndFaultInjection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rt := runtime.NewFakeRuntime(runtime.FakeOptions{})

	// Fault injection on Create
	rt.FailNextCreate(errors.New("injected create failure"))
	if _, err := rt.Create(ctx, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, "node-02")); err == nil {
		t.Fatal("expected injected create error")
	}

	handle, err := rt.Create(ctx, runtime.DefaultSandboxSpec(domain.TemplateBashAlpine, "node-02"))
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.Start(ctx, handle.Ref); err != nil {
		t.Fatal(err)
	}

	// Timeout handling
	res, err := rt.Exec(ctx, handle.Ref, runtime.ExecSpec{
		ExecID:  "exec-timeout",
		Command: []string{"sleep", "5"},
		Timeout: 30 * time.Millisecond,
	}, runtime.OutputSink{})
	if err != nil || res.Status != domain.ExecStatusTimedOut || res.ErrorCode != domain.ErrTimeout {
		t.Fatalf("timeout exec = %+v, %v", res, err)
	}

	// Context cancellation
	cancelCtx, cancel := context.WithCancel(ctx)
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	res, err = rt.Exec(cancelCtx, handle.Ref, runtime.ExecSpec{
		ExecID:  "exec-cancel",
		Command: []string{"sleep", "5"},
	}, runtime.OutputSink{})
	if err != nil || res.Status != domain.ExecStatusCanceled {
		t.Fatalf("canceled exec = %+v, %v", res, err)
	}

	// Output truncation
	var out bytes.Buffer
	res, err = rt.Exec(ctx, handle.Ref, runtime.ExecSpec{
		ExecID:         "exec-trunc",
		Command:        []string{"echo", "0123456789abcdefghijklmnopqrstuvwxyz"},
		MaxOutputBytes: 10,
	}, runtime.OutputSink{
		OnStdout: func(b []byte) error { _, err := out.Write(b); return err },
	})
	if err != nil || !res.Truncated || res.ErrorCode != domain.ErrOutputTruncated || out.Len() != 10 {
		t.Fatalf("truncated exec = %+v, err=%v, outLen=%d", res, err, out.Len())
	}
}
