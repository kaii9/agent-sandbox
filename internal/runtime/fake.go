package runtime

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
)

// FakeExecFunc customizes command execution behavior in FakeRuntime tests.
type FakeExecFunc func(ctx context.Context, ref string, spec ExecSpec, files map[string][]byte, sink OutputSink) (ExecResult, error)

// FakeOptions tunes FakeRuntime behavior for unit tests and local control-plane benches.
type FakeOptions struct {
	CreateDelay time.Duration
	StartDelay  time.Duration
	ExecHandler FakeExecFunc
}

type fakeSandbox struct {
	mu      sync.Mutex
	handle  SandboxHandle
	spec    SandboxSpec
	started bool
	files   map[string][]byte
}

// FakeRuntime is a thread-safe in-memory SandboxRuntime implementation used for
// unit testing, race detection, and macOS control-plane/warm-pool development.
type FakeRuntime struct {
	mu          sync.RWMutex
	seq         atomic.Int64
	opts        FakeOptions
	sandboxes   map[string]*fakeSandbox
	createErr   error
	execErr     error
	destroyErr  error
	createdCnt  atomic.Int64
	destroyedCt atomic.Int64
}

// NewFakeRuntime creates an in-memory FakeRuntime with optional hooks.
func NewFakeRuntime(opts FakeOptions) *FakeRuntime {
	return &FakeRuntime{
		opts:      opts,
		sandboxes: make(map[string]*fakeSandbox),
	}
}

func (f *FakeRuntime) Info() RuntimeInfo {
	return RuntimeInfo{
		DriverName:       "fake",
		OCIHandler:       "fake",
		KernelIsolation:  false,
		SupportsSnapshot: true,
	}
}

// FailNextCreate injects a one-shot error into the next Create call.
func (f *FakeRuntime) FailNextCreate(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createErr = err
}

// FailNextExec injects a one-shot error into the next Exec call.
func (f *FakeRuntime) FailNextExec(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.execErr = err
}

// FailNextDestroy injects a one-shot error into the next Destroy call.
func (f *FakeRuntime) FailNextDestroy(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.destroyErr = err
}

// CreatedCount returns total sandboxes created over the lifetime of this FakeRuntime.
func (f *FakeRuntime) CreatedCount() int64 { return f.createdCnt.Load() }

// DestroyedCount returns total sandboxes destroyed over the lifetime of this FakeRuntime.
func (f *FakeRuntime) DestroyedCount() int64 { return f.destroyedCt.Load() }

func (f *FakeRuntime) Create(ctx context.Context, spec SandboxSpec) (SandboxHandle, error) {
	if !domain.IsValidTemplate(spec.Template) {
		return SandboxHandle{}, domain.NewError(domain.ErrInvalidArgument, "unsupported sandbox template")
	}
	if err := sleepWithContext(ctx, f.opts.CreateDelay); err != nil {
		return SandboxHandle{}, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		err := f.createErr
		f.createErr = nil
		return SandboxHandle{}, err
	}

	id := f.seq.Add(1)
	ref := fmt.Sprintf("fake-%s-%d", spec.Template, id)
	labels := make(map[string]string, len(spec.Labels)+2)
	maps.Copy(labels, spec.Labels)
	if labels[LabelManagedBy] == "" {
		labels[LabelManagedBy] = ManagedByValue
	}
	labels[LabelTemplate] = string(spec.Template)

	handle := SandboxHandle{
		Ref:         ref,
		Template:    spec.Template,
		RuntimeName: "fake",
		Labels:      labels,
		CreatedAt:   time.Now().UTC(),
	}
	f.sandboxes[ref] = &fakeSandbox{
		handle: handle,
		spec:   spec,
		files:  make(map[string][]byte),
	}
	f.createdCnt.Add(1)
	return cloneHandle(handle), nil
}

func (f *FakeRuntime) Start(ctx context.Context, ref string) error {
	if err := sleepWithContext(ctx, f.opts.StartDelay); err != nil {
		return err
	}
	sb, err := f.lookup(ref)
	if err != nil {
		return err
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.started = true
	return nil
}

func (f *FakeRuntime) Exec(ctx context.Context, ref string, spec ExecSpec, sink OutputSink) (ExecResult, error) {
	if len(spec.Command) == 0 {
		return ExecResult{}, domain.NewError(domain.ErrInvalidArgument, "command must not be empty")
	}
	f.mu.Lock()
	if f.execErr != nil {
		err := f.execErr
		f.execErr = nil
		f.mu.Unlock()
		return ExecResult{}, err
	}
	handler := f.opts.ExecHandler
	f.mu.Unlock()

	sb, err := f.lookup(ref)
	if err != nil {
		return ExecResult{}, err
	}
	sb.mu.Lock()
	started := sb.started
	sb.mu.Unlock()
	if !started {
		return ExecResult{}, domain.NewError(domain.ErrSessionNotActive, "sandbox is not started")
	}

	execCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	startTime := time.Now()
	if sink.OnStart != nil {
		if err := sink.OnStart(1000 + f.seq.Load()); err != nil {
			return ExecResult{}, err
		}
	}

	if handler != nil {
		sb.mu.Lock()
		snapshotFiles := make(map[string][]byte, len(sb.files))
		for k, v := range sb.files {
			snapshotFiles[k] = append([]byte(nil), v...)
		}
		sb.mu.Unlock()

		res, execErr := handler(execCtx, ref, spec, snapshotFiles, sink)
		if res.Duration == 0 {
			res.Duration = time.Since(startTime)
		}
		return res, execErr
	}

	return f.defaultExec(execCtx, sb, spec, sink, startTime)
}

func (f *FakeRuntime) defaultExec(ctx context.Context, sb *fakeSandbox, spec ExecSpec, sink OutputSink, startTime time.Time) (ExecResult, error) {
	cmd := spec.Command[0]
	args := spec.Command[1:]
	var stdout, stderr []byte
	exitCode := 0

	switch cmd {
	case "echo":
		stdout = []byte(strings.Join(args, " ") + "\n")
	case "sleep":
		dur := 10 * time.Millisecond
		if len(args) > 0 {
			if secs, err := strconv.ParseFloat(args[0], 64); err == nil && secs > 0 {
				dur = time.Duration(secs * float64(time.Second))
			}
		}
		if err := sleepWithContext(ctx, dur); err != nil {
			status := domain.ExecStatusCanceled
			errCode := domain.ErrorCode("")
			if errors.Is(err, context.DeadlineExceeded) {
				status = domain.ExecStatusTimedOut
				errCode = domain.ErrTimeout
			}
			return ExecResult{
				ExitCode:  -1,
				Status:    status,
				Duration:  time.Since(startTime),
				ErrorCode: errCode,
			}, nil
		}
	case "cat":
		if len(args) == 0 {
			stderr = []byte("cat: missing file operand\n")
			exitCode = 1
		} else {
			cleanPath, err := cleanWorkspacePath(args[0])
			if err != nil {
				return ExecResult{
					ExitCode:  1,
					Status:    domain.ExecStatusFailed,
					Duration:  time.Since(startTime),
					ErrorCode: domain.ErrPathTraversal,
				}, err
			}
			sb.mu.Lock()
			data, ok := sb.files[cleanPath]
			sb.mu.Unlock()
			if !ok {
				stderr = []byte(fmt.Sprintf("cat: %s: No such file or directory\n", cleanPath))
				exitCode = 1
			} else {
				stdout = append([]byte(nil), data...)
			}
		}
	default:
		stdout = []byte(fmt.Sprintf("fake-exec: %s\n", strings.Join(spec.Command, " ")))
	}

	truncated := false
	maxBytes := spec.MaxOutputBytes
	if maxBytes > 0 && int64(len(stdout)+len(stderr)) > maxBytes {
		truncated = true
		if int64(len(stdout)) > maxBytes {
			stdout = stdout[:maxBytes]
			stderr = nil
		} else {
			remain := maxBytes - int64(len(stdout))
			if int64(len(stderr)) > remain {
				stderr = stderr[:remain]
			}
		}
	}

	if len(stdout) > 0 && sink.OnStdout != nil {
		if err := sink.OnStdout(stdout); err != nil {
			return ExecResult{}, err
		}
	}
	if len(stderr) > 0 && sink.OnStderr != nil {
		if err := sink.OnStderr(stderr); err != nil {
			return ExecResult{}, err
		}
	}

	errCode := domain.ErrorCode("")
	if truncated {
		errCode = domain.ErrOutputTruncated
	}
	return ExecResult{
		ExitCode:    exitCode,
		Status:      domain.ExecStatusExited,
		StdoutBytes: int64(len(stdout)),
		StderrBytes: int64(len(stderr)),
		Truncated:   truncated,
		Duration:    time.Since(startTime),
		ErrorCode:   errCode,
	}, nil
}

func (f *FakeRuntime) PutFile(ctx context.Context, ref, relPath string, r io.Reader, _ uint32) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	cleanPath, err := cleanWorkspacePath(relPath)
	if err != nil {
		return 0, err
	}
	sb, err := f.lookup(ref)
	if err != nil {
		return 0, err
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	sb.mu.Lock()
	defer sb.mu.Unlock()
	sb.files[cleanPath] = data
	return int64(len(data)), nil
}

func (f *FakeRuntime) GetFile(ctx context.Context, ref, relPath string, w io.Writer) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	cleanPath, err := cleanWorkspacePath(relPath)
	if err != nil {
		return 0, err
	}
	sb, err := f.lookup(ref)
	if err != nil {
		return 0, err
	}
	sb.mu.Lock()
	data, ok := sb.files[cleanPath]
	if ok {
		data = append([]byte(nil), data...)
	}
	sb.mu.Unlock()
	if !ok {
		return 0, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("file %q not found", cleanPath))
	}
	n, err := io.Copy(w, bytes.NewReader(data))
	return n, err
}

func (f *FakeRuntime) SnapshotWorkspace(ctx context.Context, ref string, w io.Writer) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	sb, err := f.lookup(ref)
	if err != nil {
		return 0, err
	}
	sb.mu.Lock()
	names := make([]string, 0, len(sb.files))
	copied := make(map[string][]byte, len(sb.files))
	for name, data := range sb.files {
		names = append(names, name)
		copied[name] = append([]byte(nil), data...)
	}
	sb.mu.Unlock()
	sort.Strings(names)

	tw := tar.NewWriter(w)
	var fileCount int64
	for _, name := range names {
		data := copied[name]
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			return fileCount, err
		}
		if _, err := tw.Write(data); err != nil {
			_ = tw.Close()
			return fileCount, err
		}
		fileCount++
	}
	if err := tw.Close(); err != nil {
		return fileCount, err
	}
	return fileCount, nil
}

func (f *FakeRuntime) RestoreWorkspace(ctx context.Context, ref string, r io.Reader) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	sb, err := f.lookup(ref)
	if err != nil {
		return 0, err
	}
	tr := tar.NewReader(r)
	restored := make(map[string][]byte)
	var fileCount int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fileCount, err
		}
		cleanPath, err := cleanWorkspacePath(hdr.Name)
		if err != nil {
			return fileCount, err
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return fileCount, err
		}
		restored[cleanPath] = data
		fileCount++
	}
	sb.mu.Lock()
	sb.files = restored
	sb.mu.Unlock()
	return fileCount, nil
}

func (f *FakeRuntime) Destroy(ctx context.Context, ref string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.destroyErr != nil {
		err := f.destroyErr
		f.destroyErr = nil
		return err
	}
	if _, ok := f.sandboxes[ref]; ok {
		delete(f.sandboxes, ref)
		f.destroyedCt.Add(1)
	}
	return nil
}

func (f *FakeRuntime) ListManaged(ctx context.Context, matchLabels map[string]string) ([]SandboxHandle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.RLock()
	defer f.mu.RUnlock()

	handles := make([]SandboxHandle, 0, len(f.sandboxes))
	for _, sb := range f.sandboxes {
		if matchesAllLabels(sb.handle.Labels, matchLabels) {
			handles = append(handles, cloneHandle(sb.handle))
		}
	}
	sort.Slice(handles, func(i, j int) bool { return handles[i].Ref < handles[j].Ref })
	return handles, nil
}

func (f *FakeRuntime) lookup(ref string) (*fakeSandbox, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	sb, ok := f.sandboxes[ref]
	if !ok {
		return nil, domain.NewError(domain.ErrSessionNotActive, fmt.Sprintf("sandbox %q not found", ref))
	}
	return sb, nil
}

func cleanWorkspacePath(raw string) (string, error) {
	if raw == "" || strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, '\x00') {
		return "", domain.NewError(domain.ErrPathTraversal, fmt.Sprintf("invalid workspace path %q", raw))
	}
	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", domain.NewError(domain.ErrPathTraversal, fmt.Sprintf("path traversal rejected: %q", raw))
	}
	return cleaned, nil
}

func matchesAllLabels(actual, want map[string]string) bool {
	for k, v := range want {
		if actual[k] != v {
			return false
		}
	}
	return true
}

func cloneHandle(h SandboxHandle) SandboxHandle {
	out := h
	if h.Labels != nil {
		out.Labels = make(map[string]string, len(h.Labels))
		maps.Copy(out.Labels, h.Labels)
	}
	return out
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
