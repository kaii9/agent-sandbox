package docker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/runtime"
)

const (
	defaultAPIVersion = "v1.45"
	defaultUnixSocket = "/var/run/docker.sock"

	// idleSandboxScript keeps warm/active sandbox containers alive as PID 1
	// while responding immediately to SIGTERM/SIGINT with minimal memory overhead.
	idleSandboxScript = "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done"

	// execPGIDWrapperScript records the wrapper PID (exec process group leader) and
	// child PID into a /tmp marker file so host-side cancellation can SIGKILL the
	// entire sandbox process tree.
	execPGIDWrapperScript = `p="$1"; shift; echo $$ > "$p"; "$@" & c=$!; echo "$c" >> "$p"; wait $c; rc=$?; rm -f "$p"; exit $rc`

	// execKillPGIDScript sends SIGKILL to the recorded process group (when pid > 1)
	// and sweeps any direct/indirect child processes to guarantee clean cancellation.
	execKillPGIDScript = `if [ -f "$1" ]; then pids=$(cat "$1" 2>/dev/null); rm -f "$1"; for pid in $pids; do if [ -n "$pid" ] && [ "$pid" -gt 1 ] 2>/dev/null; then kill -KILL -"$pid" 2>/dev/null || true; kill -KILL "$pid" 2>/dev/null || true; fi; done; fi`

	// safeGetFileScript resolves symlinks inside /workspace and exits 42 on escape.
	safeGetFileScript = `target="/workspace/$1"; [ -e "$target" ] || exit 44; real=$(readlink -f -- "$target" 2>/dev/null) || exit 42; case "$real" in /workspace/*) exec cat -- "$real" ;; *) exit 42 ;; esac`

	// safePutFileScript ensures the parent directory resolves within /workspace before writing.
	safePutFileScript = `rel="$1"; mode="$2"; target="/workspace/$rel"; dir=$(dirname -- "$target"); mkdir -p -- "$dir" || exit 1; realdir=$(readlink -f -- "$dir" 2>/dev/null) || exit 42; case "$realdir" in /workspace|/workspace/*) ;; *) exit 42 ;; esac; if [ -L "$target" ]; then exit 42; fi; cat > "$target" && chmod "$mode" "$target"`
)

// DefaultTemplateImages maps v1 template identifiers to pre-built OCI images.
func DefaultTemplateImages() map[domain.Template]string {
	return map[domain.Template]string{
		domain.TemplatePython3:    "python:3.12-alpine",
		domain.TemplateNode22:     "node:22-alpine",
		domain.TemplateGo125:      "golang:1.25-alpine",
		domain.TemplateBashAlpine: "alpine:3.21",
	}
}

// Config configures the Docker Engine API sandbox driver.
type Config struct {
	// Host is a Docker daemon endpoint ("unix:///var/run/docker.sock", "http://127.0.0.1:2375", or empty for auto-detect).
	Host string
	// APIVersion sets the Docker Engine REST API version prefix (default "v1.45").
	APIVersion string
	// RuntimeName selects the OCI runtime handler: "runsc" (Linux gVisor) or "runc" (local dev fallback).
	RuntimeName string
	// SeccompProfile optionally overrides the container seccomp security option.
	SeccompProfile string
	// TemplateImages overrides default template -> OCI image mappings.
	TemplateImages map[domain.Template]string
	// HTTPClient optionally injects a custom HTTP client (primarily for unit tests).
	HTTPClient *http.Client
	// DialContext optionally injects a custom raw dialer for upgraded streams (primarily for unit tests).
	DialContext func(ctx context.Context) (net.Conn, error)
}

// Runtime implements runtime.SandboxRuntime using the Docker Engine HTTP/Unix-socket API.
type Runtime struct {
	runtimeName    string
	seccompOpt     string
	apiPrefix      string
	baseURL        string
	templateImages map[domain.Template]string
	httpClient     *http.Client
	dialRaw        func(ctx context.Context) (net.Conn, error)

	cgroupMu     sync.Mutex
	seenOOMKills map[string]int64
	seenPidsMax  map[string]int64
}

// New constructs a Docker Engine API SandboxRuntime.
func New(cfg Config) (*Runtime, error) {
	rtName := strings.TrimSpace(cfg.RuntimeName)
	if rtName == "" {
		rtName = "runsc"
	}
	if rtName != "runsc" && rtName != "runc" {
		return nil, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("unsupported docker runtime %q (must be runsc or runc)", rtName))
	}

	apiVersion := strings.TrimSpace(cfg.APIVersion)
	if apiVersion == "" {
		apiVersion = defaultAPIVersion
	}
	if !strings.HasPrefix(apiVersion, "v") {
		apiVersion = "v" + apiVersion
	}

	images := DefaultTemplateImages()
	for k, v := range cfg.TemplateImages {
		if strings.TrimSpace(v) != "" {
			images[k] = strings.TrimSpace(v)
		}
	}

	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		host = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	baseURL, dialFn, err := resolveDockerEndpoint(host)
	if err != nil {
		return nil, err
	}
	if cfg.DialContext != nil {
		dialFn = cfg.DialContext
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		transport := &http.Transport{
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     60 * time.Second,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialFn(ctx)
			},
		}
		httpClient = &http.Client{Transport: transport}
	}

	seccompOpt, err := resolveSeccompOption(cfg.SeccompProfile)
	if err != nil {
		return nil, err
	}

	return &Runtime{
		runtimeName:    rtName,
		seccompOpt:     seccompOpt,
		apiPrefix:      "/" + apiVersion,
		baseURL:        baseURL,
		templateImages: images,
		httpClient:     httpClient,
		dialRaw:        dialFn,
		seenOOMKills:   make(map[string]int64),
		seenPidsMax:    make(map[string]int64),
	}, nil
}

// resolveSeccompOption converts a seccomp profile specification into a Docker
// Engine REST API HostConfig.SecurityOpt entry. Docker Engine API expects
// "seccomp=unconfined" or "seccomp=<inline-json>" (not a filesystem path).
func resolveSeccompOption(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if trimmed == "unconfined" {
		return "seccomp=unconfined", nil
	}
	var payload []byte
	if strings.HasPrefix(trimmed, "{") {
		payload = []byte(trimmed)
	} else {
		data, err := os.ReadFile(trimmed)
		if err != nil {
			return "", domain.WrapError(domain.ErrInvalidArgument, fmt.Sprintf("read seccomp profile %q", trimmed), err)
		}
		payload = data
	}
	var parsed map[string]any
	if err := json.Unmarshal(payload, &parsed); err != nil {
		return "", domain.WrapError(domain.ErrInvalidArgument, "invalid seccomp profile JSON", err)
	}
	var compacted bytes.Buffer
	if err := json.Compact(&compacted, payload); err != nil {
		return "", domain.WrapError(domain.ErrInvalidArgument, "compact seccomp profile JSON", err)
	}
	return "seccomp=" + compacted.String(), nil
}

func resolveDockerEndpoint(raw string) (string, func(context.Context) (net.Conn, error), error) {
	if raw == "" {
		sockPath := defaultUnixSocket
		if _, err := os.Stat(sockPath); err != nil {
			if home, homeErr := os.UserHomeDir(); homeErr == nil {
				macSock := filepath.Join(home, ".docker", "run", "docker.sock")
				if _, macErr := os.Stat(macSock); macErr == nil {
					sockPath = macSock
				}
			}
		}
		return "http://docker", unixDialer(sockPath), nil
	}

	if strings.HasPrefix(raw, "unix://") {
		sockPath := strings.TrimPrefix(raw, "unix://")
		if sockPath == "" {
			return "", nil, fmt.Errorf("empty unix socket path in DOCKER_HOST")
		}
		return "http://docker", unixDialer(sockPath), nil
	}

	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "", nil, fmt.Errorf("invalid DOCKER_HOST %q", raw)
	}
	scheme := parsed.Scheme
	switch scheme {
	case "tcp":
		scheme = "http"
	case "http", "https":
	default:
		return "", nil, fmt.Errorf("unsupported DOCKER_HOST scheme %q", parsed.Scheme)
	}
	addr := parsed.Host
	baseURL := scheme + "://" + addr
	return baseURL, func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}, nil
}

func unixDialer(sockPath string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sockPath)
	}
}

func (r *Runtime) Info() runtime.RuntimeInfo {
	return runtime.RuntimeInfo{
		DriverName:       "docker",
		OCIHandler:       r.runtimeName,
		KernelIsolation:  r.runtimeName == "runsc",
		SupportsSnapshot: true,
	}
}

// Ping verifies connectivity to the configured Docker daemon.
func (r *Runtime) Ping(ctx context.Context) error {
	resp, err := r.doJSON(ctx, http.MethodGet, "/_ping", nil)
	if err != nil {
		return fmt.Errorf("docker ping: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return readDockerAPIError(resp)
	}
	return nil
}

// ImageForTemplate resolves the OCI image name for template.
func (r *Runtime) ImageForTemplate(tmpl domain.Template) (string, error) {
	img, ok := r.templateImages[tmpl]
	if !ok || img == "" {
		return "", domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("no image configured for template %q", tmpl))
	}
	return img, nil
}

type createContainerRequest struct {
	Image        string              `json:"Image"`
	User         string              `json:"User"`
	WorkingDir   string              `json:"WorkingDir"`
	Cmd          []string            `json:"Cmd"`
	Env          []string            `json:"Env,omitempty"`
	Labels       map[string]string   `json:"Labels"`
	AttachStdin  bool                `json:"AttachStdin"`
	AttachStdout bool                `json:"AttachStdout"`
	AttachStderr bool                `json:"AttachStderr"`
	OpenStdin    bool                `json:"OpenStdin"`
	Tty          bool                `json:"Tty"`
	HostConfig   createHostConfigReq `json:"HostConfig"`
}

type createHostConfigReq struct {
	Runtime        string            `json:"Runtime,omitempty"`
	ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
	CapDrop        []string          `json:"CapDrop"`
	SecurityOpt    []string          `json:"SecurityOpt"`
	NetworkMode    string            `json:"NetworkMode"`
	Memory         int64             `json:"Memory"`
	MemorySwap     int64             `json:"MemorySwap"`
	NanoCpus       int64             `json:"NanoCpus"`
	PidsLimit      *int64            `json:"PidsLimit"`
	Tmpfs          map[string]string `json:"Tmpfs"`
}

type createContainerResponse struct {
	ID       string   `json:"Id"`
	Warnings []string `json:"Warnings"`
}

func (r *Runtime) buildCreateRequest(spec runtime.SandboxSpec) (createContainerRequest, map[string]string, error) {
	if !domain.IsValidTemplate(spec.Template) {
		return createContainerRequest{}, nil, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("unsupported template %q", spec.Template))
	}
	image := strings.TrimSpace(spec.Image)
	if image == "" {
		var err error
		image, err = r.ImageForTemplate(spec.Template)
		if err != nil {
			return createContainerRequest{}, nil, err
		}
	}

	user := strings.TrimSpace(spec.User)
	if user == "" {
		user = runtime.DefaultUser
	}
	uid, gid := parseUIDGID(user)

	limits := spec.Limits
	defLimits := runtime.DefaultResourceLimits()
	if limits.MemoryBytes <= 0 {
		limits.MemoryBytes = defLimits.MemoryBytes
	}
	if limits.MemorySwapBytes <= 0 {
		limits.MemorySwapBytes = limits.MemoryBytes
	}
	if limits.NanoCPUs <= 0 {
		limits.NanoCPUs = defLimits.NanoCPUs
	}
	if limits.PidsLimit <= 0 {
		limits.PidsLimit = defLimits.PidsLimit
	}
	if limits.TmpfsSizeBytes <= 0 {
		limits.TmpfsSizeBytes = defLimits.TmpfsSizeBytes
	}
	if limits.WorkspaceQuotaBytes <= 0 {
		limits.WorkspaceQuotaBytes = defLimits.WorkspaceQuotaBytes
	}

	capDrop := append([]string(nil), spec.CapDrop...)
	if len(capDrop) == 0 {
		capDrop = []string{"ALL"}
	}

	securityOpts := make([]string, 0, 2)
	if spec.NoNewPrivileges {
		securityOpts = append(securityOpts, "no-new-privileges:true")
	}
	seccompOpt := r.seccompOpt
	if strings.TrimSpace(spec.SeccompProfile) != "" {
		var err error
		seccompOpt, err = resolveSeccompOption(spec.SeccompProfile)
		if err != nil {
			return createContainerRequest{}, nil, err
		}
	}
	if seccompOpt != "" {
		securityOpts = append(securityOpts, seccompOpt)
	}

	networkMode := strings.TrimSpace(spec.NetworkMode)
	if networkMode == "" {
		networkMode = "none"
	}

	labels := make(map[string]string, len(spec.Labels)+3)
	for k, v := range spec.Labels {
		labels[k] = v
	}
	labels[runtime.LabelManagedBy] = runtime.ManagedByValue
	labels[runtime.LabelTemplate] = string(spec.Template)

	env := make([]string, 0, len(spec.ProxyEnv)+2)
	env = append(env, "HOME=/tmp", "TMPDIR=/tmp")
	for k, v := range spec.ProxyEnv {
		env = append(env, k+"="+v)
	}

	pidsLimit := limits.PidsLimit
	tmpfs := map[string]string{
		"/tmp":       fmt.Sprintf("rw,noexec,nosuid,size=%d,mode=1777", limits.TmpfsSizeBytes),
		"/workspace": fmt.Sprintf("rw,nosuid,nodev,size=%d,uid=%s,gid=%s,mode=0755", limits.WorkspaceQuotaBytes, uid, gid),
	}

	req := createContainerRequest{
		Image:      image,
		User:       user,
		WorkingDir: "/workspace",
		Cmd:        []string{"sh", "-c", idleSandboxScript},
		Env:        env,
		Labels:     labels,
		HostConfig: createHostConfigReq{
			Runtime:        r.runtimeName,
			ReadonlyRootfs: spec.ReadOnlyRootfs,
			CapDrop:        capDrop,
			SecurityOpt:    securityOpts,
			NetworkMode:    networkMode,
			Memory:         limits.MemoryBytes,
			MemorySwap:     limits.MemorySwapBytes,
			NanoCpus:       limits.NanoCPUs,
			PidsLimit:      &pidsLimit,
			Tmpfs:          tmpfs,
		},
	}
	return req, labels, nil
}

func (r *Runtime) Create(ctx context.Context, spec runtime.SandboxSpec) (runtime.SandboxHandle, error) {
	reqBody, labels, err := r.buildCreateRequest(spec)
	if err != nil {
		return runtime.SandboxHandle{}, err
	}
	name := fmt.Sprintf("asb-%s-%s", sanitizeName(string(spec.Template)), uuid.NewString()[:12])
	endpoint := "/containers/create?name=" + url.QueryEscape(name)
	resp, err := r.doJSON(ctx, http.MethodPost, endpoint, reqBody)
	if err != nil {
		return runtime.SandboxHandle{}, fmt.Errorf("docker create container: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return runtime.SandboxHandle{}, readDockerAPIError(resp)
	}
	var out createContainerResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return runtime.SandboxHandle{}, fmt.Errorf("decode create container response: %w", err)
	}
	if out.ID == "" {
		return runtime.SandboxHandle{}, fmt.Errorf("docker returned empty container id")
	}
	return runtime.SandboxHandle{
		Ref:         out.ID,
		Template:    spec.Template,
		RuntimeName: r.runtimeName,
		Labels:      labels,
		CreatedAt:   time.Now().UTC(),
	}, nil
}

func (r *Runtime) Start(ctx context.Context, ref string) error {
	if strings.TrimSpace(ref) == "" {
		return domain.NewError(domain.ErrInvalidArgument, "sandbox ref is required")
	}
	resp, err := r.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(ref)+"/start", nil)
	if err != nil {
		return fmt.Errorf("docker start container %s: %w", ref, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
		return readDockerAPIError(resp)
	}
	return nil
}

type execCreateRequest struct {
	AttachStdin  bool     `json:"AttachStdin"`
	AttachStdout bool     `json:"AttachStdout"`
	AttachStderr bool     `json:"AttachStderr"`
	Tty          bool     `json:"Tty"`
	WorkingDir   string   `json:"WorkingDir,omitempty"`
	Env          []string `json:"Env,omitempty"`
	Cmd          []string `json:"Cmd"`
}

type execCreateResponse struct {
	ID string `json:"Id"`
}

type execStartRequest struct {
	Detach bool `json:"Detach"`
	Tty    bool `json:"Tty"`
}

type execInspectResponse struct {
	Running  bool `json:"Running"`
	ExitCode int  `json:"ExitCode"`
	Pid      int  `json:"Pid"`
}

type containerInspectResponse struct {
	State struct {
		Running   bool   `json:"Running"`
		OOMKilled bool   `json:"OOMKilled"`
		ExitCode  int    `json:"ExitCode"`
		Error     string `json:"Error"`
	} `json:"State"`
	HostConfig struct {
		Runtime        string `json:"Runtime"`
		ReadonlyRootfs bool   `json:"ReadonlyRootfs"`
		Memory         int64  `json:"Memory"`
		PidsLimit      *int64 `json:"PidsLimit"`
	} `json:"HostConfig"`
}

// ContainerSecurityState summarizes key OCI runtime security settings from Docker inspect.
type ContainerSecurityState struct {
	Running        bool
	OOMKilled      bool
	ReadonlyRootfs bool
	PidsLimit      int64
	MemoryBytes    int64
	Runtime        string
}

// InspectSecurity queries Docker container metadata for active security hardening checks.
func (r *Runtime) InspectSecurity(ctx context.Context, ref string) (ContainerSecurityState, error) {
	info, err := r.inspectContainer(ctx, ref)
	if err != nil {
		return ContainerSecurityState{}, err
	}
	var pids int64
	if info.HostConfig.PidsLimit != nil {
		pids = *info.HostConfig.PidsLimit
	}
	return ContainerSecurityState{
		Running:        info.State.Running,
		OOMKilled:      info.State.OOMKilled,
		ReadonlyRootfs: info.HostConfig.ReadonlyRootfs,
		PidsLimit:      pids,
		MemoryBytes:    info.HostConfig.Memory,
		Runtime:        info.HostConfig.Runtime,
	}, nil
}

func (r *Runtime) Exec(ctx context.Context, ref string, spec runtime.ExecSpec, sink runtime.OutputSink) (runtime.ExecResult, error) {
	if strings.TrimSpace(ref) == "" || len(spec.Command) == 0 {
		return runtime.ExecResult{}, domain.NewError(domain.ErrInvalidArgument, "sandbox ref and command are required")
	}

	execCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	pgidFile := "/tmp/.asb-" + uuid.NewString()[:12] + ".pgid"
	wrappedCmd := buildPGIDWrappedCommand(pgidFile, spec.Command)

	cwd := strings.TrimSpace(spec.Cwd)
	if cwd == "" {
		cwd = "/workspace"
	}
	env := make([]string, 0, len(spec.Env))
	for k, v := range spec.Env {
		env = append(env, k+"="+v)
	}

	startTime := time.Now()
	execID, err := r.createExec(execCtx, ref, execCreateRequest{
		AttachStdout: true,
		AttachStderr: true,
		WorkingDir:   cwd,
		Env:          env,
		Cmd:          wrappedCmd,
	})
	if err != nil {
		return runtime.ExecResult{}, err
	}

	// Start exec and stream multiplexed stdout/stderr frames.
	streamResp, err := r.doJSON(execCtx, http.MethodPost, "/exec/"+url.PathEscape(execID)+"/start", execStartRequest{
		Detach: false,
		Tty:    false,
	})
	if err != nil {
		if execCtx.Err() != nil {
			r.killProcessGroupBestEffort(ref, pgidFile)
			return canceledOrTimeoutResult(execCtx, ctx, time.Since(startTime)), nil
		}
		return runtime.ExecResult{}, fmt.Errorf("docker exec start: %w", err)
	}
	defer streamResp.Body.Close()

	if streamResp.StatusCode != http.StatusOK {
		return runtime.ExecResult{}, readDockerAPIError(streamResp)
	}

	if sink.OnStart != nil {
		pid := int64(0)
		if inspect, inspectErr := r.inspectExec(execCtx, execID); inspectErr == nil {
			pid = int64(inspect.Pid)
		}
		if err := sink.OnStart(pid); err != nil {
			r.killProcessGroupBestEffort(ref, pgidFile)
			return runtime.ExecResult{}, err
		}
	}

	// Close the stream body immediately on context cancellation so demuxDockerStream
	// unblocks without delay, then synchronously SIGKILL the sandbox process group
	// before Exec returns so callers never observe surviving child processes.
	var killed atomicBool
	stopWatch := context.AfterFunc(execCtx, func() {
		killed.Set()
		_ = streamResp.Body.Close()
	})

	var stderrTail bytes.Buffer
	wrappedSink := runtime.OutputSink{
		OnStart:  sink.OnStart,
		OnStdout: sink.OnStdout,
		OnStderr: func(chunk []byte) error {
			if stderrTail.Len() < 1024 {
				take := min(len(chunk), 1024-stderrTail.Len())
				stderrTail.Write(chunk[:take])
			}
			if sink.OnStderr != nil {
				return sink.OnStderr(chunk)
			}
			return nil
		},
	}

	stdoutBytes, stderrBytes, truncated, demuxErr := demuxDockerStream(streamResp.Body, spec.MaxOutputBytes, wrappedSink)
	stopWatch()

	if killed.Get() || execCtx.Err() != nil {
		r.killProcessGroupBestEffort(ref, pgidFile)
		res := canceledOrTimeoutResult(execCtx, ctx, time.Since(startTime))
		res.StdoutBytes = stdoutBytes
		res.StderrBytes = stderrBytes
		res.Truncated = truncated
		return res, nil
	}
	duration := time.Since(startTime)
	if demuxErr != nil {
		return runtime.ExecResult{}, fmt.Errorf("read docker exec stream: %w", demuxErr)
	}

	inspectCtx, inspectCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer inspectCancel()
	execInfo, err := r.inspectExec(inspectCtx, execID)
	if err != nil {
		return runtime.ExecResult{}, fmt.Errorf("inspect exec %s: %w", execID, err)
	}

	res := runtime.ExecResult{
		ExitCode:    execInfo.ExitCode,
		Status:      domain.ExecStatusExited,
		StdoutBytes: stdoutBytes,
		StderrBytes: stderrBytes,
		Truncated:   truncated,
		Duration:    duration,
	}
	if truncated {
		res.ErrorCode = domain.ErrOutputTruncated
	}

	if execInfo.ExitCode != 0 {
		cInfo, cErr := r.inspectContainer(inspectCtx, ref)
		hasInfo := cErr == nil

		// Detect cgroup v2 OOM kills first so memory OOM is never misclassified as
		// PIDS_EXHAUSTED. Covers both runc (exit 137 / memory.events oom_kill) and
		// gVisor runsc (State.OOMKilled=true with Docker exec exit 128 + WaitPID EOF).
		if r.detectOOMKilled(inspectCtx, ref, execInfo.ExitCode, cInfo, hasInfo) {
			res.Status = domain.ExecStatusOOMKilled
			res.ErrorCode = domain.ErrOOMKilled
		} else if res.ErrorCode == "" {
			// Detect cgroup v2 pids.max exhaustion (fork bomb) on non-OOM non-zero exit.
			if r.detectPidsExhausted(inspectCtx, ref, execInfo.ExitCode, cInfo, hasInfo, stderrTail.String()) {
				res.ErrorCode = domain.ErrPidsExhausted
			}
		}
	}
	return res, nil
}

func (r *Runtime) PutFile(ctx context.Context, ref, relPath string, src io.Reader, mode uint32) (int64, error) {
	cleanPath, err := cleanWorkspacePath(relPath)
	if err != nil {
		return 0, err
	}
	if mode == 0 {
		mode = 0o644
	}
	modeStr := fmt.Sprintf("%04o", mode&0o777)

	counting := &countingReader{r: src}
	var stderrBuf bytes.Buffer
	exitCode, err := r.runRawExecWithStdin(ctx, ref, []string{"sh", "-c", safePutFileScript, "_", cleanPath, modeStr}, counting, nil, &stderrBuf)
	if err != nil {
		return counting.n, err
	}
	if exitCode == 42 {
		return counting.n, domain.NewError(domain.ErrPathTraversal, fmt.Sprintf("symlink or path traversal blocked for %q", relPath))
	}
	if exitCode != 0 {
		return counting.n, fmt.Errorf("put file %q failed (exit %d): %s", cleanPath, exitCode, strings.TrimSpace(stderrBuf.String()))
	}
	return counting.n, nil
}

func (r *Runtime) GetFile(ctx context.Context, ref, relPath string, dst io.Writer) (int64, error) {
	cleanPath, err := cleanWorkspacePath(relPath)
	if err != nil {
		return 0, err
	}
	var stderrBuf bytes.Buffer
	var written int64
	res, err := r.execSimple(ctx, ref, []string{"sh", "-c", safeGetFileScript, "_", cleanPath}, runtime.OutputSink{
		OnStdout: func(chunk []byte) error {
			n, wErr := dst.Write(chunk)
			written += int64(n)
			return wErr
		},
		OnStderr: func(chunk []byte) error {
			stderrBuf.Write(chunk)
			return nil
		},
	})
	if err != nil {
		return written, err
	}
	switch res.ExitCode {
	case 0:
		return written, nil
	case 42:
		return written, domain.NewError(domain.ErrPathTraversal, fmt.Sprintf("symlink or path traversal blocked for %q", relPath))
	case 44:
		return written, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("file %q not found", cleanPath))
	default:
		return written, fmt.Errorf("get file %q failed (exit %d): %s", cleanPath, res.ExitCode, strings.TrimSpace(stderrBuf.String()))
	}
}

func (r *Runtime) SnapshotWorkspace(ctx context.Context, ref string, w io.Writer) (int64, error) {
	var stderrBuf bytes.Buffer
	var written int64
	res, err := r.execSimple(ctx, ref, []string{"tar", "-cf", "-", "-C", "/workspace", "."}, runtime.OutputSink{
		OnStdout: func(chunk []byte) error {
			n, wErr := w.Write(chunk)
			written += int64(n)
			return wErr
		},
		OnStderr: func(chunk []byte) error {
			stderrBuf.Write(chunk)
			return nil
		},
	})
	if err != nil {
		return written, err
	}
	if res.ExitCode != 0 {
		return written, fmt.Errorf("snapshot workspace failed (exit %d): %s", res.ExitCode, strings.TrimSpace(stderrBuf.String()))
	}
	return written, nil
}

func (r *Runtime) RestoreWorkspace(ctx context.Context, ref string, src io.Reader) (int64, error) {
	counting := &countingReader{r: src}
	var stderrBuf bytes.Buffer
	exitCode, err := r.runRawExecWithStdin(ctx, ref, []string{"tar", "-xf", "-", "--no-same-owner", "-C", "/workspace"}, counting, nil, &stderrBuf)
	if err != nil {
		return counting.n, err
	}
	if exitCode != 0 {
		return counting.n, fmt.Errorf("restore workspace failed (exit %d): %s", exitCode, strings.TrimSpace(stderrBuf.String()))
	}
	return counting.n, nil
}

func (r *Runtime) Destroy(ctx context.Context, ref string) error {
	if strings.TrimSpace(ref) == "" {
		return nil
	}
	r.cgroupMu.Lock()
	delete(r.seenOOMKills, ref)
	delete(r.seenPidsMax, ref)
	r.cgroupMu.Unlock()
	for {
		resp, err := r.doJSON(ctx, http.MethodDelete, "/containers/"+url.PathEscape(ref)+"?force=true&v=true", nil)
		if err != nil {
			return fmt.Errorf("docker remove container %s: %w", ref, err)
		}
		statusCode := resp.StatusCode
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()

		if statusCode == http.StatusNoContent || statusCode == http.StatusOK || statusCode == http.StatusNotFound {
			return nil
		}
		if statusCode == http.StatusConflict && strings.Contains(strings.ToLower(string(body)), "already in progress") {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
				continue
			}
		}
		return fmt.Errorf("docker remove container %s failed (status %d): %s", ref, statusCode, strings.TrimSpace(string(body)))
	}
}

type listContainerItem struct {
	ID      string            `json:"Id"`
	Labels  map[string]string `json:"Labels"`
	Created int64             `json:"Created"`
}

func (r *Runtime) ListManaged(ctx context.Context, matchLabels map[string]string) ([]runtime.SandboxHandle, error) {
	labelFilters := make([]string, 0, len(matchLabels)+1)
	hasManagedBy := false
	for k, v := range matchLabels {
		if k == runtime.LabelManagedBy {
			hasManagedBy = true
		}
		labelFilters = append(labelFilters, k+"="+v)
	}
	if !hasManagedBy {
		labelFilters = append(labelFilters, runtime.LabelManagedBy+"="+runtime.ManagedByValue)
	}
	filtersJSON, err := json.Marshal(map[string][]string{"label": labelFilters})
	if err != nil {
		return nil, err
	}
	endpoint := "/containers/json?all=true&filters=" + url.QueryEscape(string(filtersJSON))
	resp, err := r.doJSON(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("docker list containers: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, readDockerAPIError(resp)
	}

	var items []listContainerItem
	if err := json.NewDecoder(resp.Body).Decode(&items); err != nil {
		return nil, fmt.Errorf("decode docker list containers: %w", err)
	}
	handles := make([]runtime.SandboxHandle, 0, len(items))
	for _, item := range items {
		handles = append(handles, runtime.SandboxHandle{
			Ref:         item.ID,
			Template:    domain.Template(item.Labels[runtime.LabelTemplate]),
			RuntimeName: r.runtimeName,
			Labels:      item.Labels,
			CreatedAt:   time.Unix(item.Created, 0).UTC(),
		})
	}
	return handles, nil
}

func (r *Runtime) execSimple(ctx context.Context, ref string, cmd []string, sink runtime.OutputSink) (runtime.ExecResult, error) {
	execID, err := r.createExec(ctx, ref, execCreateRequest{
		AttachStdout: true,
		AttachStderr: true,
		WorkingDir:   "/workspace",
		Cmd:          cmd,
	})
	if err != nil {
		return runtime.ExecResult{}, err
	}
	resp, err := r.doJSON(ctx, http.MethodPost, "/exec/"+url.PathEscape(execID)+"/start", execStartRequest{Detach: false, Tty: false})
	if err != nil {
		return runtime.ExecResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return runtime.ExecResult{}, readDockerAPIError(resp)
	}
	stdoutBytes, stderrBytes, truncated, err := demuxDockerStream(resp.Body, 0, sink)
	if err != nil {
		return runtime.ExecResult{}, err
	}
	inspect, err := r.inspectExec(ctx, execID)
	if err != nil {
		return runtime.ExecResult{}, err
	}
	return runtime.ExecResult{
		ExitCode:    inspect.ExitCode,
		Status:      domain.ExecStatusExited,
		StdoutBytes: stdoutBytes,
		StderrBytes: stderrBytes,
		Truncated:   truncated,
	}, nil
}

func (r *Runtime) runRawExecWithStdin(ctx context.Context, ref string, cmd []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	execID, err := r.createExec(ctx, ref, execCreateRequest{
		AttachStdin:  true,
		AttachStdout: true,
		AttachStderr: true,
		WorkingDir:   "/workspace",
		Cmd:          cmd,
	})
	if err != nil {
		return -1, err
	}
	conn, err := r.dialRaw(ctx)
	if err != nil {
		return -1, fmt.Errorf("dial docker for exec stdin: %w", err)
	}
	defer conn.Close()

	stopWatch := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopWatch()

	bodyBytes, _ := json.Marshal(execStartRequest{Detach: false, Tty: false})
	reqPath := r.apiPrefix + "/exec/" + url.PathEscape(execID) + "/start"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker"+reqPath, bytes.NewReader(bodyBytes))
	if err != nil {
		return -1, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "tcp")
	req.ContentLength = int64(len(bodyBytes))

	if err := req.Write(conn); err != nil {
		return -1, fmt.Errorf("write upgraded exec request: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return -1, fmt.Errorf("read upgraded exec response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols && resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		return -1, readDockerAPIError(resp)
	}

	stdinErrCh := make(chan error, 1)
	go func() {
		var copyErr error
		if stdin != nil {
			_, copyErr = io.Copy(conn, stdin)
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		stdinErrCh <- copyErr
	}()

	sink := runtime.OutputSink{}
	if stdout != nil {
		sink.OnStdout = func(b []byte) error { _, e := stdout.Write(b); return e }
	}
	if stderr != nil {
		sink.OnStderr = func(b []byte) error { _, e := stderr.Write(b); return e }
	}
	_, _, _, demuxErr := demuxDockerStream(br, 0, sink)
	stdinErr := <-stdinErrCh
	if demuxErr != nil {
		return -1, demuxErr
	}
	if stdinErr != nil && !errors.Is(stdinErr, net.ErrClosed) {
		return -1, stdinErr
	}

	inspectCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	inspect, err := r.inspectExec(inspectCtx, execID)
	if err != nil {
		return -1, err
	}
	return inspect.ExitCode, nil
}

func (r *Runtime) createExec(ctx context.Context, ref string, req execCreateRequest) (string, error) {
	resp, err := r.doJSON(ctx, http.MethodPost, "/containers/"+url.PathEscape(ref)+"/exec", req)
	if err != nil {
		return "", fmt.Errorf("docker exec create: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return "", readDockerAPIError(resp)
	}
	var out execCreateResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("decode exec create response: %w", err)
	}
	if out.ID == "" {
		return "", fmt.Errorf("docker returned empty exec id")
	}
	return out.ID, nil
}

func (r *Runtime) inspectExec(ctx context.Context, execID string) (execInspectResponse, error) {
	resp, err := r.doJSON(ctx, http.MethodGet, "/exec/"+url.PathEscape(execID)+"/json", nil)
	if err != nil {
		return execInspectResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return execInspectResponse{}, readDockerAPIError(resp)
	}
	var out execInspectResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return execInspectResponse{}, err
	}
	return out, nil
}

func (r *Runtime) inspectContainer(ctx context.Context, ref string) (containerInspectResponse, error) {
	resp, err := r.doJSON(ctx, http.MethodGet, "/containers/"+url.PathEscape(ref)+"/json", nil)
	if err != nil {
		return containerInspectResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return containerInspectResponse{}, readDockerAPIError(resp)
	}
	var out containerInspectResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return containerInspectResponse{}, err
	}
	return out, nil
}

func (r *Runtime) detectOOMKilled(ctx context.Context, ref string, execExitCode int, cInfo containerInspectResponse, hasInfo bool) bool {
	if hasInfo && cInfo.State.OOMKilled {
		return true
	}
	// On runc (or when PID 1 survives an exec-level OOM kill), inspect cgroup v2
	// memory.events oom_kill delta on SIGKILL (137) or gVisor WaitPID EOF (128).
	if execExitCode == 137 || execExitCode == 128 {
		if !hasInfo || cInfo.State.Running {
			if count, ok := r.readCgroupEventCounter(ctx, ref, "/sys/fs/cgroup/memory.events", "oom_kill"); ok && count > 0 {
				r.cgroupMu.Lock()
				prev := r.seenOOMKills[ref]
				if count > prev {
					r.seenOOMKills[ref] = count
					r.cgroupMu.Unlock()
					return true
				}
				r.cgroupMu.Unlock()
			}
		}
	}
	return false
}

func (r *Runtime) detectPidsExhausted(ctx context.Context, ref string, execExitCode int, cInfo containerInspectResponse, hasInfo bool, stderrSnippet string) bool {
	// Never misclassify an OOM-killed container as PIDS_EXHAUSTED.
	if hasInfo && cInfo.State.OOMKilled {
		return false
	}
	if !hasInfo || cInfo.State.Running {
		if count, ok := r.readCgroupEventCounter(ctx, ref, "/sys/fs/cgroup/pids.events", "max"); ok && count > 0 {
			r.cgroupMu.Lock()
			prev := r.seenPidsMax[ref]
			if count > prev {
				r.seenPidsMax[ref] = count
				r.cgroupMu.Unlock()
				return true
			}
			r.cgroupMu.Unlock()
		}
	}
	lower := strings.ToLower(stderrSnippet)
	if strings.Contains(lower, "can't fork") ||
		strings.Contains(lower, "cannot fork") ||
		strings.Contains(lower, "resource temporarily unavailable") ||
		strings.Contains(lower, "fork: retry") ||
		strings.Contains(lower, "unable to fork") ||
		strings.Contains(lower, "failed to create new os thread") {
		return true
	}
	if r.runtimeName == "runsc" {
		// Under gVisor (runsc), host cgroup pids.max is not exposed inside guest
		// /sys/fs/cgroup/pids.events. Two deterministic non-OOM failure modes occur:
		// 1) BusyBox/ash fork/exec fails with ENOMEM ("sh: Out of memory") and exit 126
		//    while State.OOMKilled remains false.
		if strings.Contains(lower, "sh: out of memory") ||
			strings.Contains(lower, "ash: out of memory") ||
			(execExitCode == 126 && strings.Contains(lower, "out of memory")) {
			return true
		}
		// 2) The gVisor sentry itself hits host cgroup pids.max while spawning OS
		//    threads and aborts with a non-OOM/non-SIGKILL exit code (typically 2),
		//    surfacing to Docker exec as exit 128 + "containerManager.WaitPID ... EOF".
		if execExitCode == 128 &&
			strings.Contains(lower, "waitpid") &&
			strings.Contains(lower, "eof") &&
			hasInfo && !cInfo.State.Running && !cInfo.State.OOMKilled && cInfo.State.ExitCode != 137 &&
			cInfo.HostConfig.PidsLimit != nil && *cInfo.HostConfig.PidsLimit > 0 {
			return true
		}
	}
	return false
}

func (r *Runtime) readCgroupEventCounter(ctx context.Context, ref, filePath, key string) (int64, bool) {
	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var out bytes.Buffer
	res, err := r.execSimple(readCtx, ref, []string{"cat", filePath}, runtime.OutputSink{
		OnStdout: func(b []byte) error { out.Write(b); return nil },
	})
	if err != nil || res.ExitCode != 0 {
		return 0, false
	}
	for _, line := range strings.Split(out.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == key {
			if n, parseErr := strconv.ParseInt(fields[1], 10, 64); parseErr == nil {
				return n, true
			}
		}
	}
	return 0, false
}

func (r *Runtime) killProcessGroupBestEffort(ref, pgidFile string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	execID, err := r.createExec(ctx, ref, execCreateRequest{
		WorkingDir: "/workspace",
		Cmd:        []string{"sh", "-c", execKillPGIDScript, "_", pgidFile},
	})
	if err != nil {
		return
	}
	resp, err := r.doJSON(ctx, http.MethodPost, "/exec/"+url.PathEscape(execID)+"/start", execStartRequest{Detach: false, Tty: false})
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func (r *Runtime) doJSON(ctx context.Context, method, endpoint string, payload any) (*http.Response, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.baseURL+r.apiPrefix+endpoint, body)
	if err != nil {
		return nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return r.httpClient.Do(req)
}

func readDockerAPIError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var parsed struct {
		Message string `json:"message"`
	}
	msg := strings.TrimSpace(string(body))
	if json.Unmarshal(body, &parsed) == nil && parsed.Message != "" {
		msg = parsed.Message
	}
	if resp.StatusCode == http.StatusNotFound {
		return domain.NewError(domain.ErrSessionNotActive, fmt.Sprintf("docker resource not found: %s", msg))
	}
	return fmt.Errorf("docker API status %d: %s", resp.StatusCode, msg)
}

// demuxDockerStream reads Docker's standard 8-byte multiplexed stdout/stderr frames
// (non-TTY mode), enforcing an optional total maxBytes cap while draining remaining
// frames cleanly so the container exec does not block on a full pipe.
func demuxDockerStream(r io.Reader, maxBytes int64, sink runtime.OutputSink) (stdoutBytes, stderrBytes int64, truncated bool, err error) {
	var hdr [8]byte
	var buf []byte
	var totalWritten int64

	for {
		_, readErr := io.ReadFull(r, hdr[:])
		if errors.Is(readErr, io.EOF) {
			return stdoutBytes, stderrBytes, truncated, nil
		}
		if readErr != nil {
			if errors.Is(readErr, io.ErrUnexpectedEOF) {
				return stdoutBytes, stderrBytes, truncated, nil
			}
			return stdoutBytes, stderrBytes, truncated, readErr
		}

		streamType := hdr[0]
		frameLen := int(binary.BigEndian.Uint32(hdr[4:8]))
		if frameLen == 0 {
			continue
		}
		if cap(buf) < frameLen {
			buf = make([]byte, frameLen)
		}
		payload := buf[:frameLen]
		if _, err := io.ReadFull(r, payload); err != nil {
			return stdoutBytes, stderrBytes, truncated, err
		}

		toEmit := payload
		if maxBytes > 0 {
			remaining := maxBytes - totalWritten
			if remaining <= 0 {
				truncated = true
				continue
			}
			if int64(len(toEmit)) > remaining {
				toEmit = toEmit[:remaining]
				truncated = true
			}
		}

		switch streamType {
		case 1: // stdout
			stdoutBytes += int64(len(toEmit))
			totalWritten += int64(len(toEmit))
			if sink.OnStdout != nil && len(toEmit) > 0 {
				if err := sink.OnStdout(toEmit); err != nil {
					return stdoutBytes, stderrBytes, truncated, err
				}
			}
		case 2: // stderr
			stderrBytes += int64(len(toEmit))
			totalWritten += int64(len(toEmit))
			if sink.OnStderr != nil && len(toEmit) > 0 {
				if err := sink.OnStderr(toEmit); err != nil {
					return stdoutBytes, stderrBytes, truncated, err
				}
			}
		default:
			// Ignore stdin/system stream types (0/3).
		}
	}
}

func buildPGIDWrappedCommand(pgidFile string, command []string) []string {
	args := make([]string, 0, len(command)+5)
	args = append(args, "sh", "-c", execPGIDWrapperScript, "_", pgidFile)
	args = append(args, command...)
	return args
}

func canceledOrTimeoutResult(execCtx, parentCtx context.Context, duration time.Duration) runtime.ExecResult {
	if errors.Is(execCtx.Err(), context.DeadlineExceeded) && parentCtx.Err() == nil {
		return runtime.ExecResult{
			ExitCode:  -1,
			Status:    domain.ExecStatusTimedOut,
			Duration:  duration,
			ErrorCode: domain.ErrTimeout,
		}
	}
	return runtime.ExecResult{
		ExitCode: -1,
		Status:   domain.ExecStatusCanceled,
		Duration: duration,
	}
}

func parseUIDGID(user string) (string, string) {
	uid, gid, ok := strings.Cut(user, ":")
	if !ok || strings.TrimSpace(uid) == "" {
		uid = "65532"
	}
	if strings.TrimSpace(gid) == "" {
		gid = uid
	}
	if _, err := strconv.Atoi(uid); err != nil {
		uid = "65532"
	}
	if _, err := strconv.Atoi(gid); err != nil {
		gid = "65532"
	}
	return uid, gid
}

func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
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

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type atomicBool struct {
	mu sync.Mutex
	v  bool
}

func (b *atomicBool) Set() {
	b.mu.Lock()
	b.v = true
	b.mu.Unlock()
}

func (b *atomicBool) Get() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.v
}
