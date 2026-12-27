package runtime

import (
	"context"
	"io"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
)

const (
	LabelManagedBy = "managed-by"
	LabelNodeID    = "node-id"
	LabelTemplate  = "template"
	LabelSessionID = "session-id"

	ManagedByValue = "agent-sandbox"

	DefaultUser                = "65532:65532"
	DefaultMemoryBytes         = int64(512 * 1024 * 1024)
	DefaultNanoCPUs            = int64(1_000_000_000)
	DefaultPidsLimit           = int64(64)
	DefaultTmpfsSizeBytes      = int64(64 * 1024 * 1024)
	DefaultWorkspaceQuotaBytes = int64(512 * 1024 * 1024)
)

// RuntimeInfo describes the underlying isolation driver capabilities.
// It distinguishes production gVisor (runsc) from local dev runc or in-memory fake,
// while leaving room for future microVM drivers (e.g., Firecracker).
type RuntimeInfo struct {
	DriverName       string
	OCIHandler       string
	KernelIsolation  bool
	SupportsSnapshot bool
}

// ResourceLimits enforces cgroup v2 and filesystem quotas for a sandbox instance.
type ResourceLimits struct {
	MemoryBytes         int64
	MemorySwapBytes     int64
	NanoCPUs            int64
	PidsLimit           int64
	TmpfsSizeBytes      int64
	WorkspaceQuotaBytes int64
}

// DefaultResourceLimits returns hardened production defaults matching Section 5.5.
func DefaultResourceLimits() ResourceLimits {
	return ResourceLimits{
		MemoryBytes:         DefaultMemoryBytes,
		MemorySwapBytes:     DefaultMemoryBytes, // Disable swap (MemorySwap == Memory).
		NanoCPUs:            DefaultNanoCPUs,
		PidsLimit:           DefaultPidsLimit,
		TmpfsSizeBytes:      DefaultTmpfsSizeBytes,
		WorkspaceQuotaBytes: DefaultWorkspaceQuotaBytes,
	}
}

// SandboxSpec defines immutable creation parameters for an isolated sandbox instance.
type SandboxSpec struct {
	Template        domain.Template
	Image           string
	User            string
	ReadOnlyRootfs  bool
	CapDrop         []string
	NoNewPrivileges bool
	SeccompProfile  string
	NetworkMode     string
	EgressPolicy    domain.EgressPolicy
	ProxyEnv        map[string]string
	Limits          ResourceLimits
	Labels          map[string]string
}

// DefaultSandboxSpec constructs a hardened SandboxSpec for template.
func DefaultSandboxSpec(template domain.Template, nodeID string) SandboxSpec {
	return SandboxSpec{
		Template:        template,
		User:            DefaultUser,
		ReadOnlyRootfs:  true,
		CapDrop:         []string{"ALL"},
		NoNewPrivileges: true,
		NetworkMode:     "none",
		EgressPolicy:    domain.DefaultEgressPolicy(),
		Limits:          DefaultResourceLimits(),
		Labels: map[string]string{
			LabelManagedBy: ManagedByValue,
			LabelNodeID:    nodeID,
			LabelTemplate:  string(template),
		},
	}
}

// SandboxHandle identifies a created or running sandbox instance on a node.
type SandboxHandle struct {
	Ref         string
	Template    domain.Template
	RuntimeName string
	Labels      map[string]string
	CreatedAt   time.Time
}

// ExecSpec describes a command execution inside a running sandbox.
type ExecSpec struct {
	ExecID         string
	Command        []string
	Cwd            string
	Env            map[string]string
	Timeout        time.Duration
	MaxOutputBytes int64
}

// OutputSink receives real-time lifecycle and stdout/stderr chunks during Exec.
type OutputSink struct {
	OnStart  func(pid int64) error
	OnStdout func(chunk []byte) error
	OnStderr func(chunk []byte) error
}

// ExecResult summarizes the final outcome of a sandbox command execution.
type ExecResult struct {
	ExitCode    int
	Status      domain.ExecStatus
	StdoutBytes int64
	StderrBytes int64
	Truncated   bool
	Duration    time.Duration
	ErrorCode   domain.ErrorCode
}

// SandboxRuntime is the driver abstraction implemented by FakeRuntime (M0),
// Docker/gVisor runsc driver (M1), and future microVM drivers (e.g., Firecracker).
type SandboxRuntime interface {
	Info() RuntimeInfo
	Create(ctx context.Context, spec SandboxSpec) (SandboxHandle, error)
	Start(ctx context.Context, ref string) error
	Exec(ctx context.Context, ref string, spec ExecSpec, sink OutputSink) (ExecResult, error)
	PutFile(ctx context.Context, ref, relPath string, r io.Reader, mode uint32) (int64, error)
	GetFile(ctx context.Context, ref, relPath string, w io.Writer) (int64, error)
	SnapshotWorkspace(ctx context.Context, ref string, w io.Writer) (int64, error)
	RestoreWorkspace(ctx context.Context, ref string, r io.Reader) (int64, error)
	Destroy(ctx context.Context, ref string) error
	ListManaged(ctx context.Context, matchLabels map[string]string) ([]SandboxHandle, error)
}
