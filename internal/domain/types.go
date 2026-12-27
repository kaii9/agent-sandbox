package domain

import (
	"fmt"
	"strings"
	"time"
)

// Template identifies a pre-built sandbox runtime image template supported in v1.
type Template string

const (
	TemplatePython3    Template = "python3"
	TemplateNode22     Template = "node22"
	TemplateGo125      Template = "go1.25"
	TemplateBashAlpine Template = "bash-alpine"
)

// ValidTemplates returns all supported v1 sandbox templates.
func ValidTemplates() []Template {
	return []Template{
		TemplatePython3,
		TemplateNode22,
		TemplateGo125,
		TemplateBashAlpine,
	}
}

// IsValidTemplate reports whether t is a supported v1 sandbox template.
func IsValidTemplate(t Template) bool {
	switch t {
	case TemplatePython3, TemplateNode22, TemplateGo125, TemplateBashAlpine:
		return true
	default:
		return false
	}
}

// SessionState enumerates the persisted lifecycle states of a sandbox session.
type SessionState string

const (
	SessionStateCreating   SessionState = "CREATING"
	SessionStateActive     SessionState = "ACTIVE"
	SessionStatePausing    SessionState = "PAUSING"
	SessionStatePaused     SessionState = "PAUSED"
	SessionStateResuming   SessionState = "RESUMING"
	SessionStateDestroying SessionState = "DESTROYING"
	SessionStateDestroyed  SessionState = "DESTROYED"
	SessionStateFailed     SessionState = "FAILED"
)

// IsValidSessionState reports whether s is a defined session state.
func IsValidSessionState(s SessionState) bool {
	switch s {
	case SessionStateCreating,
		SessionStateActive,
		SessionStatePausing,
		SessionStatePaused,
		SessionStateResuming,
		SessionStateDestroying,
		SessionStateDestroyed,
		SessionStateFailed:
		return true
	default:
		return false
	}
}

// IsTerminalSessionState reports whether a session can no longer serve executions.
func IsTerminalSessionState(s SessionState) bool {
	return s == SessionStateDestroyed || s == SessionStateFailed
}

// CanTransitionSessionState checks whether transitioning from -> to is permitted
// by the Control Plane state machine.
func CanTransitionSessionState(from, to SessionState) bool {
	switch from {
	case SessionStateCreating:
		return to == SessionStateActive || to == SessionStateDestroying || to == SessionStateFailed
	case SessionStateActive:
		return to == SessionStatePausing || to == SessionStateDestroying || to == SessionStateFailed
	case SessionStatePausing:
		return to == SessionStatePaused || to == SessionStateActive || to == SessionStateDestroying || to == SessionStateFailed
	case SessionStatePaused:
		return to == SessionStateResuming || to == SessionStateDestroying || to == SessionStateFailed
	case SessionStateResuming:
		return to == SessionStateActive || to == SessionStatePaused || to == SessionStateDestroying || to == SessionStateFailed
	case SessionStateDestroying:
		return to == SessionStateDestroyed || to == SessionStateFailed
	case SessionStateFailed:
		return to == SessionStateDestroying
	case SessionStateDestroyed:
		return false
	default:
		return false
	}
}

// SessionSource records whether a session's container came from the warm pool or cold start.
type SessionSource string

const (
	SessionSourceWarmPool SessionSource = "warm_pool"
	SessionSourceCold     SessionSource = "cold"
)

// IsValidSessionSource reports whether src is a known allocation source.
func IsValidSessionSource(src SessionSource) bool {
	return src == SessionSourceWarmPool || src == SessionSourceCold
}

// NodeStatus represents a sandbox node's scheduling health.
type NodeStatus string

const (
	NodeStatusReady    NodeStatus = "READY"
	NodeStatusDraining NodeStatus = "DRAINING"
	NodeStatusOffline  NodeStatus = "OFFLINE"
)

// IsValidNodeStatus reports whether status is a valid node status.
func IsValidNodeStatus(status NodeStatus) bool {
	switch status {
	case NodeStatusReady, NodeStatusDraining, NodeStatusOffline:
		return true
	default:
		return false
	}
}

// ExecStatus enumerates execution run outcomes.
type ExecStatus string

const (
	ExecStatusRunning   ExecStatus = "RUNNING"
	ExecStatusExited    ExecStatus = "EXITED"
	ExecStatusTimedOut  ExecStatus = "TIMED_OUT"
	ExecStatusCanceled  ExecStatus = "CANCELED"
	ExecStatusOOMKilled ExecStatus = "OOM_KILLED"
	ExecStatusFailed    ExecStatus = "FAILED"
)

// IsValidExecStatus reports whether s is a valid execution status.
func IsValidExecStatus(s ExecStatus) bool {
	switch s {
	case ExecStatusRunning,
		ExecStatusExited,
		ExecStatusTimedOut,
		ExecStatusCanceled,
		ExecStatusOOMKilled,
		ExecStatusFailed:
		return true
	default:
		return false
	}
}

// EgressMode controls outbound network policy for a sandbox session.
type EgressMode string

const (
	EgressModeDenyAll   EgressMode = "deny_all"
	EgressModeAllowlist EgressMode = "allowlist"
)

// EgressPolicy specifies per-session egress firewalling rules.
type EgressPolicy struct {
	Mode           EgressMode `json:"mode"`
	AllowedDomains []string   `json:"allowed_domains,omitempty"`
	AllowedPorts   []int      `json:"allowed_ports,omitempty"`
}

// DefaultEgressPolicy returns the fail-closed default policy ("deny_all").
func DefaultEgressPolicy() EgressPolicy {
	return EgressPolicy{Mode: EgressModeDenyAll}
}

// NormalizeAndValidate canonicalizes an EgressPolicy and enforces security invariants
// (only ports 80/443 permitted in allowlist mode, non-empty normalized domains).
func (p EgressPolicy) NormalizeAndValidate() (EgressPolicy, error) {
	mode := p.Mode
	if mode == "" {
		mode = EgressModeDenyAll
	}
	switch mode {
	case EgressModeDenyAll:
		if len(p.AllowedDomains) > 0 || len(p.AllowedPorts) > 0 {
			return EgressPolicy{}, NewError(ErrInvalidArgument, "deny_all egress policy must not specify allowed_domains or allowed_ports")
		}
		return EgressPolicy{Mode: EgressModeDenyAll}, nil
	case EgressModeAllowlist:
		if len(p.AllowedDomains) == 0 {
			return EgressPolicy{}, NewError(ErrInvalidArgument, "allowlist egress policy requires at least one allowed domain")
		}
		domains := make([]string, 0, len(p.AllowedDomains))
		seenDomain := make(map[string]struct{}, len(p.AllowedDomains))
		for _, raw := range p.AllowedDomains {
			d := strings.ToLower(strings.TrimSpace(raw))
			d = strings.TrimSuffix(d, ".")
			if d == "" || strings.ContainsAny(d, " /\\:@") {
				return EgressPolicy{}, NewError(ErrInvalidArgument, fmt.Sprintf("invalid allowed domain %q", raw))
			}
			if _, dup := seenDomain[d]; dup {
				continue
			}
			seenDomain[d] = struct{}{}
			domains = append(domains, d)
		}
		ports := p.AllowedPorts
		if len(ports) == 0 {
			ports = []int{80, 443}
		}
		normalizedPorts := make([]int, 0, len(ports))
		seenPort := make(map[int]struct{}, len(ports))
		for _, port := range ports {
			if port != 80 && port != 443 {
				return EgressPolicy{}, NewError(ErrInvalidArgument, fmt.Sprintf("egress port %d is not permitted (only 80 and 443 are allowed)", port))
			}
			if _, dup := seenPort[port]; dup {
				continue
			}
			seenPort[port] = struct{}{}
			normalizedPorts = append(normalizedPorts, port)
		}
		return EgressPolicy{
			Mode:           EgressModeAllowlist,
			AllowedDomains: domains,
			AllowedPorts:   normalizedPorts,
		}, nil
	default:
		return EgressPolicy{}, NewError(ErrInvalidArgument, fmt.Sprintf("unsupported egress mode %q", mode))
	}
}

// WarmSlotSummary describes per-template warm pool availability reported by a node.
type WarmSlotSummary struct {
	Available int `json:"available"`
	TargetMin int `json:"target_min"`
	TargetMax int `json:"target_max"`
}

// Node represents a registered sandbox execution node in the Control Plane.
type Node struct {
	NodeID          string                     `json:"node_id"`
	GRPCAddr        string                     `json:"grpc_addr"`
	Status          NodeStatus                 `json:"status"`
	WarmSlots       map[string]WarmSlotSummary `json:"warm_slots"`
	ActiveSessions  int                        `json:"active_sessions"`
	MaxSessions     int                        `json:"max_sessions"`
	CPUUsagePct     float64                    `json:"cpu_usage_pct"`
	MemUsagePct     float64                    `json:"mem_usage_pct"`
	LastHeartbeatAt time.Time                  `json:"last_heartbeat_at"`
	UpdatedAt       time.Time                  `json:"updated_at"`
}

// Session represents a stateful multi-tenant sandbox session tracked in PostgreSQL.
type Session struct {
	SessionID      string        `json:"session_id"`
	TenantID       string        `json:"tenant_id"`
	Template       Template      `json:"template"`
	State          SessionState  `json:"state"`
	NodeID         string        `json:"node_id,omitempty"`
	SandboxRef     string        `json:"sandbox_ref,omitempty"`
	LeaseToken     string        `json:"lease_token,omitempty"`
	LeaseExpiresAt *time.Time    `json:"lease_expires_at,omitempty"`
	EgressPolicy   EgressPolicy  `json:"egress_policy"`
	SnapshotKey    string        `json:"snapshot_key,omitempty"`
	SnapshotSHA256 string        `json:"snapshot_sha256,omitempty"`
	ColdStartMS    int64         `json:"cold_start_ms"`
	Source         SessionSource `json:"source,omitempty"`
	IdleTimeoutSec int           `json:"idle_timeout_sec"`
	TTLSec         int           `json:"ttl_sec"`
	CreatedAt      time.Time     `json:"created_at"`
	LastActiveAt   time.Time     `json:"last_active_at"`
	UpdatedAt      time.Time     `json:"updated_at"`
}

// ExecRun records a single command execution inside a session.
type ExecRun struct {
	ExecID      string     `json:"exec_id"`
	SessionID   string     `json:"session_id"`
	TenantID    string     `json:"tenant_id"`
	Command     []string   `json:"command"`
	Status      ExecStatus `json:"status"`
	ExitCode    *int       `json:"exit_code,omitempty"`
	StdoutBytes int64      `json:"stdout_bytes"`
	StderrBytes int64      `json:"stderr_bytes"`
	Truncated   bool       `json:"truncated"`
	DurationMS  int64      `json:"duration_ms"`
	ErrorCode   ErrorCode  `json:"error_code,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
}

// IdempotencyRecord persists an idempotent request fingerprint bound to a
// session_id. Replay always reads authoritative live state from `sessions`.
type IdempotencyRecord struct {
	TenantID       string    `json:"tenant_id"`
	IdempotencyKey string    `json:"idempotency_key"`
	RequestHash    string    `json:"request_hash"`
	SessionID      string    `json:"session_id"`
	ExpiresAt      time.Time `json:"expires_at"`
}
