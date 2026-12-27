package store

import (
	"context"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
)

// ClaimState describes the outcome of an atomic session lease claim attempt.
type ClaimState string

const (
	ClaimAcquired      ClaimState = "acquired"
	ClaimAlreadyLeased ClaimState = "already_leased"
	ClaimStateMismatch ClaimState = "state_mismatch"
	ClaimTerminal      ClaimState = "terminal"
	ClaimNotFound      ClaimState = "not_found"
)

// CreateSessionParams holds inputs for creating a new session (optionally idempotent).
type CreateSessionParams struct {
	SessionID      string
	TenantID       string
	Template       domain.Template
	EgressPolicy   domain.EgressPolicy
	IdleTimeoutSec int
	TTLSec         int
	IdempotencyKey string
	RequestHash    string
	IdempotencyTTL time.Duration
	Now            time.Time
}

// ClaimSessionParams controls an atomic Lease Claim / Takeover on a session.
type ClaimSessionParams struct {
	SessionID     string
	TenantID      string
	ExpectedState domain.SessionState
	TargetState   domain.SessionState
	NodeID        string
	NewLeaseToken string
	Now           time.Time
	LeaseDuration time.Duration
}

// ClaimResult reports the result of ClaimSessionLease.
type ClaimResult struct {
	State         ClaimState
	Session       domain.Session
	LeaseTakeover bool
}

// TransitionSessionParams executes a strict CAS state transition guarded by
// tenant ownership, expected state, expected fencing token, and active lease expiry.
type TransitionSessionParams struct {
	SessionID          string
	TenantID           string
	ExpectedState      domain.SessionState
	TargetState        domain.SessionState
	ExpectedLeaseToken string
	NewLeaseToken      string
	ClearLease         bool
	NodeID             string
	SandboxRef         string
	SnapshotKey        string
	SnapshotSHA256     string
	ColdStartMS        int64
	Source             domain.SessionSource
	Now                time.Time
	LeaseDuration      time.Duration
}

// Store defines the persistence and Lease CAS contract for the Control Plane.
type Store interface {
	UpsertNodeHeartbeat(ctx context.Context, node domain.Node) error
	MarkNodeOffline(ctx context.Context, nodeID string, staleBefore, now time.Time) (bool, error)
	ListNodes(ctx context.Context) ([]domain.Node, error)

	CreateSession(ctx context.Context, params CreateSessionParams) (domain.Session, bool, error)
	DeleteIdempotencyKey(ctx context.Context, tenantID, idempotencyKey string) error
	GetSession(ctx context.Context, sessionID, tenantID string) (domain.Session, bool, error)
	ClaimSessionLease(ctx context.Context, params ClaimSessionParams) (ClaimResult, error)
	RenewSessionLease(ctx context.Context, sessionID, tenantID, leaseToken string, now time.Time, leaseDuration time.Duration) (bool, error)
	TransitionSessionState(ctx context.Context, params TransitionSessionParams) (domain.Session, error)
	ListExpiredSessions(ctx context.Context, now time.Time, limit int) ([]domain.Session, error)
	ListActiveSessionsByNode(ctx context.Context, nodeID string, limit int) ([]domain.Session, error)

	CreateExecRun(ctx context.Context, run domain.ExecRun) error
	CompleteExecRun(ctx context.Context, execID string, status domain.ExecStatus, exitCode *int, stdoutBytes, stderrBytes int64, truncated bool, durationMS int64, errCode domain.ErrorCode, finishedAt time.Time) error
}

func validateCreateSessionParams(p CreateSessionParams) (domain.EgressPolicy, error) {
	if p.TenantID == "" {
		return domain.EgressPolicy{}, domain.NewError(domain.ErrInvalidArgument, "tenant_id is required")
	}
	if !domain.IsValidTemplate(p.Template) {
		return domain.EgressPolicy{}, domain.NewError(domain.ErrInvalidArgument, "unsupported sandbox template")
	}
	policy, err := p.EgressPolicy.NormalizeAndValidate()
	if err != nil {
		return domain.EgressPolicy{}, err
	}
	if (p.IdempotencyKey == "") != (p.RequestHash == "") {
		return domain.EgressPolicy{}, domain.NewError(domain.ErrInvalidArgument, "idempotency_key and request_hash must be set together")
	}
	if p.IdempotencyKey != "" && len(p.IdempotencyKey) > 128 {
		return domain.EgressPolicy{}, domain.NewError(domain.ErrInvalidArgument, "idempotency_key exceeds 128 characters")
	}
	return policy, nil
}

func validateClaimParams(p ClaimSessionParams) error {
	if p.SessionID == "" || p.TenantID == "" {
		return domain.NewError(domain.ErrInvalidArgument, "session_id and tenant_id are required")
	}
	if !domain.IsValidLeaseToken(p.NewLeaseToken) {
		return domain.NewError(domain.ErrInvalidArgument, "new_lease_token must be a valid 128-bit hex token")
	}
	if p.LeaseDuration <= 0 {
		return domain.NewError(domain.ErrInvalidArgument, "lease_duration must be positive")
	}
	if p.TargetState != "" && p.ExpectedState != "" && p.TargetState != p.ExpectedState &&
		!domain.CanTransitionSessionState(p.ExpectedState, p.TargetState) {
		return domain.NewError(domain.ErrInvalidArgument, "invalid session state transition in claim")
	}
	return nil
}

func validateTransitionParams(p TransitionSessionParams) error {
	if p.SessionID == "" || p.TenantID == "" {
		return domain.NewError(domain.ErrInvalidArgument, "session_id and tenant_id are required")
	}
	if !domain.CanTransitionSessionState(p.ExpectedState, p.TargetState) {
		return domain.NewError(domain.ErrInvalidArgument, "illegal session state transition")
	}
	if !domain.IsValidLeaseToken(p.ExpectedLeaseToken) {
		return domain.NewError(domain.ErrLeaseFenced, "invalid expected lease_token")
	}
	if !p.ClearLease {
		if !domain.IsValidLeaseToken(p.NewLeaseToken) {
			return domain.NewError(domain.ErrInvalidArgument, "new_lease_token must be a valid 128-bit hex token")
		}
		if p.LeaseDuration <= 0 {
			return domain.NewError(domain.ErrInvalidArgument, "lease_duration must be positive when retaining lease")
		}
	}
	if p.Source != "" && !domain.IsValidSessionSource(p.Source) {
		return domain.NewError(domain.ErrInvalidArgument, "invalid session source")
	}
	return nil
}

func isLeasableActiveState(s domain.SessionState) bool {
	switch s {
	case domain.SessionStateCreating,
		domain.SessionStateActive,
		domain.SessionStatePausing,
		domain.SessionStateResuming,
		domain.SessionStateDestroying:
		return true
	default:
		return false
	}
}
