package store

import (
	"context"
	"maps"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/kaii9/agent-sandbox/internal/domain"
)

type idempotencyKey struct {
	tenantID string
	key      string
}

// MemoryStore provides a thread-safe in-memory implementation of Store with the
// exact same Session state-machine, Lease CAS, and idempotency semantics as PostgresStore.
type MemoryStore struct {
	mu          sync.Mutex
	nodes       map[string]domain.Node
	sessions    map[string]domain.Session
	execRuns    map[string]domain.ExecRun
	idempotency map[idempotencyKey]domain.IdempotencyRecord
}

// NewMemoryStore initializes an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		nodes:       make(map[string]domain.Node),
		sessions:    make(map[string]domain.Session),
		execRuns:    make(map[string]domain.ExecRun),
		idempotency: make(map[idempotencyKey]domain.IdempotencyRecord),
	}
}

func (s *MemoryStore) UpsertNodeHeartbeat(_ context.Context, node domain.Node) error {
	if node.NodeID == "" || node.GRPCAddr == "" || !domain.IsValidNodeStatus(node.Status) {
		return domain.NewError(domain.ErrInvalidArgument, "invalid node heartbeat")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := cloneNode(node)
	if copied.UpdatedAt.IsZero() {
		copied.UpdatedAt = time.Now().UTC()
	}
	if copied.LastHeartbeatAt.IsZero() {
		copied.LastHeartbeatAt = copied.UpdatedAt
	}
	s.nodes[copied.NodeID] = copied
	return nil
}

func (s *MemoryStore) MarkNodeOffline(_ context.Context, nodeID string, staleBefore, now time.Time) (bool, error) {
	if nodeID == "" {
		return false, domain.NewError(domain.ErrInvalidArgument, "node_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.nodes[nodeID]
	if !ok || n.Status == domain.NodeStatusOffline || n.LastHeartbeatAt.After(staleBefore) {
		return false, nil
	}
	n.Status = domain.NodeStatusOffline
	n.ActiveSessions = 0
	n.WarmSlots = map[string]domain.WarmSlotSummary{}
	n.UpdatedAt = now.UTC()
	s.nodes[nodeID] = n
	return true, nil
}

func (s *MemoryStore) ListNodes(_ context.Context) ([]domain.Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.Node, 0, len(s.nodes))
	for _, n := range s.nodes {
		out = append(out, cloneNode(n))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out, nil
}

func (s *MemoryStore) CreateSession(_ context.Context, params CreateSessionParams) (domain.Session, bool, error) {
	policy, err := validateCreateSessionParams(params)
	if err != nil {
		return domain.Session{}, false, err
	}
	now := params.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	idleSec := params.IdleTimeoutSec
	if idleSec <= 0 {
		idleSec = 900
	}
	ttlSec := params.TTLSec
	if ttlSec <= 0 {
		ttlSec = 3600
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if params.IdempotencyKey != "" {
		k := idempotencyKey{tenantID: params.TenantID, key: params.IdempotencyKey}
		if rec, ok := s.idempotency[k]; ok && now.Before(rec.ExpiresAt) {
			if rec.RequestHash != params.RequestHash {
				return domain.Session{}, false, domain.NewError(domain.ErrIdempotencyConflict, "idempotency key reused with different request parameters")
			}
			existing, exists := s.sessions[rec.SessionID]
			if !exists || existing.State == domain.SessionStateFailed {
				// Release failed/orphaned idempotency binding so callers can safely retry.
				delete(s.idempotency, k)
			} else if existing.State == domain.SessionStateCreating {
				return domain.Session{}, false, domain.NewError(domain.ErrIdempotencyConflict, "idempotent session creation is still in progress; retry shortly")
			} else {
				return cloneSession(existing), true, nil
			}
		}
	}

	sessionID := params.SessionID
	if sessionID == "" {
		sessionID = "sess-" + uuid.NewString()
	}
	sess := domain.Session{
		SessionID:      sessionID,
		TenantID:       params.TenantID,
		Template:       params.Template,
		State:          domain.SessionStateCreating,
		EgressPolicy:   policy,
		IdleTimeoutSec: idleSec,
		TTLSec:         ttlSec,
		CreatedAt:      now,
		LastActiveAt:   now,
		UpdatedAt:      now,
	}
	s.sessions[sessionID] = sess

	if params.IdempotencyKey != "" {
		idemTTL := params.IdempotencyTTL
		if idemTTL <= 0 {
			idemTTL = 24 * time.Hour
		}
		s.idempotency[idempotencyKey{tenantID: params.TenantID, key: params.IdempotencyKey}] = domain.IdempotencyRecord{
			TenantID:       params.TenantID,
			IdempotencyKey: params.IdempotencyKey,
			RequestHash:    params.RequestHash,
			SessionID:      sessionID,
			ExpiresAt:      now.Add(idemTTL),
		}
	}
	return cloneSession(sess), false, nil
}

func (s *MemoryStore) DeleteIdempotencyKey(_ context.Context, tenantID, key string) error {
	if tenantID == "" || key == "" {
		return nil
	}
	s.mu.Lock()
	delete(s.idempotency, idempotencyKey{tenantID: tenantID, key: key})
	s.mu.Unlock()
	return nil
}

func (s *MemoryStore) GetSession(_ context.Context, sessionID, tenantID string) (domain.Session, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok || sess.TenantID != tenantID {
		return domain.Session{}, false, nil
	}
	return cloneSession(sess), true, nil
}

func (s *MemoryStore) ClaimSessionLease(_ context.Context, params ClaimSessionParams) (ClaimResult, error) {
	if err := validateClaimParams(params); err != nil {
		return ClaimResult{}, err
	}
	now := params.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[params.SessionID]
	if !ok || sess.TenantID != params.TenantID {
		return ClaimResult{State: ClaimNotFound}, nil
	}
	if domain.IsTerminalSessionState(sess.State) {
		return ClaimResult{State: ClaimTerminal, Session: cloneSession(sess)}, nil
	}
	if params.ExpectedState != "" && sess.State != params.ExpectedState {
		return ClaimResult{State: ClaimStateMismatch, Session: cloneSession(sess)}, nil
	}
	if sess.LeaseToken != "" && sess.LeaseExpiresAt != nil && now.Before(*sess.LeaseExpiresAt) {
		return ClaimResult{State: ClaimAlreadyLeased, Session: cloneSession(sess)}, nil
	}

	takeover := sess.LeaseToken != "" && sess.LeaseExpiresAt != nil && !now.Before(*sess.LeaseExpiresAt)
	targetState := params.TargetState
	if targetState == "" {
		targetState = sess.State
	}
	if targetState != sess.State && !domain.CanTransitionSessionState(sess.State, targetState) {
		return ClaimResult{State: ClaimStateMismatch, Session: cloneSession(sess)}, nil
	}

	expiresAt := now.Add(params.LeaseDuration)
	sess.State = targetState
	sess.LeaseToken = params.NewLeaseToken
	sess.LeaseExpiresAt = &expiresAt
	if params.NodeID != "" {
		sess.NodeID = params.NodeID
	}
	sess.LastActiveAt = now
	sess.UpdatedAt = now
	s.sessions[params.SessionID] = sess

	return ClaimResult{
		State:         ClaimAcquired,
		Session:       cloneSession(sess),
		LeaseTakeover: takeover,
	}, nil
}

func (s *MemoryStore) RenewSessionLease(_ context.Context, sessionID, tenantID, leaseToken string, now time.Time, leaseDuration time.Duration) (bool, error) {
	if !domain.IsValidLeaseToken(leaseToken) || leaseDuration <= 0 {
		return false, nil
	}
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[sessionID]
	if !ok || sess.TenantID != tenantID || !isLeasableActiveState(sess.State) {
		return false, nil
	}
	if sess.LeaseToken != leaseToken || sess.LeaseExpiresAt == nil || !now.Before(*sess.LeaseExpiresAt) {
		return false, nil
	}
	expiresAt := now.Add(leaseDuration)
	sess.LeaseExpiresAt = &expiresAt
	sess.LastActiveAt = now
	sess.UpdatedAt = now
	s.sessions[sessionID] = sess
	return true, nil
}

func (s *MemoryStore) TransitionSessionState(_ context.Context, params TransitionSessionParams) (domain.Session, error) {
	if err := validateTransitionParams(params); err != nil {
		return domain.Session{}, err
	}
	now := params.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[params.SessionID]
	if !ok || sess.TenantID != params.TenantID {
		return domain.Session{}, domain.NewError(domain.ErrSessionNotActive, "session not found")
	}
	if sess.State != params.ExpectedState {
		return domain.Session{}, domain.NewError(domain.ErrSessionNotActive, "session state mismatch")
	}
	if sess.LeaseToken != params.ExpectedLeaseToken || sess.LeaseExpiresAt == nil || !now.Before(*sess.LeaseExpiresAt) {
		return domain.Session{}, domain.NewError(domain.ErrLeaseFenced, "session lease token is stale or expired")
	}

	sess.State = params.TargetState
	if params.ClearLease {
		sess.LeaseToken = ""
		sess.LeaseExpiresAt = nil
	} else {
		sess.LeaseToken = params.NewLeaseToken
		expiresAt := now.Add(params.LeaseDuration)
		sess.LeaseExpiresAt = &expiresAt
	}
	if params.NodeID != "" {
		sess.NodeID = params.NodeID
	}
	if params.SandboxRef != "" {
		sess.SandboxRef = params.SandboxRef
	}
	if params.SnapshotKey != "" {
		sess.SnapshotKey = params.SnapshotKey
	}
	if params.SnapshotSHA256 != "" {
		sess.SnapshotSHA256 = params.SnapshotSHA256
	}
	if params.ColdStartMS > 0 {
		sess.ColdStartMS = params.ColdStartMS
	}
	if params.Source != "" {
		sess.Source = params.Source
	}
	sess.LastActiveAt = now
	sess.UpdatedAt = now
	s.sessions[params.SessionID] = sess
	return cloneSession(sess), nil
}

func (s *MemoryStore) ListExpiredSessions(_ context.Context, now time.Time, limit int) ([]domain.Session, error) {
	if limit <= 0 {
		limit = 100
	}
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]domain.Session, 0)
	for _, sess := range s.sessions {
		if !isLeasableActiveState(sess.State) {
			continue
		}
		if sess.LeaseExpiresAt != nil && !now.Before(*sess.LeaseExpiresAt) {
			out = append(out, cloneSession(sess))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LeaseExpiresAt.Equal(*out[j].LeaseExpiresAt) {
			return out[i].SessionID < out[j].SessionID
		}
		return out[i].LeaseExpiresAt.Before(*out[j].LeaseExpiresAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *MemoryStore) ListActiveSessionsByNode(_ context.Context, nodeID string, limit int) ([]domain.Session, error) {
	if limit <= 0 {
		limit = 100
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]domain.Session, 0)
	for _, sess := range s.sessions {
		if sess.NodeID == nodeID && isLeasableActiveState(sess.State) {
			out = append(out, cloneSession(sess))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SessionID < out[j].SessionID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *MemoryStore) CreateExecRun(_ context.Context, run domain.ExecRun) error {
	if run.ExecID == "" || run.SessionID == "" || run.TenantID == "" || !domain.IsValidExecStatus(run.Status) {
		return domain.NewError(domain.ErrInvalidArgument, "invalid exec run")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[run.SessionID]
	if !ok || sess.TenantID != run.TenantID {
		return domain.NewError(domain.ErrSessionNotActive, "session not found for exec run")
	}
	copied := run
	copied.Command = append([]string(nil), run.Command...)
	if copied.CreatedAt.IsZero() {
		copied.CreatedAt = time.Now().UTC()
	}
	s.execRuns[copied.ExecID] = copied
	return nil
}

func (s *MemoryStore) CompleteExecRun(_ context.Context, execID string, status domain.ExecStatus, exitCode *int, stdoutBytes, stderrBytes int64, truncated bool, durationMS int64, errCode domain.ErrorCode, finishedAt time.Time) error {
	if !domain.IsValidExecStatus(status) {
		return domain.NewError(domain.ErrInvalidArgument, "invalid exec status")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	run, ok := s.execRuns[execID]
	if !ok {
		return domain.NewError(domain.ErrInvalidArgument, "exec run not found")
	}
	run.Status = status
	if exitCode != nil {
		v := *exitCode
		run.ExitCode = &v
	}
	run.StdoutBytes = stdoutBytes
	run.StderrBytes = stderrBytes
	run.Truncated = truncated
	run.DurationMS = durationMS
	run.ErrorCode = errCode
	ft := finishedAt.UTC()
	run.FinishedAt = &ft
	s.execRuns[execID] = run
	return nil
}

func cloneNode(n domain.Node) domain.Node {
	out := n
	if n.WarmSlots != nil {
		out.WarmSlots = make(map[string]domain.WarmSlotSummary, len(n.WarmSlots))
		maps.Copy(out.WarmSlots, n.WarmSlots)
	}
	return out
}

func cloneSession(s domain.Session) domain.Session {
	out := s
	if s.LeaseExpiresAt != nil {
		t := *s.LeaseExpiresAt
		out.LeaseExpiresAt = &t
	}
	out.EgressPolicy.AllowedDomains = append([]string(nil), s.EgressPolicy.AllowedDomains...)
	out.EgressPolicy.AllowedPorts = append([]int(nil), s.EgressPolicy.AllowedPorts...)
	return out
}
