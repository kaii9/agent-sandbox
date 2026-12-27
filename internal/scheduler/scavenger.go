package scheduler

import (
	"context"
	"log/slog"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/ratelimit"
	"github.com/kaii9/agent-sandbox/internal/store"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
)

// Scavenger periodically reclaims expired sessions and sessions pinned to offline
// Sandbox Nodes using CAS lease takeover to prevent split-brain cleanup across
// Control Plane replicas.
type Scavenger struct {
	store   store.Store
	sched   *Scheduler
	clients *NodeClientPool
	quota   ratelimit.SessionQuota
	metrics *telemetry.Metrics
	nowFn   func() time.Time
}

// NewScavenger creates a Control Plane Lease Scavenger.
func NewScavenger(st store.Store, sched *Scheduler, clients *NodeClientPool, quota ratelimit.SessionQuota, metrics *telemetry.Metrics) *Scavenger {
	return &Scavenger{
		store:   st,
		sched:   sched,
		clients: clients,
		quota:   quota,
		metrics: metrics,
		nowFn:   func() time.Time { return time.Now().UTC() },
	}
}

// WithClock overrides wall clock time for deterministic tests.
func (s *Scavenger) WithClock(nowFn func() time.Time) *Scavenger {
	if nowFn != nil {
		s.nowFn = nowFn
	}
	return s
}

// Run executes SweepOnce on every interval tick until ctx is canceled.
func (s *Scavenger) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if reclaimed, err := s.SweepOnce(ctx); err != nil {
				slog.Warn("lease scavenger sweep error", "error", err)
			} else if reclaimed > 0 {
				slog.Info("lease scavenger reclaimed sessions", "count", reclaimed)
			}
		}
	}
}

// SweepOnce performs a single reclamation pass over expired leases and offline-node sessions.
func (s *Scavenger) SweepOnce(ctx context.Context) (int, error) {
	now := s.nowFn()
	candidates := make(map[string]domain.Session)

	expired, err := s.store.ListExpiredSessions(ctx, now, 100)
	if err != nil {
		return 0, err
	}
	for _, sess := range expired {
		candidates[sess.SessionID] = sess
	}

	if s.sched != nil {
		for _, offlineNode := range s.sched.SyncOfflineNodes(ctx) {
			orphans, listErr := s.store.ListActiveSessionsByNode(ctx, offlineNode.NodeID, 100)
			if listErr != nil {
				slog.Warn("scavenger list offline-node sessions failed", "node_id", offlineNode.NodeID, "error", listErr)
				continue
			}
			for _, sess := range orphans {
				candidates[sess.SessionID] = sess
			}
		}
	}

	reclaimed := 0
	for _, sess := range candidates {
		if s.reclaimSession(ctx, sess, now) {
			reclaimed++
		}
	}
	return reclaimed, nil
}

func (s *Scavenger) reclaimSession(ctx context.Context, sess domain.Session, now time.Time) bool {
	scavTok, err := domain.NewLeaseToken()
	if err != nil {
		return false
	}

	// If the session's lease hasn't expired yet (offline node case), transition with its current token.
	// If the lease is expired, atomically claim takeover with a fresh fencing token.
	var activeToken string
	leaseExpired := sess.LeaseExpiresAt == nil || !now.Before(*sess.LeaseExpiresAt)
	if leaseExpired {
		claim, err := s.store.ClaimSessionLease(ctx, store.ClaimSessionParams{
			SessionID:     sess.SessionID,
			TenantID:      sess.TenantID,
			ExpectedState: sess.State,
			TargetState:   domain.SessionStateDestroying,
			NodeID:        sess.NodeID,
			NewLeaseToken: scavTok,
			Now:           now,
			LeaseDuration: 30 * time.Second,
		})
		if err != nil || claim.State != store.ClaimAcquired {
			return false
		}
		activeToken = scavTok
	} else {
		updated, err := s.store.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID:          sess.SessionID,
			TenantID:           sess.TenantID,
			ExpectedState:      sess.State,
			TargetState:        domain.SessionStateDestroying,
			ExpectedLeaseToken: sess.LeaseToken,
			NewLeaseToken:      scavTok,
			Now:                now,
			LeaseDuration:      30 * time.Second,
		})
		if err != nil {
			return false
		}
		activeToken = updated.LeaseToken
	}

	// Best-effort remote destroy if node address is known.
	if s.clients != nil && s.sched != nil && sess.NodeID != "" && sess.SandboxRef != "" {
		if node, ok := s.sched.LookupNodeCtx(ctx, sess.NodeID); ok && node.GRPCAddr != "" {
			if client, cErr := s.clients.Client(node.GRPCAddr); cErr == nil {
				rpcCtx, cancel := context.WithTimeout(s.clients.OutgoingContext(ctx), 3*time.Second)
				_, _ = client.DestroySandbox(rpcCtx, &sandboxv1.DestroyRequest{
					SessionId:  sess.SessionID,
					LeaseToken: activeToken,
					SandboxRef: sess.SandboxRef,
					Force:      true,
				})
				cancel()
			}
		}
	}

	if s.quota != nil {
		_ = s.quota.ReleaseSession(ctx, sess.TenantID, sess.SessionID)
	}

	if _, err := s.store.TransitionSessionState(ctx, store.TransitionSessionParams{
		SessionID:          sess.SessionID,
		TenantID:           sess.TenantID,
		ExpectedState:      domain.SessionStateDestroying,
		TargetState:        domain.SessionStateDestroyed,
		ExpectedLeaseToken: activeToken,
		ClearLease:         true,
		Now:                now,
	}); err != nil {
		return false
	}

	if s.metrics != nil {
		s.metrics.ObserveLeaseTakeover()
	}
	return true
}
