package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kaii9/agent-sandbox/internal/domain"
)

// PostgresStore implements Store using pgxpool with row-level FOR UPDATE locks
// and strict conditional CAS updates enforcing session state & fencing tokens.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// PostgresOption configures pgxpool bounds before connecting.
type PostgresOption func(*pgxpool.Config)

// WithPoolLimits configures explicit PostgreSQL connection pool bounds.
func WithPoolLimits(maxConns, minConns int32, maxLifetime, maxIdleTime time.Duration) PostgresOption {
	return func(cfg *pgxpool.Config) {
		if maxConns > 0 {
			cfg.MaxConns = maxConns
		}
		if minConns >= 0 {
			cfg.MinConns = minConns
		}
		if maxLifetime > 0 {
			cfg.MaxConnLifetime = maxLifetime
		}
		if maxIdleTime > 0 {
			cfg.MaxConnIdleTime = maxIdleTime
		}
	}
}

// NewPostgresStore connects to PostgreSQL, verifies reachability, and returns a PostgresStore.
func NewPostgresStore(ctx context.Context, databaseURL string, options ...PostgresOption) (*PostgresStore, error) {
	poolCfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	for _, opt := range options {
		if opt != nil {
			opt(poolCfg)
		}
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("create pgxpool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

// NewPostgresStoreFromPool wraps an existing pgxpool.Pool (useful for tests).
func NewPostgresStoreFromPool(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) Close() {
	if s != nil && s.pool != nil {
		s.pool.Close()
	}
}

func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *PostgresStore) PoolStat() *pgxpool.Stat {
	if s == nil || s.pool == nil {
		return nil
	}
	return s.pool.Stat()
}

func (s *PostgresStore) ApplyMigrations(ctx context.Context) (int, error) {
	return ApplyMigrations(ctx, s.pool)
}

func (s *PostgresStore) UpsertNodeHeartbeat(ctx context.Context, node domain.Node) error {
	if node.NodeID == "" || node.GRPCAddr == "" || !domain.IsValidNodeStatus(node.Status) {
		return domain.NewError(domain.ErrInvalidArgument, "invalid node heartbeat")
	}
	warmSlots := node.WarmSlots
	if warmSlots == nil {
		warmSlots = map[string]domain.WarmSlotSummary{}
	}
	warmJSON, err := json.Marshal(warmSlots)
	if err != nil {
		return fmt.Errorf("marshal warm slots: %w", err)
	}
	now := node.UpdatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	hb := node.LastHeartbeatAt.UTC()
	if hb.IsZero() {
		hb = now
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO nodes (
			node_id, grpc_addr, status, warm_slots_json, active_sessions, max_sessions,
			cpu_usage_pct, mem_usage_pct, last_heartbeat_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (node_id) DO UPDATE SET
			grpc_addr = EXCLUDED.grpc_addr,
			status = EXCLUDED.status,
			warm_slots_json = EXCLUDED.warm_slots_json,
			active_sessions = EXCLUDED.active_sessions,
			max_sessions = EXCLUDED.max_sessions,
			cpu_usage_pct = EXCLUDED.cpu_usage_pct,
			mem_usage_pct = EXCLUDED.mem_usage_pct,
			last_heartbeat_at = EXCLUDED.last_heartbeat_at,
			updated_at = EXCLUDED.updated_at
	`, node.NodeID, node.GRPCAddr, string(node.Status), warmJSON, node.ActiveSessions, node.MaxSessions,
		node.CPUUsagePct, node.MemUsagePct, hb, now)
	return err
}

func (s *PostgresStore) MarkNodeOffline(ctx context.Context, nodeID string, staleBefore, now time.Time) (bool, error) {
	if nodeID == "" {
		return false, domain.NewError(domain.ErrInvalidArgument, "node_id is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes
		SET status = 'OFFLINE',
			active_sessions = 0,
			warm_slots_json = '{}'::jsonb,
			updated_at = $3
		WHERE node_id = $1
		  AND status <> 'OFFLINE'
		  AND last_heartbeat_at <= $2
	`, nodeID, staleBefore.UTC(), now.UTC())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (s *PostgresStore) ListNodes(ctx context.Context) ([]domain.Node, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT node_id, grpc_addr, status, warm_slots_json, active_sessions, max_sessions,
		       cpu_usage_pct, mem_usage_pct, last_heartbeat_at, updated_at
		FROM nodes
		ORDER BY node_id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	nodes := make([]domain.Node, 0)
	for rows.Next() {
		var n domain.Node
		var status string
		var warmRaw []byte
		if err := rows.Scan(
			&n.NodeID, &n.GRPCAddr, &status, &warmRaw, &n.ActiveSessions, &n.MaxSessions,
			&n.CPUUsagePct, &n.MemUsagePct, &n.LastHeartbeatAt, &n.UpdatedAt,
		); err != nil {
			return nil, err
		}
		n.Status = domain.NodeStatus(status)
		if len(warmRaw) > 0 {
			if err := json.Unmarshal(warmRaw, &n.WarmSlots); err != nil {
				return nil, fmt.Errorf("unmarshal warm_slots_json: %w", err)
			}
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

func (s *PostgresStore) CreateSession(ctx context.Context, params CreateSessionParams) (domain.Session, bool, error) {
	policy, err := validateCreateSessionParams(params)
	if err != nil {
		return domain.Session{}, false, err
	}
	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return domain.Session{}, false, fmt.Errorf("marshal egress policy: %w", err)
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
	sessionID := params.SessionID
	if sessionID == "" {
		sessionID = "sess-" + uuid.NewString()
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.Session{}, false, err
	}
	defer tx.Rollback(ctx)

	if params.IdempotencyKey != "" {
		// Serialize concurrent callers sharing the same (tenant_id, idempotency_key)
		// via a transaction-scoped advisory lock before checking/inserting.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, params.TenantID, params.IdempotencyKey); err != nil {
			return domain.Session{}, false, err
		}
		var existingHash, existingSessionID string
		var expiresAt time.Time
		err := tx.QueryRow(ctx, `
			SELECT request_hash, session_id, expires_at
			FROM idempotency_keys
			WHERE tenant_id = $1 AND idempotency_key = $2
		`, params.TenantID, params.IdempotencyKey).Scan(&existingHash, &existingSessionID, &expiresAt)
		if err == nil {
			if now.Before(expiresAt) {
				if existingHash != params.RequestHash {
					return domain.Session{}, false, domain.NewError(domain.ErrIdempotencyConflict, "idempotency key reused with different request parameters")
				}
				existing, scanErr := scanSession(tx.QueryRow(ctx, sessionSelectSQL+` WHERE session_id = $1 AND tenant_id = $2`, existingSessionID, params.TenantID))
				if scanErr != nil {
					if !errors.Is(scanErr, pgx.ErrNoRows) {
						return domain.Session{}, false, scanErr
					}
					if _, err := tx.Exec(ctx, `DELETE FROM idempotency_keys WHERE tenant_id = $1 AND idempotency_key = $2`, params.TenantID, params.IdempotencyKey); err != nil {
						return domain.Session{}, false, err
					}
				} else if existing.State == domain.SessionStateFailed {
					// Release failed idempotency binding so callers can retry safely with the same key.
					if _, err := tx.Exec(ctx, `DELETE FROM idempotency_keys WHERE tenant_id = $1 AND idempotency_key = $2`, params.TenantID, params.IdempotencyKey); err != nil {
						return domain.Session{}, false, err
					}
				} else if existing.State == domain.SessionStateCreating {
					return domain.Session{}, false, domain.NewError(domain.ErrIdempotencyConflict, "idempotent session creation is still in progress; retry shortly")
				} else {
					if err := tx.Commit(ctx); err != nil {
						return domain.Session{}, false, err
					}
					return existing, true, nil
				}
			} else {
				if _, err := tx.Exec(ctx, `DELETE FROM idempotency_keys WHERE tenant_id = $1 AND idempotency_key = $2`, params.TenantID, params.IdempotencyKey); err != nil {
					return domain.Session{}, false, err
				}
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return domain.Session{}, false, err
		}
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

	if _, err := tx.Exec(ctx, `
		INSERT INTO sessions (
			session_id, tenant_id, template, state, egress_policy_json,
			idle_timeout_sec, ttl_sec, created_at, last_active_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, sess.SessionID, sess.TenantID, string(sess.Template), string(sess.State), policyJSON,
		sess.IdleTimeoutSec, sess.TTLSec, sess.CreatedAt, sess.LastActiveAt, sess.UpdatedAt); err != nil {
		return domain.Session{}, false, err
	}

	if params.IdempotencyKey != "" {
		idemTTL := params.IdempotencyTTL
		if idemTTL <= 0 {
			idemTTL = 24 * time.Hour
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO idempotency_keys (tenant_id, idempotency_key, request_hash, session_id, expires_at)
			VALUES ($1, $2, $3, $4, $5)
		`, params.TenantID, params.IdempotencyKey, params.RequestHash, sess.SessionID, now.Add(idemTTL)); err != nil {
			return domain.Session{}, false, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return domain.Session{}, false, err
	}
	return sess, false, nil
}

func (s *PostgresStore) DeleteIdempotencyKey(ctx context.Context, tenantID, key string) error {
	if tenantID == "" || key == "" {
		return nil
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM idempotency_keys WHERE tenant_id = $1 AND idempotency_key = $2`, tenantID, key)
	return err
}

func (s *PostgresStore) GetSession(ctx context.Context, sessionID, tenantID string) (domain.Session, bool, error) {
	sess, err := scanSession(s.pool.QueryRow(ctx, sessionSelectSQL+` WHERE session_id = $1 AND tenant_id = $2`, sessionID, tenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.Session{}, false, nil
	}
	if err != nil {
		return domain.Session{}, false, err
	}
	return sess, true, nil
}

func (s *PostgresStore) ClaimSessionLease(ctx context.Context, params ClaimSessionParams) (ClaimResult, error) {
	if err := validateClaimParams(params); err != nil {
		return ClaimResult{}, err
	}
	now := params.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ClaimResult{}, err
	}
	defer tx.Rollback(ctx)

	sess, err := scanSession(tx.QueryRow(ctx, sessionSelectSQL+` WHERE session_id = $1 AND tenant_id = $2 FOR UPDATE`, params.SessionID, params.TenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ClaimResult{State: ClaimNotFound}, tx.Commit(ctx)
	}
	if err != nil {
		return ClaimResult{}, err
	}
	if domain.IsTerminalSessionState(sess.State) {
		return ClaimResult{State: ClaimTerminal, Session: sess}, tx.Commit(ctx)
	}
	if params.ExpectedState != "" && sess.State != params.ExpectedState {
		return ClaimResult{State: ClaimStateMismatch, Session: sess}, tx.Commit(ctx)
	}
	if sess.LeaseToken != "" && sess.LeaseExpiresAt != nil && now.Before(*sess.LeaseExpiresAt) {
		return ClaimResult{State: ClaimAlreadyLeased, Session: sess}, tx.Commit(ctx)
	}

	takeover := sess.LeaseToken != "" && sess.LeaseExpiresAt != nil && !now.Before(*sess.LeaseExpiresAt)
	targetState := params.TargetState
	if targetState == "" {
		targetState = sess.State
	}
	if targetState != sess.State && !domain.CanTransitionSessionState(sess.State, targetState) {
		return ClaimResult{State: ClaimStateMismatch, Session: sess}, tx.Commit(ctx)
	}

	expiresAt := now.Add(params.LeaseDuration)
	updated, err := scanSession(tx.QueryRow(ctx, `
		UPDATE sessions
		SET state = $3,
		    lease_token = $4,
		    lease_expires_at = $5,
		    node_id = COALESCE(NULLIF($6, ''), node_id),
		    last_active_at = $7,
		    updated_at = $7
		WHERE session_id = $1 AND tenant_id = $2
		RETURNING `+sessionColumns,
		params.SessionID, params.TenantID, string(targetState), params.NewLeaseToken, expiresAt, params.NodeID, now))
	if err != nil {
		return ClaimResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ClaimResult{}, err
	}
	return ClaimResult{
		State:         ClaimAcquired,
		Session:       updated,
		LeaseTakeover: takeover,
	}, nil
}

func (s *PostgresStore) RenewSessionLease(ctx context.Context, sessionID, tenantID, leaseToken string, now time.Time, leaseDuration time.Duration) (bool, error) {
	if !domain.IsValidLeaseToken(leaseToken) || leaseDuration <= 0 {
		return false, nil
	}
	now = now.UTC()
	tag, err := s.pool.Exec(ctx, `
		UPDATE sessions
		SET lease_expires_at = $5, last_active_at = $4, updated_at = $4
		WHERE session_id = $1
		  AND tenant_id = $2
		  AND lease_token = $3
		  AND state IN ('CREATING', 'ACTIVE', 'PAUSING', 'RESUMING', 'DESTROYING')
		  AND lease_expires_at > $4
	`, sessionID, tenantID, leaseToken, now, now.Add(leaseDuration))
	return tag.RowsAffected() == 1, err
}

func (s *PostgresStore) TransitionSessionState(ctx context.Context, params TransitionSessionParams) (domain.Session, error) {
	if err := validateTransitionParams(params); err != nil {
		return domain.Session{}, err
	}
	now := params.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var nextToken string
	var nextExpires *time.Time
	if !params.ClearLease {
		nextToken = params.NewLeaseToken
		exp := now.Add(params.LeaseDuration)
		nextExpires = &exp
	}

	updated, err := scanSession(s.pool.QueryRow(ctx, `
		UPDATE sessions
		SET state = $5,
		    lease_token = $6,
		    lease_expires_at = $7,
		    node_id = COALESCE(NULLIF($8, ''), node_id),
		    sandbox_ref = COALESCE(NULLIF($9, ''), sandbox_ref),
		    snapshot_key = COALESCE(NULLIF($10, ''), snapshot_key),
		    snapshot_sha256 = COALESCE(NULLIF($11, ''), snapshot_sha256),
		    cold_start_ms = CASE WHEN $12 > 0 THEN $12 ELSE cold_start_ms END,
		    source = COALESCE(NULLIF($13, ''), source),
		    last_active_at = $14,
		    updated_at = $14
		WHERE session_id = $1
		  AND tenant_id = $2
		  AND state = $3
		  AND lease_token = $4
		  AND lease_expires_at > $14
		RETURNING `+sessionColumns,
		params.SessionID,
		params.TenantID,
		string(params.ExpectedState),
		params.ExpectedLeaseToken,
		string(params.TargetState),
		nextToken,
		nextExpires,
		params.NodeID,
		params.SandboxRef,
		params.SnapshotKey,
		params.SnapshotSHA256,
		params.ColdStartMS,
		string(params.Source),
		now,
	))
	if errors.Is(err, pgx.ErrNoRows) {
		// Inspect current row to distinguish state mismatch from lease fencing.
		current, exists, lookupErr := s.GetSession(ctx, params.SessionID, params.TenantID)
		if lookupErr != nil {
			return domain.Session{}, lookupErr
		}
		if !exists || current.State != params.ExpectedState {
			return domain.Session{}, domain.NewError(domain.ErrSessionNotActive, "session state mismatch or not found")
		}
		return domain.Session{}, domain.NewError(domain.ErrLeaseFenced, "session lease token is stale or expired")
	}
	if err != nil {
		return domain.Session{}, err
	}
	return updated, nil
}

func (s *PostgresStore) ListExpiredSessions(ctx context.Context, now time.Time, limit int) ([]domain.Session, error) {
	if limit <= 0 {
		limit = 100
	}
	now = now.UTC()
	rows, err := s.pool.Query(ctx, sessionSelectSQL+`
		WHERE state IN ('CREATING', 'ACTIVE', 'PAUSING', 'RESUMING', 'DESTROYING')
		  AND lease_expires_at IS NOT NULL
		  AND lease_expires_at <= $1
		ORDER BY lease_expires_at ASC, session_id ASC
		LIMIT $2
	`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]domain.Session, 0)
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func (s *PostgresStore) ListActiveSessionsByNode(ctx context.Context, nodeID string, limit int) ([]domain.Session, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, sessionSelectSQL+`
		WHERE node_id = $1
		  AND state IN ('CREATING', 'ACTIVE', 'PAUSING', 'RESUMING', 'DESTROYING')
		ORDER BY session_id ASC
		LIMIT $2
	`, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]domain.Session, 0)
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func (s *PostgresStore) CreateExecRun(ctx context.Context, run domain.ExecRun) error {
	if run.ExecID == "" || run.SessionID == "" || run.TenantID == "" || !domain.IsValidExecStatus(run.Status) {
		return domain.NewError(domain.ErrInvalidArgument, "invalid exec run")
	}
	cmdJSON, err := json.Marshal(run.Command)
	if err != nil {
		return fmt.Errorf("marshal command: %w", err)
	}
	createdAt := run.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO exec_runs (
			exec_id, session_id, tenant_id, command_json, status, exit_code,
			stdout_bytes, stderr_bytes, truncated, duration_ms, error_code, created_at, finished_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`, run.ExecID, run.SessionID, run.TenantID, cmdJSON, string(run.Status), run.ExitCode,
		run.StdoutBytes, run.StderrBytes, run.Truncated, run.DurationMS, string(run.ErrorCode), createdAt, run.FinishedAt)
	return err
}

func (s *PostgresStore) CompleteExecRun(ctx context.Context, execID string, status domain.ExecStatus, exitCode *int, stdoutBytes, stderrBytes int64, truncated bool, durationMS int64, errCode domain.ErrorCode, finishedAt time.Time) error {
	if !domain.IsValidExecStatus(status) {
		return domain.NewError(domain.ErrInvalidArgument, "invalid exec status")
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE exec_runs
		SET status = $2,
		    exit_code = $3,
		    stdout_bytes = $4,
		    stderr_bytes = $5,
		    truncated = $6,
		    duration_ms = $7,
		    error_code = $8,
		    finished_at = $9
		WHERE exec_id = $1
	`, execID, string(status), exitCode, stdoutBytes, stderrBytes, truncated, durationMS, string(errCode), finishedAt.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return domain.NewError(domain.ErrInvalidArgument, "exec run not found")
	}
	return nil
}

const sessionColumns = `
	session_id, tenant_id, template, state, node_id, sandbox_ref,
	lease_token, lease_expires_at, egress_policy_json, snapshot_key,
	snapshot_sha256, cold_start_ms, source, idle_timeout_sec, ttl_sec,
	created_at, last_active_at, updated_at`

const sessionSelectSQL = `SELECT ` + sessionColumns + ` FROM sessions`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanSession(row rowScanner) (domain.Session, error) {
	var sess domain.Session
	var template, state, source string
	var policyRaw []byte
	if err := row.Scan(
		&sess.SessionID,
		&sess.TenantID,
		&template,
		&state,
		&sess.NodeID,
		&sess.SandboxRef,
		&sess.LeaseToken,
		&sess.LeaseExpiresAt,
		&policyRaw,
		&sess.SnapshotKey,
		&sess.SnapshotSHA256,
		&sess.ColdStartMS,
		&source,
		&sess.IdleTimeoutSec,
		&sess.TTLSec,
		&sess.CreatedAt,
		&sess.LastActiveAt,
		&sess.UpdatedAt,
	); err != nil {
		return domain.Session{}, err
	}
	sess.Template = domain.Template(template)
	sess.State = domain.SessionState(state)
	sess.Source = domain.SessionSource(source)
	if len(policyRaw) > 0 {
		if err := json.Unmarshal(policyRaw, &sess.EgressPolicy); err != nil {
			return domain.Session{}, fmt.Errorf("unmarshal egress_policy_json: %w", err)
		}
	}
	return sess, nil
}
