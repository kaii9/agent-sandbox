package controlapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/google/uuid"
	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/store"
	"github.com/kaii9/agent-sandbox/internal/stream"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
	"github.com/kaii9/agent-sandbox/internal/workspace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type createSessionParams struct {
	Template       domain.Template
	TTLSec         int
	IdleTimeoutSec int
	EgressPolicy   domain.EgressPolicy
	IdempotencyKey string
}

type execParams struct {
	Command        []string
	Cwd            string
	Env            map[string]string
	TimeoutSec     int
	MaxOutputBytes int64
}

type execStreamHandle struct {
	ExecID  string
	MaxOut  int64
	Started time.Time
	Stream  sandboxv1.SandboxNodeService_ExecStreamClient
}

type putFileResult struct {
	Path      string
	SizeBytes int64
	SHA256    string
}

type pauseResult struct {
	Session          domain.Session
	SnapshotSHA256   string
	ArchiveSizeBytes int64
	FileCount        int64
}

type resumeResult struct {
	Session       domain.Session
	RestoredBytes int64
	FileCount     int64
}

// checkRateLimit enforces the tenant RPM token bucket across all protected HTTP
// endpoints and MCP tools.
func (s *Server) checkRateLimit(ctx context.Context, tenantID string) (time.Duration, error) {
	if s.rateLimiter == nil {
		return 0, nil
	}
	dec, err := s.rateLimiter.Allow(ctx, tenantID)
	if err != nil {
		return 0, domain.WrapError(domain.ErrNodeUnavailable, "rate limiter error", err)
	}
	if !dec.Allowed {
		if s.cfg.Metrics != nil {
			s.cfg.Metrics.ObserveRateLimited("rpm")
		}
		retry := dec.RetryAfter
		if retry < time.Second {
			retry = time.Second
		}
		return retry, domain.NewError(domain.ErrRateLimited, "tenant rate limit exceeded")
	}
	return 0, nil
}

// createSession is the unified Control Plane orchestration path shared by
// POST /v1/sessions and MCP sandbox_create.
func (s *Server) createSession(ctx context.Context, tenantID string, params createSessionParams) (domain.Session, bool, time.Duration, error) {
	if retryAfter, err := s.checkRateLimit(ctx, tenantID); err != nil {
		return domain.Session{}, false, retryAfter, err
	}
	if !domain.IsValidTemplate(params.Template) {
		return domain.Session{}, false, 0, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("unsupported template %q", params.Template))
	}
	policy, err := params.EgressPolicy.NormalizeAndValidate()
	if err != nil {
		return domain.Session{}, false, 0, err
	}
	ttlSec := params.TTLSec
	if ttlSec <= 0 {
		ttlSec = defaultTTLSec
	}
	idleSec := params.IdleTimeoutSec
	if idleSec <= 0 {
		idleSec = defaultIdleTimeoutSec
	}

	reqHash := ""
	if params.IdempotencyKey != "" {
		reqHash = fingerprintCreateSession(params.Template, ttlSec, idleSec, policy)
	}

	now := time.Now().UTC()
	sess, replayed, err := s.store.CreateSession(ctx, store.CreateSessionParams{
		TenantID:       tenantID,
		Template:       params.Template,
		EgressPolicy:   policy,
		IdleTimeoutSec: idleSec,
		TTLSec:         ttlSec,
		IdempotencyKey: params.IdempotencyKey,
		RequestHash:    reqHash,
		Now:            now,
	})
	if err != nil {
		if code, ok := domain.CodeOf(err); ok && code == domain.ErrIdempotencyConflict && s.cfg.Metrics != nil {
			s.cfg.Metrics.ObserveIdempotency("conflict")
		}
		return domain.Session{}, false, 0, err
	}
	if replayed {
		if s.cfg.Metrics != nil {
			s.cfg.Metrics.ObserveIdempotency("replayed")
		}
		return sess, true, 0, nil
	}
	if params.IdempotencyKey != "" && s.cfg.Metrics != nil {
		s.cfg.Metrics.ObserveIdempotency("created")
	}

	leaseDur := s.effectiveLeaseDuration(idleSec, ttlSec)

	// Enforce per-tenant active session concurrency quota.
	if s.quota != nil {
		qDec, qErr := s.quota.AcquireSession(ctx, tenantID, sess.SessionID, leaseDur)
		if qErr != nil {
			s.failCreatingSession(context.Background(), sess.SessionID, tenantID, "", params.IdempotencyKey)
			return domain.Session{}, false, 0, domain.WrapError(domain.ErrNodeUnavailable, "session quota backend error", qErr)
		}
		if !qDec.Allowed {
			if s.cfg.Metrics != nil {
				s.cfg.Metrics.ObserveRateLimited("active_quota")
			}
			s.failCreatingSession(context.Background(), sess.SessionID, tenantID, "", params.IdempotencyKey)
			return domain.Session{}, false, 0, domain.NewError(domain.ErrQuotaExceeded, fmt.Sprintf("tenant active session quota (%d) exceeded", qDec.Limit))
		}
	}

	leaseTok, err := domain.NewLeaseToken()
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, "", params.IdempotencyKey)
		return domain.Session{}, false, 0, domain.WrapError(domain.ErrNodeUnavailable, "generate lease token", err)
	}

	node, err := s.sched.SelectNode(ctx, params.Template)
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, "", params.IdempotencyKey)
		return domain.Session{}, false, 0, err
	}

	claim, err := s.store.ClaimSessionLease(ctx, store.ClaimSessionParams{
		SessionID:     sess.SessionID,
		TenantID:      tenantID,
		ExpectedState: domain.SessionStateCreating,
		TargetState:   domain.SessionStateCreating,
		NodeID:        node.NodeID,
		NewLeaseToken: leaseTok,
		Now:           now,
		LeaseDuration: leaseDur,
	})
	if err != nil || claim.State != store.ClaimAcquired {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, "", params.IdempotencyKey)
		return domain.Session{}, false, 0, domain.NewError(domain.ErrLeaseFenced, "failed to claim new session lease")
	}

	nodeClient, err := s.clients.Client(node.GRPCAddr)
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, leaseTok, params.IdempotencyKey)
		return domain.Session{}, false, 0, domain.WrapError(domain.ErrNodeUnavailable, "connect sandbox node", err)
	}

	rpcCtx := telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID)
	allocResp, err := nodeClient.AllocateSandbox(rpcCtx, &sandboxv1.AllocateRequest{
		SessionId:      sess.SessionID,
		TenantId:       tenantID,
		LeaseToken:     leaseTok,
		Template:       string(params.Template),
		EgressPolicy:   egressPolicyToProto(policy),
		TtlSec:         int32(ttlSec),
		IdleTimeoutSec: int32(idleSec),
	})
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, leaseTok, params.IdempotencyKey)
		return domain.Session{}, false, 0, fromGRPCError(err)
	}

	activeSess, err := s.store.TransitionSessionState(ctx, store.TransitionSessionParams{
		SessionID:          sess.SessionID,
		TenantID:           tenantID,
		ExpectedState:      domain.SessionStateCreating,
		TargetState:        domain.SessionStateActive,
		ExpectedLeaseToken: leaseTok,
		NewLeaseToken:      leaseTok,
		NodeID:             node.NodeID,
		SandboxRef:         allocResp.GetSandboxRef(),
		ColdStartMS:        allocResp.GetColdStartMs(),
		Source:             domain.SessionSource(allocResp.GetSource()),
		Now:                time.Now().UTC(),
		LeaseDuration:      leaseDur,
	})
	if err != nil {
		// Roll back remote sandbox allocation and release idempotency binding on failure.
		cleanCtx, cancel := context.WithTimeout(s.clients.OutgoingContext(context.Background()), 5*time.Second)
		_, _ = nodeClient.DestroySandbox(cleanCtx, &sandboxv1.DestroyRequest{
			SessionId:  sess.SessionID,
			LeaseToken: leaseTok,
			SandboxRef: allocResp.GetSandboxRef(),
			Force:      true,
		})
		cancel()
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, leaseTok, params.IdempotencyKey)
		return domain.Session{}, false, 0, err
	}

	return activeSess, false, 0, nil
}

func (s *Server) lookupActiveSessionNode(ctx context.Context, sessionID, tenantID string) (domain.Session, sandboxv1.SandboxNodeServiceClient, bool, error) {
	sess, found, err := s.store.GetSession(ctx, sessionID, tenantID)
	if err != nil {
		return domain.Session{}, nil, false, err
	}
	if !found {
		return domain.Session{}, nil, false, domain.NewError(domain.ErrSessionNotActive, "session not found")
	}
	if sess.State != domain.SessionStateActive || sess.SandboxRef == "" || sess.NodeID == "" {
		return domain.Session{}, nil, true, domain.NewError(domain.ErrSessionNotActive, fmt.Sprintf("session is in state %s", sess.State))
	}
	node, ok := s.sched.LookupNodeCtx(ctx, sess.NodeID)
	if !ok || node.GRPCAddr == "" {
		return domain.Session{}, nil, true, domain.NewError(domain.ErrNodeUnavailable, "assigned sandbox node unavailable")
	}
	client, err := s.clients.Client(node.GRPCAddr)
	if err != nil {
		return domain.Session{}, nil, true, domain.WrapError(domain.ErrNodeUnavailable, "dial sandbox node", err)
	}
	return sess, client, true, nil
}

func (s *Server) renewActiveLease(ctx context.Context, tenantID string, sess domain.Session, now time.Time) error {
	leaseDur := s.effectiveLeaseDuration(sess.IdleTimeoutSec, sess.TTLSec)
	renewed, err := s.store.RenewSessionLease(ctx, sess.SessionID, tenantID, sess.LeaseToken, now, leaseDur)
	if err != nil {
		return err
	}
	if !renewed {
		return domain.NewError(domain.ErrLeaseFenced, "session lease expired or fenced")
	}
	if s.quota != nil {
		_ = s.quota.RenewSession(ctx, tenantID, sess.SessionID, leaseDur)
	}
	return nil
}

func (s *Server) startExec(ctx context.Context, tenantID, sessionID string, params execParams) (execStreamHandle, bool, time.Duration, error) {
	if retryAfter, err := s.checkRateLimit(ctx, tenantID); err != nil {
		return execStreamHandle{}, true, retryAfter, err
	}
	if sessionID == "" || len(params.Command) == 0 {
		return execStreamHandle{}, true, 0, domain.NewError(domain.ErrInvalidArgument, "session_id and non-empty command are required")
	}
	sess, nodeClient, found, err := s.lookupActiveSessionNode(ctx, sessionID, tenantID)
	if err != nil {
		return execStreamHandle{}, found, 0, err
	}

	now := time.Now().UTC()
	if err := s.renewActiveLease(ctx, tenantID, sess, now); err != nil {
		return execStreamHandle{}, true, 0, err
	}

	execID := "exec-" + uuid.NewString()
	maxOut := stream.NormalizeMaxOutputBytes(params.MaxOutputBytes)
	_ = s.store.CreateExecRun(ctx, domain.ExecRun{
		ExecID:    execID,
		SessionID: sess.SessionID,
		TenantID:  tenantID,
		Command:   params.Command,
		Status:    domain.ExecStatusRunning,
		CreatedAt: now,
	})

	rpcCtx := telemetry.WithExecID(telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID), execID)
	gStream, err := nodeClient.ExecStream(rpcCtx, &sandboxv1.ExecRequest{
		ExecId:         execID,
		SessionId:      sess.SessionID,
		LeaseToken:     sess.LeaseToken,
		SandboxRef:     sess.SandboxRef,
		Cmd:            params.Command,
		Cwd:            params.Cwd,
		Env:            params.Env,
		TimeoutSec:     int32(params.TimeoutSec),
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		s.recordExecFailure(execID, domain.ExecStatusFailed, domain.ErrNodeUnavailable, now)
		return execStreamHandle{}, true, 0, fromGRPCError(err)
	}
	return execStreamHandle{
		ExecID:  execID,
		MaxOut:  maxOut,
		Started: now,
		Stream:  gStream,
	}, true, 0, nil
}

func (s *Server) collectExecOutput(h execStreamHandle) (execJSONResponse, error) {
	stdoutBuf := stream.NewBoundedBuffer(h.MaxOut)
	stderrBuf := stream.NewBoundedBuffer(h.MaxOut)
	resp := execJSONResponse{
		ExecID: h.ExecID,
		Status: domain.ExecStatusExited,
	}

	for {
		ev, err := h.Stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			appErr := fromGRPCError(err)
			code, _ := domain.CodeOf(appErr)
			s.recordExecFailure(h.ExecID, domain.ExecStatusFailed, code, h.Started)
			return execJSONResponse{}, appErr
		}
		switch p := ev.Payload.(type) {
		case *sandboxv1.ExecEvent_StdoutChunk:
			_, _ = stdoutBuf.Write(p.StdoutChunk)
		case *sandboxv1.ExecEvent_StderrChunk:
			_, _ = stderrBuf.Write(p.StderrChunk)
		case *sandboxv1.ExecEvent_Truncated:
			resp.Truncated = true
		case *sandboxv1.ExecEvent_Exited:
			resp.ExitCode = p.Exited.GetExitCode()
			resp.DurationMS = p.Exited.GetDurationMs()
			resp.Truncated = resp.Truncated || p.Exited.GetTruncated()
			if p.Exited.GetStatus() != "" {
				resp.Status = domain.ExecStatus(p.Exited.GetStatus())
			}
			resp.ErrorCode = domain.ErrorCode(p.Exited.GetErrorCode())
		case *sandboxv1.ExecEvent_Error:
			resp.Status = domain.ExecStatusFailed
			resp.ErrorCode = domain.ErrorCode(p.Error.GetErrorCode())
		}
	}

	resp.Stdout = stdoutBuf.String()
	resp.Stderr = stderrBuf.String()
	if resp.DurationMS == 0 {
		resp.DurationMS = time.Since(h.Started).Milliseconds()
	}
	ec := int(resp.ExitCode)
	_ = s.store.CompleteExecRun(context.Background(), h.ExecID, resp.Status, &ec, int64(len(resp.Stdout)), int64(len(resp.Stderr)), resp.Truncated, resp.DurationMS, resp.ErrorCode, time.Now().UTC())
	return resp, nil
}

func (s *Server) putFile(ctx context.Context, tenantID, sessionID, relPath string, body io.Reader, declaredSize int64) (putFileResult, bool, time.Duration, error) {
	if retryAfter, err := s.checkRateLimit(ctx, tenantID); err != nil {
		return putFileResult{}, true, retryAfter, err
	}
	if sessionID == "" {
		return putFileResult{}, true, 0, domain.NewError(domain.ErrInvalidArgument, "session_id is required")
	}
	cleanPath, err := workspace.ValidateRelativePath(relPath)
	if err != nil {
		return putFileResult{}, true, 0, err
	}
	if declaredSize > s.cfg.MaxFileBytes {
		return putFileResult{}, true, 0, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("file exceeds maximum allowed size of %d bytes", s.cfg.MaxFileBytes))
	}
	sess, nodeClient, found, err := s.lookupActiveSessionNode(ctx, sessionID, tenantID)
	if err != nil {
		return putFileResult{}, found, 0, err
	}
	if err := s.renewActiveLease(ctx, tenantID, sess, time.Now().UTC()); err != nil {
		return putFileResult{}, true, 0, err
	}

	rpcCtx := telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID)
	putStream, err := nodeClient.PutFile(rpcCtx)
	if err != nil {
		return putFileResult{}, true, 0, fromGRPCError(err)
	}
	if err := putStream.Send(&sandboxv1.PutFileChunk{
		Payload: &sandboxv1.PutFileChunk_Meta{
			Meta: &sandboxv1.PutFileMeta{
				SessionId:         sess.SessionID,
				LeaseToken:        sess.LeaseToken,
				SandboxRef:        sess.SandboxRef,
				Path:              cleanPath,
				Mode:              0o644,
				DeclaredSizeBytes: max(declaredSize, 0),
			},
		},
	}); err != nil {
		return putFileResult{}, true, 0, fromGRPCError(err)
	}

	limited := workspace.NewSizeLimitedHashReader(body, s.cfg.MaxFileBytes)
	bp := stream.DefaultPool.Get()
	defer stream.DefaultPool.Put(bp)
	buf := *bp

	for {
		n, readErr := limited.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			if sendErr := putStream.Send(&sandboxv1.PutFileChunk{
				Payload: &sandboxv1.PutFileChunk_Data{Data: chunk},
			}); sendErr != nil {
				return putFileResult{}, true, 0, fromGRPCError(sendErr)
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = putStream.CloseSend()
			return putFileResult{}, true, 0, readErr
		}
	}

	resp, err := putStream.CloseAndRecv()
	if err != nil {
		return putFileResult{}, true, 0, fromGRPCError(err)
	}
	return putFileResult{
		Path:      resp.GetPath(),
		SizeBytes: resp.GetSizeBytes(),
		SHA256:    resp.GetSha256(),
	}, true, 0, nil
}

func (s *Server) openGetFile(ctx context.Context, tenantID, sessionID, relPath string, maxBytes int64) (sandboxv1.SandboxNodeService_GetFileClient, bool, time.Duration, error) {
	if retryAfter, err := s.checkRateLimit(ctx, tenantID); err != nil {
		return nil, true, retryAfter, err
	}
	if sessionID == "" {
		return nil, true, 0, domain.NewError(domain.ErrInvalidArgument, "session_id is required")
	}
	cleanPath, err := workspace.ValidateRelativePath(relPath)
	if err != nil {
		return nil, true, 0, err
	}
	if maxBytes <= 0 || maxBytes > s.cfg.MaxFileBytes {
		maxBytes = s.cfg.MaxFileBytes
	}
	sess, nodeClient, found, err := s.lookupActiveSessionNode(ctx, sessionID, tenantID)
	if err != nil {
		return nil, found, 0, err
	}
	if err := s.renewActiveLease(ctx, tenantID, sess, time.Now().UTC()); err != nil {
		return nil, true, 0, err
	}

	rpcCtx := telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID)
	getStream, err := nodeClient.GetFile(rpcCtx, &sandboxv1.GetFileRequest{
		SessionId:  sess.SessionID,
		LeaseToken: sess.LeaseToken,
		SandboxRef: sess.SandboxRef,
		Path:       cleanPath,
		MaxBytes:   maxBytes,
	})
	if err != nil {
		return nil, true, 0, fromGRPCError(err)
	}
	return getStream, true, 0, nil
}

func (s *Server) pauseSession(ctx context.Context, tenantID, sessionID string) (pauseResult, bool, time.Duration, error) {
	if retryAfter, err := s.checkRateLimit(ctx, tenantID); err != nil {
		return pauseResult{}, true, retryAfter, err
	}
	sess, nodeClient, found, err := s.lookupActiveSessionNode(ctx, sessionID, tenantID)
	if err != nil {
		return pauseResult{}, found, 0, err
	}

	now := time.Now().UTC()
	leaseDur := s.effectiveLeaseDuration(sess.IdleTimeoutSec, sess.TTLSec)

	pausingSess, err := s.store.TransitionSessionState(ctx, store.TransitionSessionParams{
		SessionID:          sess.SessionID,
		TenantID:           tenantID,
		ExpectedState:      domain.SessionStateActive,
		TargetState:        domain.SessionStatePausing,
		ExpectedLeaseToken: sess.LeaseToken,
		NewLeaseToken:      sess.LeaseToken,
		Now:                now,
		LeaseDuration:      max(leaseDur, 2*time.Minute),
	})
	if err != nil {
		return pauseResult{}, true, 0, err
	}

	snapshotKey := fmt.Sprintf("snapshots/%s/%s/%d.tar.zst", tenantID, sess.SessionID, now.UnixNano())
	rpcCtx := telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID)
	snapResp, snapErr := nodeClient.SnapshotWorkspace(rpcCtx, &sandboxv1.SnapshotRequest{
		SessionId:       sess.SessionID,
		LeaseToken:      pausingSess.LeaseToken,
		SandboxRef:      pausingSess.SandboxRef,
		ObjectKey:       snapshotKey,
		MaxArchiveBytes: workspace.DefaultMaxArchiveBytes,
	})
	if snapErr != nil {
		_, rbErr := s.store.TransitionSessionState(context.Background(), store.TransitionSessionParams{
			SessionID:          sess.SessionID,
			TenantID:           tenantID,
			ExpectedState:      domain.SessionStatePausing,
			TargetState:        domain.SessionStateActive,
			ExpectedLeaseToken: pausingSess.LeaseToken,
			NewLeaseToken:      pausingSess.LeaseToken,
			Now:                time.Now().UTC(),
			LeaseDuration:      leaseDur,
		})
		if rbErr != nil {
			_, _ = s.store.TransitionSessionState(context.Background(), store.TransitionSessionParams{
				SessionID:          sess.SessionID,
				TenantID:           tenantID,
				ExpectedState:      domain.SessionStatePausing,
				TargetState:        domain.SessionStateFailed,
				ExpectedLeaseToken: pausingSess.LeaseToken,
				ClearLease:         true,
				Now:                time.Now().UTC(),
			})
		}
		return pauseResult{}, true, 0, fromGRPCError(snapErr)
	}

	destroyCtx, destroyCancel := context.WithTimeout(s.clients.OutgoingContext(context.Background()), 15*time.Second)
	_, _ = nodeClient.DestroySandbox(destroyCtx, &sandboxv1.DestroyRequest{
		SessionId:  sess.SessionID,
		LeaseToken: pausingSess.LeaseToken,
		SandboxRef: pausingSess.SandboxRef,
		Force:      true,
	})
	destroyCancel()

	s.releaseQuotaBestEffort(tenantID, sess.SessionID)

	pausedSess, err := s.store.TransitionSessionState(context.Background(), store.TransitionSessionParams{
		SessionID:          sess.SessionID,
		TenantID:           tenantID,
		ExpectedState:      domain.SessionStatePausing,
		TargetState:        domain.SessionStatePaused,
		ExpectedLeaseToken: pausingSess.LeaseToken,
		ClearLease:         true,
		SnapshotKey:        snapResp.GetObjectKey(),
		SnapshotSHA256:     snapResp.GetSha256(),
		Now:                time.Now().UTC(),
	})
	if err != nil {
		return pauseResult{}, true, 0, err
	}

	return pauseResult{
		Session:          pausedSess,
		SnapshotSHA256:   snapResp.GetSha256(),
		ArchiveSizeBytes: snapResp.GetArchiveSizeBytes(),
		FileCount:        snapResp.GetFileCount(),
	}, true, 0, nil
}

func (s *Server) resumeSession(ctx context.Context, tenantID, sessionID string) (resumeResult, bool, time.Duration, error) {
	if retryAfter, err := s.checkRateLimit(ctx, tenantID); err != nil {
		return resumeResult{}, true, retryAfter, err
	}
	sess, found, err := s.store.GetSession(ctx, sessionID, tenantID)
	if err != nil {
		return resumeResult{}, false, 0, err
	}
	if !found {
		return resumeResult{}, false, 0, domain.NewError(domain.ErrSessionNotActive, "session not found")
	}
	if sess.State != domain.SessionStatePaused || sess.SnapshotKey == "" {
		return resumeResult{}, true, 0, domain.NewError(domain.ErrSessionNotActive, fmt.Sprintf("session cannot resume from state %s", sess.State))
	}

	leaseDur := s.effectiveLeaseDuration(sess.IdleTimeoutSec, sess.TTLSec)
	if s.quota != nil {
		qDec, qErr := s.quota.AcquireSession(ctx, tenantID, sess.SessionID, leaseDur)
		if qErr != nil {
			return resumeResult{}, true, 0, domain.WrapError(domain.ErrNodeUnavailable, "session quota backend error", qErr)
		}
		if !qDec.Allowed {
			if s.cfg.Metrics != nil {
				s.cfg.Metrics.ObserveRateLimited("active_quota")
			}
			return resumeResult{}, true, 0, domain.NewError(domain.ErrQuotaExceeded, fmt.Sprintf("tenant active session quota (%d) exceeded", qDec.Limit))
		}
	}

	resumeTok, err := domain.NewLeaseToken()
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		return resumeResult{}, true, 0, domain.WrapError(domain.ErrNodeUnavailable, "generate lease token", err)
	}

	now := time.Now().UTC()
	claim, err := s.store.ClaimSessionLease(ctx, store.ClaimSessionParams{
		SessionID:     sess.SessionID,
		TenantID:      tenantID,
		ExpectedState: domain.SessionStatePaused,
		TargetState:   domain.SessionStateResuming,
		NewLeaseToken: resumeTok,
		Now:           now,
		LeaseDuration: max(leaseDur, 2*time.Minute),
	})
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		return resumeResult{}, true, 0, err
	}
	if claim.State != store.ClaimAcquired {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		return resumeResult{}, true, 0, domain.NewError(domain.ErrLeaseFenced, "session is already resuming or not paused")
	}

	rollbackPaused := func() {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		_, _ = s.store.TransitionSessionState(context.Background(), store.TransitionSessionParams{
			SessionID:          sess.SessionID,
			TenantID:           tenantID,
			ExpectedState:      domain.SessionStateResuming,
			TargetState:        domain.SessionStatePaused,
			ExpectedLeaseToken: resumeTok,
			ClearLease:         true,
			Now:                time.Now().UTC(),
		})
	}

	node, err := s.sched.SelectNode(ctx, sess.Template)
	if err != nil {
		rollbackPaused()
		return resumeResult{}, true, 0, err
	}
	nodeClient, err := s.clients.Client(node.GRPCAddr)
	if err != nil {
		rollbackPaused()
		return resumeResult{}, true, 0, domain.WrapError(domain.ErrNodeUnavailable, "connect sandbox node", err)
	}

	rpcCtx := telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID)
	allocResp, err := nodeClient.AllocateSandbox(rpcCtx, &sandboxv1.AllocateRequest{
		SessionId:      sess.SessionID,
		TenantId:       tenantID,
		LeaseToken:     resumeTok,
		Template:       string(sess.Template),
		EgressPolicy:   egressPolicyToProto(sess.EgressPolicy),
		TtlSec:         int32(sess.TTLSec),
		IdleTimeoutSec: int32(sess.IdleTimeoutSec),
	})
	if err != nil {
		rollbackPaused()
		return resumeResult{}, true, 0, fromGRPCError(err)
	}

	restoreResp, err := nodeClient.RestoreWorkspace(rpcCtx, &sandboxv1.RestoreRequest{
		SessionId:       sess.SessionID,
		LeaseToken:      resumeTok,
		SandboxRef:      allocResp.GetSandboxRef(),
		ObjectKey:       sess.SnapshotKey,
		ExpectedSha256:  sess.SnapshotSHA256,
		MaxExtractBytes: workspace.DefaultMaxExtractBytes,
		MaxFileCount:    workspace.DefaultMaxExtractFiles,
	})
	if err != nil {
		cleanCtx, cancel := context.WithTimeout(s.clients.OutgoingContext(context.Background()), 10*time.Second)
		_, _ = nodeClient.DestroySandbox(cleanCtx, &sandboxv1.DestroyRequest{
			SessionId:  sess.SessionID,
			LeaseToken: resumeTok,
			SandboxRef: allocResp.GetSandboxRef(),
			Force:      true,
		})
		cancel()
		rollbackPaused()
		return resumeResult{}, true, 0, fromGRPCError(err)
	}

	activeSess, err := s.store.TransitionSessionState(context.Background(), store.TransitionSessionParams{
		SessionID:          sess.SessionID,
		TenantID:           tenantID,
		ExpectedState:      domain.SessionStateResuming,
		TargetState:        domain.SessionStateActive,
		ExpectedLeaseToken: resumeTok,
		NewLeaseToken:      resumeTok,
		NodeID:             node.NodeID,
		SandboxRef:         allocResp.GetSandboxRef(),
		ColdStartMS:        allocResp.GetColdStartMs(),
		Source:             domain.SessionSource(allocResp.GetSource()),
		Now:                time.Now().UTC(),
		LeaseDuration:      leaseDur,
	})
	if err != nil {
		cleanCtx, cancel := context.WithTimeout(s.clients.OutgoingContext(context.Background()), 10*time.Second)
		_, _ = nodeClient.DestroySandbox(cleanCtx, &sandboxv1.DestroyRequest{
			SessionId:  sess.SessionID,
			LeaseToken: resumeTok,
			SandboxRef: allocResp.GetSandboxRef(),
			Force:      true,
		})
		cancel()
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		return resumeResult{}, true, 0, err
	}

	return resumeResult{
		Session:       activeSess,
		RestoredBytes: restoreResp.GetRestoredBytes(),
		FileCount:     restoreResp.GetFileCount(),
	}, true, 0, nil
}

// destroySession is the unified destroy orchestration path shared by DELETE /v1/sessions/{id}
// and MCP sandbox_destroy. When the assigned node is still online and DestroySandbox returns
// a non-NotFound error, the session remains in DESTROYING (30s lease) for the Lease Scavenger
// to retry rather than silently hiding a leaked container.
func (s *Server) destroySession(ctx context.Context, tenantID, sessionID string) (domain.Session, bool, error) {
	if sessionID == "" {
		return domain.Session{}, true, domain.NewError(domain.ErrInvalidArgument, "session_id is required")
	}
	sess, found, err := s.store.GetSession(ctx, sessionID, tenantID)
	if err != nil {
		return domain.Session{}, false, err
	}
	if !found {
		return domain.Session{}, false, domain.NewError(domain.ErrSessionNotActive, "session not found")
	}
	if sess.State == domain.SessionStateDestroyed {
		return sess, true, nil
	}

	now := time.Now().UTC()
	destroyTok, err := domain.NewLeaseToken()
	if err != nil {
		return domain.Session{}, true, domain.WrapError(domain.ErrNodeUnavailable, "generate token", err)
	}

	var activeTok string
	if sess.LeaseToken != "" && sess.LeaseExpiresAt != nil && now.Before(*sess.LeaseExpiresAt) {
		updated, tErr := s.store.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID:          sess.SessionID,
			TenantID:           tenantID,
			ExpectedState:      sess.State,
			TargetState:        domain.SessionStateDestroying,
			ExpectedLeaseToken: sess.LeaseToken,
			NewLeaseToken:      destroyTok,
			Now:                now,
			LeaseDuration:      30 * time.Second,
		})
		if tErr != nil {
			return domain.Session{}, true, tErr
		}
		activeTok = updated.LeaseToken
	} else {
		claim, cErr := s.store.ClaimSessionLease(ctx, store.ClaimSessionParams{
			SessionID:     sess.SessionID,
			TenantID:      tenantID,
			ExpectedState: sess.State,
			TargetState:   domain.SessionStateDestroying,
			NodeID:        sess.NodeID,
			NewLeaseToken: destroyTok,
			Now:           now,
			LeaseDuration: 30 * time.Second,
		})
		if cErr != nil {
			return domain.Session{}, true, cErr
		}
		if claim.State == store.ClaimTerminal {
			return claim.Session, true, nil
		}
		if claim.State != store.ClaimAcquired {
			return domain.Session{}, true, domain.NewError(domain.ErrLeaseFenced, "session state changed during destroy")
		}
		activeTok = destroyTok
	}

	if sess.NodeID != "" && sess.SandboxRef != "" {
		node, ok := s.sched.LookupNodeCtx(ctx, sess.NodeID)
		if ok && node.GRPCAddr != "" && node.Status != domain.NodeStatusOffline {
			if client, cErr := s.clients.Client(node.GRPCAddr); cErr == nil {
				rpcCtx, cancel := context.WithTimeout(s.clients.OutgoingContext(ctx), 10*time.Second)
				_, dErr := client.DestroySandbox(rpcCtx, &sandboxv1.DestroyRequest{
					SessionId:  sess.SessionID,
					LeaseToken: sess.LeaseToken,
					SandboxRef: sess.SandboxRef,
					Force:      true,
				})
				cancel()
				if dErr != nil && !isBenignDestroyError(dErr) {
					slog.Warn("remote sandbox destroy failed on online node; deferring cleanup to scavenger",
						"session_id", sess.SessionID,
						"node_id", sess.NodeID,
						"sandbox_ref", sess.SandboxRef,
						"error", dErr,
					)
					if s.cfg.Metrics != nil {
						s.cfg.Metrics.ObserveLeaseTransition(string(domain.SessionStateDestroying), string(domain.SessionStateDestroyed), "deferred")
					}
					return domain.Session{}, true, fromGRPCError(dErr)
				}
			}
		}
	}

	s.releaseQuotaBestEffort(tenantID, sess.SessionID)

	destroyed, err := s.store.TransitionSessionState(ctx, store.TransitionSessionParams{
		SessionID:          sess.SessionID,
		TenantID:           tenantID,
		ExpectedState:      domain.SessionStateDestroying,
		TargetState:        domain.SessionStateDestroyed,
		ExpectedLeaseToken: activeTok,
		ClearLease:         true,
		Now:                time.Now().UTC(),
	})
	if err != nil {
		return domain.Session{}, true, err
	}
	return destroyed, true, nil
}

// isBenignDestroyError reports errors where the container is already gone or the
// node is unreachable/offline, allowing destroy to finalize cleanly.
func isBenignDestroyError(err error) bool {
	if err == nil {
		return true
	}
	if code, ok := domain.CodeOf(err); ok && code == domain.ErrSessionNotActive {
		return true
	}
	st, ok := status.FromError(err)
	if !ok {
		return false
	}
	switch st.Code() {
	case codes.NotFound, codes.Unavailable:
		return true
	}
	appErr := fromGRPCError(err)
	if code, ok := domain.CodeOf(appErr); ok && code == domain.ErrSessionNotActive {
		return true
	}
	return false
}
