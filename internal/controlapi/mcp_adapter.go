package controlapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/mcpserver"
	"github.com/kaii9/agent-sandbox/internal/store"
	"github.com/kaii9/agent-sandbox/internal/stream"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
	"github.com/kaii9/agent-sandbox/internal/workspace"
)

// CreateSessionForTenant implements mcpserver.Backend sharing exact rate-limit,
// active-session quota, Idempotency-Key, Warm-Pool-first scheduling, and Lease CAS logic.
func (s *Server) CreateSessionForTenant(ctx context.Context, tenantID string, in mcpserver.CreateInput) (mcpserver.CreateOutput, error) {
	if s.rateLimiter != nil {
		dec, err := s.rateLimiter.Allow(ctx, tenantID)
		if err != nil {
			return mcpserver.CreateOutput{}, domain.WrapError(domain.ErrNodeUnavailable, "rate limiter error", err)
		}
		if !dec.Allowed {
			if s.cfg.Metrics != nil {
				s.cfg.Metrics.ObserveRateLimited("rpm")
			}
			return mcpserver.CreateOutput{}, domain.NewError(domain.ErrRateLimited, "tenant rate limit exceeded")
		}
	}

	tmpl := domain.Template(in.Template)
	if !domain.IsValidTemplate(tmpl) {
		return mcpserver.CreateOutput{}, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("unsupported template %q", in.Template))
	}

	rawPolicy := domain.DefaultEgressPolicy()
	if len(in.AllowDomains) > 0 {
		rawPolicy = domain.EgressPolicy{
			Mode:           domain.EgressModeAllowlist,
			AllowedDomains: in.AllowDomains,
		}
	}
	policy, err := rawPolicy.NormalizeAndValidate()
	if err != nil {
		return mcpserver.CreateOutput{}, err
	}
	ttlSec := in.TTLSec
	if ttlSec <= 0 {
		ttlSec = defaultTTLSec
	}
	idleSec := defaultIdleTimeoutSec

	reqHash := ""
	if in.IdempotencyKey != "" {
		reqHash = fingerprintCreateSession(tmpl, ttlSec, idleSec, policy)
	}

	now := time.Now().UTC()
	sess, replayed, err := s.store.CreateSession(ctx, store.CreateSessionParams{
		TenantID:       tenantID,
		Template:       tmpl,
		EgressPolicy:   policy,
		IdleTimeoutSec: idleSec,
		TTLSec:         ttlSec,
		IdempotencyKey: in.IdempotencyKey,
		RequestHash:    reqHash,
		Now:            now,
	})
	if err != nil {
		return mcpserver.CreateOutput{}, err
	}
	if replayed {
		return toMCPCreateOutput(sess), nil
	}

	leaseDur := s.effectiveLeaseDuration(idleSec, ttlSec)
	if s.quota != nil {
		qDec, qErr := s.quota.AcquireSession(ctx, tenantID, sess.SessionID, leaseDur)
		if qErr != nil {
			s.failCreatingSession(context.Background(), sess.SessionID, tenantID, "")
			return mcpserver.CreateOutput{}, domain.WrapError(domain.ErrNodeUnavailable, "quota backend error", qErr)
		}
		if !qDec.Allowed {
			s.failCreatingSession(context.Background(), sess.SessionID, tenantID, "")
			return mcpserver.CreateOutput{}, domain.NewError(domain.ErrQuotaExceeded, fmt.Sprintf("tenant active session quota (%d) exceeded", qDec.Limit))
		}
	}

	leaseTok, err := domain.NewLeaseToken()
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		return mcpserver.CreateOutput{}, domain.WrapError(domain.ErrNodeUnavailable, "generate lease token", err)
	}

	node, err := s.sched.SelectNode(ctx, tmpl)
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, "")
		return mcpserver.CreateOutput{}, err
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
		return mcpserver.CreateOutput{}, domain.NewError(domain.ErrLeaseFenced, "failed to claim session lease")
	}

	nodeClient, err := s.clients.Client(node.GRPCAddr)
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, leaseTok)
		return mcpserver.CreateOutput{}, domain.WrapError(domain.ErrNodeUnavailable, "dial sandbox node", err)
	}

	rpcCtx := telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID)
	allocResp, err := nodeClient.AllocateSandbox(rpcCtx, &sandboxv1.AllocateRequest{
		SessionId:      sess.SessionID,
		TenantId:       tenantID,
		LeaseToken:     leaseTok,
		Template:       string(tmpl),
		EgressPolicy:   egressPolicyToProto(policy),
		TtlSec:         int32(ttlSec),
		IdleTimeoutSec: int32(idleSec),
	})
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, leaseTok)
		return mcpserver.CreateOutput{}, fromGRPCError(err)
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
		cleanCtx, cancel := context.WithTimeout(s.clients.OutgoingContext(context.Background()), 5*time.Second)
		_, _ = nodeClient.DestroySandbox(cleanCtx, &sandboxv1.DestroyRequest{
			SessionId:  sess.SessionID,
			LeaseToken: leaseTok,
			SandboxRef: allocResp.GetSandboxRef(),
			Force:      true,
		})
		cancel()
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		return mcpserver.CreateOutput{}, err
	}
	return toMCPCreateOutput(activeSess), nil
}

func (s *Server) ExecForTenant(ctx context.Context, tenantID string, in mcpserver.ExecInput) (mcpserver.ExecOutput, error) {
	if in.SessionID == "" || len(in.Command) == 0 {
		return mcpserver.ExecOutput{}, domain.NewError(domain.ErrInvalidArgument, "session_id and non-empty command are required")
	}
	sess, nodeClient, err := s.lookupActiveSessionNode(ctx, in.SessionID, tenantID)
	if err != nil {
		return mcpserver.ExecOutput{}, err
	}

	now := time.Now().UTC()
	leaseDur := s.effectiveLeaseDuration(sess.IdleTimeoutSec, sess.TTLSec)
	if renewed, rErr := s.store.RenewSessionLease(ctx, sess.SessionID, tenantID, sess.LeaseToken, now, leaseDur); rErr != nil {
		return mcpserver.ExecOutput{}, rErr
	} else if !renewed {
		return mcpserver.ExecOutput{}, domain.NewError(domain.ErrLeaseFenced, "session lease expired or fenced")
	}
	if s.quota != nil {
		_ = s.quota.RenewSession(ctx, tenantID, sess.SessionID, leaseDur)
	}

	execID := "exec-" + uuid.NewString()
	maxOut := stream.NormalizeMaxOutputBytes(in.MaxOutputBytes)
	_ = s.store.CreateExecRun(ctx, domain.ExecRun{
		ExecID:    execID,
		SessionID: sess.SessionID,
		TenantID:  tenantID,
		Command:   in.Command,
		Status:    domain.ExecStatusRunning,
		CreatedAt: now,
	})

	rpcCtx := telemetry.WithExecID(telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID), execID)
	gStream, err := nodeClient.ExecStream(rpcCtx, &sandboxv1.ExecRequest{
		ExecId:         execID,
		SessionId:      sess.SessionID,
		LeaseToken:     sess.LeaseToken,
		SandboxRef:     sess.SandboxRef,
		Cmd:            in.Command,
		Cwd:            in.Cwd,
		TimeoutSec:     int32(in.TimeoutSec),
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		s.recordExecFailure(execID, domain.ExecStatusFailed, domain.ErrNodeUnavailable, now)
		return mcpserver.ExecOutput{}, fromGRPCError(err)
	}

	stdoutBuf := stream.NewBoundedBuffer(maxOut)
	stderrBuf := stream.NewBoundedBuffer(maxOut)
	out := mcpserver.ExecOutput{
		ExecID: execID,
		Status: string(domain.ExecStatusExited),
	}
	for {
		ev, recvErr := gStream.Recv()
		if errors.Is(recvErr, io.EOF) {
			break
		}
		if recvErr != nil {
			appErr := fromGRPCError(recvErr)
			code, _ := domain.CodeOf(appErr)
			s.recordExecFailure(execID, domain.ExecStatusFailed, code, now)
			return mcpserver.ExecOutput{}, appErr
		}
		switch p := ev.Payload.(type) {
		case *sandboxv1.ExecEvent_StdoutChunk:
			_, _ = stdoutBuf.Write(p.StdoutChunk)
		case *sandboxv1.ExecEvent_StderrChunk:
			_, _ = stderrBuf.Write(p.StderrChunk)
		case *sandboxv1.ExecEvent_Truncated:
			out.Truncated = true
		case *sandboxv1.ExecEvent_Exited:
			out.ExitCode = p.Exited.GetExitCode()
			out.DurationMS = p.Exited.GetDurationMs()
			out.Truncated = out.Truncated || p.Exited.GetTruncated()
			if p.Exited.GetStatus() != "" {
				out.Status = p.Exited.GetStatus()
			}
			out.ErrorCode = p.Exited.GetErrorCode()
		case *sandboxv1.ExecEvent_Error:
			out.Status = string(domain.ExecStatusFailed)
			out.ErrorCode = p.Error.GetErrorCode()
		}
	}

	out.Stdout = stdoutBuf.String()
	out.Stderr = stderrBuf.String()
	if out.DurationMS == 0 {
		out.DurationMS = time.Since(now).Milliseconds()
	}
	ec := int(out.ExitCode)
	_ = s.store.CompleteExecRun(context.Background(), execID, domain.ExecStatus(out.Status), &ec, int64(len(out.Stdout)), int64(len(out.Stderr)), out.Truncated, out.DurationMS, domain.ErrorCode(out.ErrorCode), time.Now().UTC())
	return out, nil
}

func (s *Server) WriteFileForTenant(ctx context.Context, tenantID string, relPath string, data []byte) (mcpserver.WriteFileOutput, error) {
	sessionID := mcpserver.WriteSessionIDFromContext(ctx)
	if sessionID == "" {
		return mcpserver.WriteFileOutput{}, domain.NewError(domain.ErrInvalidArgument, "session_id is required")
	}
	cleanPath, err := workspace.ValidateRelativePath(relPath)
	if err != nil {
		return mcpserver.WriteFileOutput{}, err
	}
	if int64(len(data)) > s.cfg.MaxFileBytes {
		return mcpserver.WriteFileOutput{}, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("file exceeds max allowed size %d bytes", s.cfg.MaxFileBytes))
	}
	sess, nodeClient, err := s.lookupActiveSessionNode(ctx, sessionID, tenantID)
	if err != nil {
		return mcpserver.WriteFileOutput{}, err
	}

	rpcCtx := telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID)
	putStream, err := nodeClient.PutFile(rpcCtx)
	if err != nil {
		return mcpserver.WriteFileOutput{}, fromGRPCError(err)
	}
	if err := putStream.Send(&sandboxv1.PutFileChunk{
		Payload: &sandboxv1.PutFileChunk_Meta{
			Meta: &sandboxv1.PutFileMeta{
				SessionId:         sess.SessionID,
				LeaseToken:        sess.LeaseToken,
				SandboxRef:        sess.SandboxRef,
				Path:              cleanPath,
				Mode:              0o644,
				DeclaredSizeBytes: int64(len(data)),
			},
		},
	}); err != nil {
		return mcpserver.WriteFileOutput{}, fromGRPCError(err)
	}
	for off := 0; off < len(data); {
		end := min(off+stream.DefaultChunkSize, len(data))
		if err := putStream.Send(&sandboxv1.PutFileChunk{
			Payload: &sandboxv1.PutFileChunk_Data{Data: data[off:end]},
		}); err != nil {
			return mcpserver.WriteFileOutput{}, fromGRPCError(err)
		}
		off = end
	}
	resp, err := putStream.CloseAndRecv()
	if err != nil {
		return mcpserver.WriteFileOutput{}, fromGRPCError(err)
	}
	return mcpserver.WriteFileOutput{
		Path:      resp.GetPath(),
		SizeBytes: resp.GetSizeBytes(),
		SHA256:    resp.GetSha256(),
	}, nil
}

func (s *Server) ReadFileForTenant(ctx context.Context, tenantID string, sessionID, relPath string, maxBytes int64) ([]byte, string, error) {
	if sessionID == "" {
		return nil, "", domain.NewError(domain.ErrInvalidArgument, "session_id is required")
	}
	cleanPath, err := workspace.ValidateRelativePath(relPath)
	if err != nil {
		return nil, "", err
	}
	if maxBytes <= 0 || maxBytes > s.cfg.MaxFileBytes {
		maxBytes = s.cfg.MaxFileBytes
	}
	sess, nodeClient, err := s.lookupActiveSessionNode(ctx, sessionID, tenantID)
	if err != nil {
		return nil, "", err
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
		return nil, "", fromGRPCError(err)
	}

	var buf bytes.Buffer
	var remoteSHA string
	for {
		chunk, recvErr := getStream.Recv()
		if errors.Is(recvErr, io.EOF) {
			break
		}
		if recvErr != nil {
			return nil, "", fromGRPCError(recvErr)
		}
		if d := chunk.GetData(); len(d) > 0 {
			buf.Write(d)
		}
		if m := chunk.GetMeta(); m != nil && m.GetSha256() != "" {
			remoteSHA = m.GetSha256()
		}
	}
	if remoteSHA == "" {
		sum := sha256.Sum256(buf.Bytes())
		remoteSHA = hex.EncodeToString(sum[:])
	}
	return buf.Bytes(), remoteSHA, nil
}

func (s *Server) DestroySessionForTenant(ctx context.Context, tenantID, sessionID string) (mcpserver.DestroyOutput, error) {
	if sessionID == "" {
		return mcpserver.DestroyOutput{}, domain.NewError(domain.ErrInvalidArgument, "session_id is required")
	}
	sess, found, err := s.store.GetSession(ctx, sessionID, tenantID)
	if err != nil {
		return mcpserver.DestroyOutput{}, err
	}
	if !found {
		return mcpserver.DestroyOutput{}, domain.NewError(domain.ErrSessionNotActive, "session not found")
	}
	if sess.State == domain.SessionStateDestroyed {
		return mcpserver.DestroyOutput{SessionID: sess.SessionID, State: string(sess.State), Destroyed: true}, nil
	}

	now := time.Now().UTC()
	destroyTok, err := domain.NewLeaseToken()
	if err != nil {
		return mcpserver.DestroyOutput{}, domain.WrapError(domain.ErrNodeUnavailable, "generate token", err)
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
			return mcpserver.DestroyOutput{}, tErr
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
			return mcpserver.DestroyOutput{}, cErr
		}
		if claim.State == store.ClaimTerminal {
			return mcpserver.DestroyOutput{SessionID: sess.SessionID, State: string(claim.Session.State), Destroyed: true}, nil
		}
		if claim.State != store.ClaimAcquired {
			return mcpserver.DestroyOutput{}, domain.NewError(domain.ErrLeaseFenced, "session state changed during destroy")
		}
		activeTok = destroyTok
	}

	if sess.NodeID != "" && sess.SandboxRef != "" {
		if node, ok := s.sched.LookupNode(sess.NodeID); ok && node.GRPCAddr != "" {
			if client, cErr := s.clients.Client(node.GRPCAddr); cErr == nil {
				rpcCtx, cancel := context.WithTimeout(s.clients.OutgoingContext(ctx), 10*time.Second)
				_, _ = client.DestroySandbox(rpcCtx, &sandboxv1.DestroyRequest{
					SessionId:  sess.SessionID,
					LeaseToken: sess.LeaseToken,
					SandboxRef: sess.SandboxRef,
					Force:      true,
				})
				cancel()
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
		return mcpserver.DestroyOutput{}, err
	}
	return mcpserver.DestroyOutput{SessionID: destroyed.SessionID, State: string(destroyed.State), Destroyed: true}, nil
}

func (s *Server) lookupActiveSessionNode(ctx context.Context, sessionID, tenantID string) (domain.Session, sandboxv1.SandboxNodeServiceClient, error) {
	sess, found, err := s.store.GetSession(ctx, sessionID, tenantID)
	if err != nil {
		return domain.Session{}, nil, err
	}
	if !found {
		return domain.Session{}, nil, domain.NewError(domain.ErrSessionNotActive, "session not found")
	}
	if sess.State != domain.SessionStateActive || sess.SandboxRef == "" || sess.NodeID == "" {
		return domain.Session{}, nil, domain.NewError(domain.ErrSessionNotActive, fmt.Sprintf("session is in state %s", sess.State))
	}
	node, ok := s.sched.LookupNode(sess.NodeID)
	if !ok || node.GRPCAddr == "" {
		return domain.Session{}, nil, domain.NewError(domain.ErrNodeUnavailable, "assigned sandbox node unavailable")
	}
	client, err := s.clients.Client(node.GRPCAddr)
	if err != nil {
		return domain.Session{}, nil, domain.WrapError(domain.ErrNodeUnavailable, "dial sandbox node", err)
	}
	return sess, client, nil
}

func toMCPCreateOutput(s domain.Session) mcpserver.CreateOutput {
	out := mcpserver.CreateOutput{
		SessionID:   s.SessionID,
		State:       string(s.State),
		Source:      string(s.Source),
		ColdStartMS: s.ColdStartMS,
	}
	if s.LeaseExpiresAt != nil {
		out.ExpiresAt = s.LeaseExpiresAt.UTC().Format(time.RFC3339)
	}
	return out
}
