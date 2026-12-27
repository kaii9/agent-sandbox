package controlapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/mcpserver"
	"github.com/kaii9/agent-sandbox/internal/ratelimit"
	"github.com/kaii9/agent-sandbox/internal/scheduler"
	"github.com/kaii9/agent-sandbox/internal/store"
	"github.com/kaii9/agent-sandbox/internal/stream"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
	"github.com/kaii9/agent-sandbox/internal/workspace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	defaultIdleTimeoutSec = 900
	defaultTTLSec         = 3600
	defaultLeaseDuration  = 60 * time.Second
	maxCreateBodyBytes    = 64 * 1024
	maxExecBodyBytes      = 256 * 1024
)

// Config tunes Control Plane HTTP/SSE behavior.
type Config struct {
	DefaultLeaseDuration time.Duration
	MaxFileBytes         int64
	Metrics              *telemetry.Metrics
}

// Server exposes the external Control Plane HTTP + SSE API.
type Server struct {
	store       store.Store
	sched       *scheduler.Scheduler
	clients     *scheduler.NodeClientPool
	auth        Authenticator
	rateLimiter ratelimit.RateLimiter
	quota       ratelimit.SessionQuota
	cfg         Config
}

// NewServer creates a Control Plane HTTP/SSE API server.
func NewServer(
	st store.Store,
	sched *scheduler.Scheduler,
	clients *scheduler.NodeClientPool,
	auth Authenticator,
	rateLimiter ratelimit.RateLimiter,
	quota ratelimit.SessionQuota,
	cfg Config,
) (*Server, error) {
	if st == nil || sched == nil || clients == nil || auth == nil {
		return nil, domain.NewError(domain.ErrInvalidArgument, "store, scheduler, client pool, and authenticator are required")
	}
	if cfg.DefaultLeaseDuration <= 0 {
		cfg.DefaultLeaseDuration = defaultLeaseDuration
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = workspace.DefaultMaxFileBytes
	}
	return &Server{
		store:       st,
		sched:       sched,
		clients:     clients,
		auth:        auth,
		rateLimiter: rateLimiter,
		quota:       quota,
		cfg:         cfg,
	}, nil
}

// Router builds the chi HTTP handler with OTel tracing, Prometheus metrics, and Bearer auth.
func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(telemetry.HTTP)
	r.Use(s.metricsMiddleware)

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	r.Route("/v1", func(v1 chi.Router) {
		v1.Use(s.authMiddleware)

		v1.Post("/sessions", s.handleCreateSession)
		v1.Get("/sessions/{id}", s.handleGetSession)
		v1.Post("/sessions/{id}/exec", s.handleExec)
		v1.Put("/sessions/{id}/files", s.handlePutFile)
		v1.Get("/sessions/{id}/files", s.handleGetFile)
		v1.Post("/sessions/{id}/pause", s.handlePauseSession)
		v1.Post("/sessions/{id}/resume", s.handleResumeSession)
		v1.Delete("/sessions/{id}", s.handleDeleteSession)
	})

	// Mount native MCP Streamable HTTP endpoint protected by the same Bearer auth middleware.
	mcpHandler := mcpserver.NewStreamableHTTPHandler(s, TenantIDFromContext)
	r.With(s.authMiddleware).Handle("/mcp", mcpHandler)

	return r
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := extractBearerToken(r)
		tenantID, ok := s.auth.Authenticate(r.Context(), token)
		if !ok {
			writeAppError(w, domain.NewError(domain.ErrUnauthorized, "missing or invalid bearer api key"))
			return
		}
		ctx := context.WithValue(r.Context(), tenantContextKey{}, tenantID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if s.cfg.Metrics != nil {
			route := "unknown"
			if rc := chi.RouteContext(r.Context()); rc != nil && rc.RoutePattern() != "" {
				route = rc.RoutePattern()
			}
			s.cfg.Metrics.ObserveHTTP(r.Method, route, rec.status, time.Since(started))
		}
	})
}

type createSessionRequest struct {
	Template       domain.Template     `json:"template"`
	TTLSec         int                 `json:"ttl_sec,omitempty"`
	IdleTimeoutSec int                 `json:"idle_timeout_sec,omitempty"`
	EgressPolicy   domain.EgressPolicy `json:"egress_policy,omitempty"`
}

type sessionResponse struct {
	SessionID    string               `json:"session_id"`
	Template     domain.Template      `json:"template"`
	State        domain.SessionState  `json:"state"`
	Source       domain.SessionSource `json:"source,omitempty"`
	SnapshotKey  string               `json:"snapshot_key,omitempty"`
	ColdStartMS  int64                `json:"cold_start_ms"`
	EgressPolicy domain.EgressPolicy  `json:"egress_policy"`
	ExpiresAt    *time.Time           `json:"expires_at,omitempty"`
	CreatedAt    time.Time            `json:"created_at"`
	LastActiveAt time.Time            `json:"last_active_at"`
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)

	if s.rateLimiter != nil {
		dec, err := s.rateLimiter.Allow(ctx, tenantID)
		if err != nil {
			writeAppError(w, domain.WrapError(domain.ErrNodeUnavailable, "rate limiter error", err))
			return
		}
		if !dec.Allowed {
			if s.cfg.Metrics != nil {
				s.cfg.Metrics.ObserveRateLimited("rpm")
			}
			retrySec := int(dec.RetryAfter.Seconds())
			if retrySec < 1 {
				retrySec = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(retrySec))
			writeAppError(w, domain.NewError(domain.ErrRateLimited, "tenant rate limit exceeded"))
			return
		}
	}

	var req createSessionRequest
	if err := decodeJSONBody(r, maxCreateBodyBytes, &req); err != nil {
		writeAppError(w, err)
		return
	}
	if !domain.IsValidTemplate(req.Template) {
		writeAppError(w, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("unsupported template %q", req.Template)))
		return
	}
	policy, err := req.EgressPolicy.NormalizeAndValidate()
	if err != nil {
		writeAppError(w, err)
		return
	}
	if req.TTLSec <= 0 {
		req.TTLSec = defaultTTLSec
	}
	if req.IdleTimeoutSec <= 0 {
		req.IdleTimeoutSec = defaultIdleTimeoutSec
	}

	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	reqHash := ""
	if idemKey != "" {
		reqHash = fingerprintCreateSession(req.Template, req.TTLSec, req.IdleTimeoutSec, policy)
	}

	now := time.Now().UTC()
	sess, replayed, err := s.store.CreateSession(ctx, store.CreateSessionParams{
		TenantID:       tenantID,
		Template:       req.Template,
		EgressPolicy:   policy,
		IdleTimeoutSec: req.IdleTimeoutSec,
		TTLSec:         req.TTLSec,
		IdempotencyKey: idemKey,
		RequestHash:    reqHash,
		Now:            now,
	})
	if err != nil {
		if code, ok := domain.CodeOf(err); ok && code == domain.ErrIdempotencyConflict && s.cfg.Metrics != nil {
			s.cfg.Metrics.ObserveIdempotency("conflict")
		}
		writeAppError(w, err)
		return
	}
	if replayed {
		if s.cfg.Metrics != nil {
			s.cfg.Metrics.ObserveIdempotency("replayed")
		}
		writeJSON(w, http.StatusOK, toSessionResponse(sess))
		return
	}
	if idemKey != "" && s.cfg.Metrics != nil {
		s.cfg.Metrics.ObserveIdempotency("created")
	}

	leaseDur := s.effectiveLeaseDuration(req.IdleTimeoutSec, req.TTLSec)

	// Enforce per-tenant active session concurrency quota.
	if s.quota != nil {
		qDec, qErr := s.quota.AcquireSession(ctx, tenantID, sess.SessionID, leaseDur)
		if qErr != nil {
			s.failCreatingSession(context.Background(), sess.SessionID, tenantID, "")
			writeAppError(w, domain.WrapError(domain.ErrNodeUnavailable, "session quota backend error", qErr))
			return
		}
		if !qDec.Allowed {
			if s.cfg.Metrics != nil {
				s.cfg.Metrics.ObserveRateLimited("active_quota")
			}
			s.failCreatingSession(context.Background(), sess.SessionID, tenantID, "")
			writeAppError(w, domain.NewError(domain.ErrQuotaExceeded, fmt.Sprintf("tenant active session quota (%d) exceeded", qDec.Limit)))
			return
		}
	}

	leaseTok, err := domain.NewLeaseToken()
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		writeAppError(w, domain.WrapError(domain.ErrNodeUnavailable, "generate lease token", err))
		return
	}

	node, err := s.sched.SelectNode(ctx, req.Template)
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, "")
		writeAppError(w, err)
		return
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
		writeAppError(w, domain.NewError(domain.ErrLeaseFenced, "failed to claim new session lease"))
		return
	}

	nodeClient, err := s.clients.Client(node.GRPCAddr)
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, leaseTok)
		writeAppError(w, domain.WrapError(domain.ErrNodeUnavailable, "connect sandbox node", err))
		return
	}

	rpcCtx := telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID)
	allocResp, err := nodeClient.AllocateSandbox(rpcCtx, &sandboxv1.AllocateRequest{
		SessionId:      sess.SessionID,
		TenantId:       tenantID,
		LeaseToken:     leaseTok,
		Template:       string(req.Template),
		EgressPolicy:   egressPolicyToProto(policy),
		TtlSec:         int32(req.TTLSec),
		IdleTimeoutSec: int32(req.IdleTimeoutSec),
	})
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		s.failCreatingSession(context.Background(), sess.SessionID, tenantID, leaseTok)
		writeAppError(w, fromGRPCError(err))
		return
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
		// Roll back remote sandbox allocation if DB transition was fenced or failed.
		cleanCtx, cancel := context.WithTimeout(s.clients.OutgoingContext(context.Background()), 5*time.Second)
		_, _ = nodeClient.DestroySandbox(cleanCtx, &sandboxv1.DestroyRequest{
			SessionId:  sess.SessionID,
			LeaseToken: leaseTok,
			SandboxRef: allocResp.GetSandboxRef(),
			Force:      true,
		})
		cancel()
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, toSessionResponse(activeSess))
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	tenantID, _ := TenantIDFromContext(r.Context())
	sessionID := chi.URLParam(r, "id")
	sess, found, err := s.store.GetSession(r.Context(), sessionID, tenantID)
	if err != nil {
		writeAppError(w, err)
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error_code": domain.ErrSessionNotActive,
			"message":    "session not found",
		})
		return
	}
	writeJSON(w, http.StatusOK, toSessionResponse(sess))
}

type execHTTPRequest struct {
	Cmd            []string          `json:"cmd"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	TimeoutSec     int               `json:"timeout_sec,omitempty"`
	MaxOutputBytes int64             `json:"max_output_bytes,omitempty"`
}

type execJSONResponse struct {
	ExecID     string            `json:"exec_id"`
	ExitCode   int32             `json:"exit_code"`
	Stdout     string            `json:"stdout"`
	Stderr     string            `json:"stderr"`
	Truncated  bool              `json:"truncated"`
	DurationMS int64             `json:"duration_ms"`
	Status     domain.ExecStatus `json:"status"`
	ErrorCode  domain.ErrorCode  `json:"error_code,omitempty"`
}

func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)
	sessionID := chi.URLParam(r, "id")

	var req execHTTPRequest
	if err := decodeJSONBody(r, maxExecBodyBytes, &req); err != nil {
		writeAppError(w, err)
		return
	}
	if len(req.Cmd) == 0 {
		writeAppError(w, domain.NewError(domain.ErrInvalidArgument, "cmd must be a non-empty array"))
		return
	}

	sess, nodeClient, ok := s.resolveActiveSessionNode(w, r, sessionID, tenantID)
	if !ok {
		return
	}

	leaseDur := s.effectiveLeaseDuration(sess.IdleTimeoutSec, sess.TTLSec)
	now := time.Now().UTC()
	if renewed, err := s.store.RenewSessionLease(ctx, sess.SessionID, tenantID, sess.LeaseToken, now, leaseDur); err != nil {
		writeAppError(w, err)
		return
	} else if !renewed {
		writeAppError(w, domain.NewError(domain.ErrLeaseFenced, "session lease expired or fenced"))
		return
	}
	if s.quota != nil {
		_ = s.quota.RenewSession(ctx, tenantID, sess.SessionID, leaseDur)
	}

	execID := "exec-" + uuid.NewString()
	maxOut := stream.NormalizeMaxOutputBytes(req.MaxOutputBytes)
	_ = s.store.CreateExecRun(ctx, domain.ExecRun{
		ExecID:    execID,
		SessionID: sess.SessionID,
		TenantID:  tenantID,
		Command:   req.Cmd,
		Status:    domain.ExecStatusRunning,
		CreatedAt: now,
	})

	rpcCtx := telemetry.WithExecID(telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID), execID)
	gStream, err := nodeClient.ExecStream(rpcCtx, &sandboxv1.ExecRequest{
		ExecId:         execID,
		SessionId:      sess.SessionID,
		LeaseToken:     sess.LeaseToken,
		SandboxRef:     sess.SandboxRef,
		Cmd:            req.Cmd,
		Cwd:            req.Cwd,
		Env:            req.Env,
		TimeoutSec:     int32(req.TimeoutSec),
		MaxOutputBytes: maxOut,
	})
	if err != nil {
		s.recordExecFailure(execID, domain.ExecStatusFailed, domain.ErrNodeUnavailable, now)
		writeAppError(w, fromGRPCError(err))
		return
	}

	if wantsJSONExec(r) {
		s.serveExecJSON(w, execID, maxOut, now, gStream)
		return
	}
	s.serveExecSSE(w, execID, now, gStream)
}

func (s *Server) serveExecSSE(w http.ResponseWriter, execID string, started time.Time, gStream sandboxv1.SandboxNodeService_ExecStreamClient) {
	sse := stream.NewSSEWriter(w)
	var finalStatus = domain.ExecStatusExited
	var finalExitCode *int
	var stdoutBytes, stderrBytes, durationMS int64
	var truncated bool
	var finalErrCode domain.ErrorCode

	for {
		ev, err := gStream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled {
				finalStatus = domain.ExecStatusCanceled
			} else {
				appErr := fromGRPCError(err)
				code, _ := domain.CodeOf(appErr)
				if code == "" {
					code = domain.ErrNodeUnavailable
				}
				finalStatus = domain.ExecStatusFailed
				finalErrCode = code
				_ = sse.WriteEvent("error", 0, map[string]any{
					"exec_id":    execID,
					"error_code": code,
					"message":    appErr.Error(),
				})
			}
			break
		}

		switch p := ev.Payload.(type) {
		case *sandboxv1.ExecEvent_Started:
			_ = sse.WriteEvent("start", ev.GetSeq(), map[string]any{
				"exec_id": execID,
				"pid":     p.Started.GetPid(),
			})
		case *sandboxv1.ExecEvent_StdoutChunk:
			stdoutBytes += int64(len(p.StdoutChunk))
			_ = sse.WriteDataChunk("stdout", ev.GetSeq(), p.StdoutChunk)
		case *sandboxv1.ExecEvent_StderrChunk:
			stderrBytes += int64(len(p.StderrChunk))
			_ = sse.WriteDataChunk("stderr", ev.GetSeq(), p.StderrChunk)
		case *sandboxv1.ExecEvent_Truncated:
			truncated = true
			_ = sse.WriteEvent("truncated", ev.GetSeq(), map[string]any{
				"error_code":       domain.ErrOutputTruncated,
				"max_output_bytes": p.Truncated.GetMaxOutputBytes(),
				"stdout_bytes":     p.Truncated.GetStdoutBytes(),
				"stderr_bytes":     p.Truncated.GetStderrBytes(),
			})
		case *sandboxv1.ExecEvent_Exited:
			ec := int(p.Exited.GetExitCode())
			finalExitCode = &ec
			stdoutBytes = p.Exited.GetStdoutBytes()
			stderrBytes = p.Exited.GetStderrBytes()
			durationMS = p.Exited.GetDurationMs()
			truncated = p.Exited.GetTruncated()
			if p.Exited.GetStatus() != "" {
				finalStatus = domain.ExecStatus(p.Exited.GetStatus())
			}
			finalErrCode = domain.ErrorCode(p.Exited.GetErrorCode())
			_ = sse.WriteEvent("exit", ev.GetSeq(), map[string]any{
				"exec_id":      execID,
				"exit_code":    p.Exited.GetExitCode(),
				"duration_ms":  durationMS,
				"stdout_bytes": stdoutBytes,
				"stderr_bytes": stderrBytes,
				"truncated":    truncated,
				"status":       finalStatus,
				"error_code":   finalErrCode,
			})
		case *sandboxv1.ExecEvent_Error:
			finalStatus = domain.ExecStatusFailed
			finalErrCode = domain.ErrorCode(p.Error.GetErrorCode())
			_ = sse.WriteEvent("error", ev.GetSeq(), map[string]any{
				"exec_id":    execID,
				"error_code": p.Error.GetErrorCode(),
				"message":    p.Error.GetMessage(),
			})
		}
	}

	if durationMS == 0 {
		durationMS = time.Since(started).Milliseconds()
	}
	_ = s.store.CompleteExecRun(context.Background(), execID, finalStatus, finalExitCode, stdoutBytes, stderrBytes, truncated, durationMS, finalErrCode, time.Now().UTC())
}

func (s *Server) serveExecJSON(w http.ResponseWriter, execID string, maxOut int64, started time.Time, gStream sandboxv1.SandboxNodeService_ExecStreamClient) {
	stdoutBuf := stream.NewBoundedBuffer(maxOut)
	stderrBuf := stream.NewBoundedBuffer(maxOut)
	resp := execJSONResponse{
		ExecID: execID,
		Status: domain.ExecStatusExited,
	}

	for {
		ev, err := gStream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			appErr := fromGRPCError(err)
			code, _ := domain.CodeOf(appErr)
			s.recordExecFailure(execID, domain.ExecStatusFailed, code, started)
			writeAppError(w, appErr)
			return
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
		resp.DurationMS = time.Since(started).Milliseconds()
	}
	ec := int(resp.ExitCode)
	_ = s.store.CompleteExecRun(context.Background(), execID, resp.Status, &ec, int64(len(resp.Stdout)), int64(len(resp.Stderr)), resp.Truncated, resp.DurationMS, resp.ErrorCode, time.Now().UTC())
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePutFile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)
	sessionID := chi.URLParam(r, "id")

	cleanPath, err := workspace.ValidateRelativePath(r.URL.Query().Get("path"))
	if err != nil {
		writeAppError(w, err)
		return
	}
	if r.ContentLength > s.cfg.MaxFileBytes {
		writeAppError(w, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("file exceeds maximum allowed size of %d bytes", s.cfg.MaxFileBytes)))
		return
	}

	sess, nodeClient, ok := s.resolveActiveSessionNode(w, r, sessionID, tenantID)
	if !ok {
		return
	}

	rpcCtx := telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID)
	putStream, err := nodeClient.PutFile(rpcCtx)
	if err != nil {
		writeAppError(w, fromGRPCError(err))
		return
	}
	if err := putStream.Send(&sandboxv1.PutFileChunk{
		Payload: &sandboxv1.PutFileChunk_Meta{
			Meta: &sandboxv1.PutFileMeta{
				SessionId:         sess.SessionID,
				LeaseToken:        sess.LeaseToken,
				SandboxRef:        sess.SandboxRef,
				Path:              cleanPath,
				Mode:              0o644,
				DeclaredSizeBytes: max(r.ContentLength, 0),
			},
		},
	}); err != nil {
		writeAppError(w, fromGRPCError(err))
		return
	}

	limited := workspace.NewSizeLimitedHashReader(r.Body, s.cfg.MaxFileBytes)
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
				writeAppError(w, fromGRPCError(sendErr))
				return
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = putStream.CloseSend()
			writeAppError(w, readErr)
			return
		}
	}

	resp, err := putStream.CloseAndRecv()
	if err != nil {
		writeAppError(w, fromGRPCError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":       resp.GetPath(),
		"size_bytes": resp.GetSizeBytes(),
		"sha256":     resp.GetSha256(),
	})
}

func (s *Server) handleGetFile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)
	sessionID := chi.URLParam(r, "id")

	cleanPath, err := workspace.ValidateRelativePath(r.URL.Query().Get("path"))
	if err != nil {
		writeAppError(w, err)
		return
	}

	sess, nodeClient, ok := s.resolveActiveSessionNode(w, r, sessionID, tenantID)
	if !ok {
		return
	}

	rpcCtx := telemetry.WithSessionID(s.clients.OutgoingContext(ctx), sess.SessionID)
	getStream, err := nodeClient.GetFile(rpcCtx, &sandboxv1.GetFileRequest{
		SessionId:  sess.SessionID,
		LeaseToken: sess.LeaseToken,
		SandboxRef: sess.SandboxRef,
		Path:       cleanPath,
		MaxBytes:   s.cfg.MaxFileBytes,
	})
	if err != nil {
		writeAppError(w, fromGRPCError(err))
		return
	}

	headersSent := false
	for {
		chunk, recvErr := getStream.Recv()
		if errors.Is(recvErr, io.EOF) {
			if !headersSent {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.WriteHeader(http.StatusOK)
			}
			return
		}
		if recvErr != nil {
			if !headersSent {
				writeAppError(w, fromGRPCError(recvErr))
			}
			return
		}
		if data := chunk.GetData(); len(data) > 0 {
			if !headersSent {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.WriteHeader(http.StatusOK)
				headersSent = true
			}
			if _, wErr := w.Write(data); wErr != nil {
				return
			}
		}
	}
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)
	sessionID := chi.URLParam(r, "id")

	sess, found, err := s.store.GetSession(ctx, sessionID, tenantID)
	if err != nil {
		writeAppError(w, err)
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error_code": domain.ErrSessionNotActive,
			"message":    "session not found",
		})
		return
	}

	// Idempotent DELETE: already destroyed returns 200 OK.
	if sess.State == domain.SessionStateDestroyed {
		writeJSON(w, http.StatusOK, toSessionResponse(sess))
		return
	}

	now := time.Now().UTC()
	destroyTok, err := domain.NewLeaseToken()
	if err != nil {
		writeAppError(w, domain.WrapError(domain.ErrNodeUnavailable, "generate token", err))
		return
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
			writeAppError(w, tErr)
			return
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
			writeAppError(w, cErr)
			return
		}
		if claim.State == store.ClaimTerminal {
			writeJSON(w, http.StatusOK, toSessionResponse(claim.Session))
			return
		}
		if claim.State != store.ClaimAcquired {
			writeAppError(w, domain.NewError(domain.ErrLeaseFenced, "session state changed during destroy"))
			return
		}
		activeTok = destroyTok
	}

	// Best-effort remote sandbox destroy on node (using Force: true after lease transition).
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
		writeAppError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toSessionResponse(destroyed))
}

func (s *Server) handlePauseSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)
	sessionID := chi.URLParam(r, "id")

	sess, nodeClient, ok := s.resolveActiveSessionNode(w, r, sessionID, tenantID)
	if !ok {
		return
	}

	now := time.Now().UTC()
	leaseDur := s.effectiveLeaseDuration(sess.IdleTimeoutSec, sess.TTLSec)

	// CAS ACTIVE -> PAUSING keeping the container's active lease token so concurrent
	// exec/pause/delete requests are fenced while SnapshotWorkspace runs.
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
		writeAppError(w, err)
		return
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
		// Rollback PAUSING -> ACTIVE so the running container and user workspace remain intact.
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
		writeAppError(w, fromGRPCError(snapErr))
		return
	}

	// Snapshot persisted cleanly: destroy underlying container and free active quota.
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
		Now:                time.Now().UTC(),
	})
	if err != nil {
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"session_id":         pausedSess.SessionID,
		"state":              pausedSess.State,
		"snapshot_key":       pausedSess.SnapshotKey,
		"snapshot_sha256":    snapResp.GetSha256(),
		"archive_size_bytes": snapResp.GetArchiveSizeBytes(),
		"file_count":         snapResp.GetFileCount(),
	})
}

func (s *Server) handleResumeSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)
	sessionID := chi.URLParam(r, "id")

	sess, found, err := s.store.GetSession(ctx, sessionID, tenantID)
	if err != nil {
		writeAppError(w, err)
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error_code": domain.ErrSessionNotActive,
			"message":    "session not found",
		})
		return
	}
	if sess.State != domain.SessionStatePaused || sess.SnapshotKey == "" {
		writeAppError(w, domain.NewError(domain.ErrSessionNotActive, fmt.Sprintf("session cannot resume from state %s", sess.State)))
		return
	}

	leaseDur := s.effectiveLeaseDuration(sess.IdleTimeoutSec, sess.TTLSec)
	if s.quota != nil {
		qDec, qErr := s.quota.AcquireSession(ctx, tenantID, sess.SessionID, leaseDur)
		if qErr != nil {
			writeAppError(w, domain.WrapError(domain.ErrNodeUnavailable, "session quota backend error", qErr))
			return
		}
		if !qDec.Allowed {
			if s.cfg.Metrics != nil {
				s.cfg.Metrics.ObserveRateLimited("active_quota")
			}
			writeAppError(w, domain.NewError(domain.ErrQuotaExceeded, fmt.Sprintf("tenant active session quota (%d) exceeded", qDec.Limit)))
			return
		}
	}

	resumeTok, err := domain.NewLeaseToken()
	if err != nil {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		writeAppError(w, domain.WrapError(domain.ErrNodeUnavailable, "generate lease token", err))
		return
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
		writeAppError(w, err)
		return
	}
	if claim.State != store.ClaimAcquired {
		s.releaseQuotaBestEffort(tenantID, sess.SessionID)
		writeAppError(w, domain.NewError(domain.ErrLeaseFenced, "session is already resuming or not paused"))
		return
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
		writeAppError(w, err)
		return
	}
	nodeClient, err := s.clients.Client(node.GRPCAddr)
	if err != nil {
		rollbackPaused()
		writeAppError(w, domain.WrapError(domain.ErrNodeUnavailable, "connect sandbox node", err))
		return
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
		writeAppError(w, fromGRPCError(err))
		return
	}

	restoreResp, err := nodeClient.RestoreWorkspace(rpcCtx, &sandboxv1.RestoreRequest{
		SessionId:       sess.SessionID,
		LeaseToken:      resumeTok,
		SandboxRef:      allocResp.GetSandboxRef(),
		ObjectKey:       sess.SnapshotKey,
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
		writeAppError(w, fromGRPCError(err))
		return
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
		writeAppError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"session_id":     activeSess.SessionID,
		"template":       activeSess.Template,
		"state":          activeSess.State,
		"source":         activeSess.Source,
		"cold_start_ms":  activeSess.ColdStartMS,
		"restored_bytes": restoreResp.GetRestoredBytes(),
		"file_count":     restoreResp.GetFileCount(),
		"expires_at":     activeSess.LeaseExpiresAt,
	})
}

func (s *Server) resolveActiveSessionNode(w http.ResponseWriter, r *http.Request, sessionID, tenantID string) (domain.Session, sandboxv1.SandboxNodeServiceClient, bool) {
	sess, found, err := s.store.GetSession(r.Context(), sessionID, tenantID)
	if err != nil {
		writeAppError(w, err)
		return domain.Session{}, nil, false
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error_code": domain.ErrSessionNotActive,
			"message":    "session not found",
		})
		return domain.Session{}, nil, false
	}
	if sess.State != domain.SessionStateActive || sess.SandboxRef == "" || sess.NodeID == "" {
		writeAppError(w, domain.NewError(domain.ErrSessionNotActive, fmt.Sprintf("session is in state %s", sess.State)))
		return domain.Session{}, nil, false
	}
	node, ok := s.sched.LookupNode(sess.NodeID)
	if !ok || node.GRPCAddr == "" {
		writeAppError(w, domain.NewError(domain.ErrNodeUnavailable, "assigned sandbox node unavailable"))
		return domain.Session{}, nil, false
	}
	client, err := s.clients.Client(node.GRPCAddr)
	if err != nil {
		writeAppError(w, domain.WrapError(domain.ErrNodeUnavailable, "dial sandbox node", err))
		return domain.Session{}, nil, false
	}
	return sess, client, true
}

func (s *Server) effectiveLeaseDuration(idleSec, ttlSec int) time.Duration {
	d := s.cfg.DefaultLeaseDuration
	if idleSec > 0 && time.Duration(idleSec)*time.Second > d {
		d = time.Duration(idleSec) * time.Second
	}
	if ttlSec > 0 && time.Duration(ttlSec)*time.Second < d {
		d = time.Duration(ttlSec) * time.Second
	}
	return d
}

func (s *Server) failCreatingSession(ctx context.Context, sessionID, tenantID, leaseTok string) {
	now := time.Now().UTC()
	if leaseTok != "" {
		_, _ = s.store.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID:          sessionID,
			TenantID:           tenantID,
			ExpectedState:      domain.SessionStateCreating,
			TargetState:        domain.SessionStateFailed,
			ExpectedLeaseToken: leaseTok,
			ClearLease:         true,
			Now:                now,
		})
		return
	}
	tmpTok, err := domain.NewLeaseToken()
	if err != nil {
		return
	}
	claim, err := s.store.ClaimSessionLease(ctx, store.ClaimSessionParams{
		SessionID:     sessionID,
		TenantID:      tenantID,
		ExpectedState: domain.SessionStateCreating,
		TargetState:   domain.SessionStateCreating,
		NewLeaseToken: tmpTok,
		Now:           now,
		LeaseDuration: 10 * time.Second,
	})
	if err != nil || claim.State != store.ClaimAcquired {
		return
	}
	_, _ = s.store.TransitionSessionState(ctx, store.TransitionSessionParams{
		SessionID:          sessionID,
		TenantID:           tenantID,
		ExpectedState:      domain.SessionStateCreating,
		TargetState:        domain.SessionStateFailed,
		ExpectedLeaseToken: tmpTok,
		ClearLease:         true,
		Now:                now,
	})
}

func (s *Server) releaseQuotaBestEffort(tenantID, sessionID string) {
	if s.quota != nil {
		_ = s.quota.ReleaseSession(context.Background(), tenantID, sessionID)
	}
}

func (s *Server) recordExecFailure(execID string, st domain.ExecStatus, code domain.ErrorCode, started time.Time) {
	_ = s.store.CompleteExecRun(context.Background(), execID, st, nil, 0, 0, false, time.Since(started).Milliseconds(), code, time.Now().UTC())
}

func wantsJSONExec(r *http.Request) bool {
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/event-stream")
}

func decodeJSONBody(r *http.Request, limit int64, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return domain.WrapError(domain.ErrInvalidArgument, "invalid JSON request body", err)
	}
	return nil
}

func fingerprintCreateSession(tmpl domain.Template, ttlSec, idleSec int, policy domain.EgressPolicy) string {
	raw, _ := json.Marshal(struct {
		Template       domain.Template     `json:"template"`
		TTLSec         int                 `json:"ttl_sec"`
		IdleTimeoutSec int                 `json:"idle_timeout_sec"`
		EgressPolicy   domain.EgressPolicy `json:"egress_policy"`
	}{
		Template:       tmpl,
		TTLSec:         ttlSec,
		IdleTimeoutSec: idleSec,
		EgressPolicy:   policy,
	})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func egressPolicyToProto(p domain.EgressPolicy) *sandboxv1.EgressPolicy {
	mode := sandboxv1.EgressMode_EGRESS_MODE_DENY_ALL
	if p.Mode == domain.EgressModeAllowlist {
		mode = sandboxv1.EgressMode_EGRESS_MODE_ALLOWLIST
	}
	ports := make([]int32, 0, len(p.AllowedPorts))
	for _, port := range p.AllowedPorts {
		ports = append(ports, int32(port))
	}
	return &sandboxv1.EgressPolicy{
		Mode:           mode,
		AllowedDomains: append([]string(nil), p.AllowedDomains...),
		AllowedPorts:   ports,
	}
}

func toSessionResponse(s domain.Session) sessionResponse {
	return sessionResponse{
		SessionID:    s.SessionID,
		Template:     s.Template,
		State:        s.State,
		Source:       s.Source,
		SnapshotKey:  s.SnapshotKey,
		ColdStartMS:  s.ColdStartMS,
		EgressPolicy: s.EgressPolicy,
		ExpiresAt:    s.LeaseExpiresAt,
		CreatedAt:    s.CreatedAt,
		LastActiveAt: s.LastActiveAt,
	}
}

func fromGRPCError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := domain.CodeOf(err); ok {
		return err
	}
	st, ok := status.FromError(err)
	if !ok {
		return domain.WrapError(domain.ErrNodeUnavailable, "sandbox node RPC failed", err)
	}
	msg := st.Message()
	for _, known := range domain.AllErrorCodes() {
		if strings.HasPrefix(msg, string(known)+":") {
			return domain.NewError(known, strings.TrimSpace(strings.TrimPrefix(msg, string(known)+":")))
		}
	}
	switch st.Code() {
	case codes.InvalidArgument:
		return domain.NewError(domain.ErrInvalidArgument, msg)
	case codes.Unauthenticated:
		return domain.NewError(domain.ErrUnauthorized, msg)
	case codes.PermissionDenied:
		return domain.NewError(domain.ErrEgressBlocked, msg)
	case codes.FailedPrecondition:
		return domain.NewError(domain.ErrLeaseFenced, msg)
	case codes.ResourceExhausted:
		return domain.NewError(domain.ErrCapacityExhausted, msg)
	case codes.DeadlineExceeded:
		return domain.NewError(domain.ErrTimeout, msg)
	default:
		return domain.NewError(domain.ErrNodeUnavailable, msg)
	}
}

func writeAppError(w http.ResponseWriter, err error) {
	if code, ok := domain.CodeOf(err); ok {
		writeJSON(w, code.HTTPStatus(), map[string]any{
			"error_code": code,
			"message":    err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusInternalServerError, map[string]any{
		"error_code": "INTERNAL_ERROR",
		"message":    err.Error(),
	})
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
