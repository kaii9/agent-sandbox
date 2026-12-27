package controlapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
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

// Server exposes the external Control Plane HTTP + SSE API and native MCP Server.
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
	SessionID      string               `json:"session_id"`
	Template       domain.Template      `json:"template"`
	State          domain.SessionState  `json:"state"`
	Source         domain.SessionSource `json:"source,omitempty"`
	SnapshotKey    string               `json:"snapshot_key,omitempty"`
	SnapshotSHA256 string               `json:"snapshot_sha256,omitempty"`
	ColdStartMS    int64                `json:"cold_start_ms"`
	EgressPolicy   domain.EgressPolicy  `json:"egress_policy"`
	ExpiresAt      *time.Time           `json:"expires_at,omitempty"`
	CreatedAt      time.Time            `json:"created_at"`
	LastActiveAt   time.Time            `json:"last_active_at"`
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)

	var req createSessionRequest
	if err := decodeJSONBody(r, maxCreateBodyBytes, &req); err != nil {
		writeAppError(w, err)
		return
	}

	sess, replayed, retryAfter, err := s.createSession(ctx, tenantID, createSessionParams{
		Template:       req.Template,
		TTLSec:         req.TTLSec,
		IdleTimeoutSec: req.IdleTimeoutSec,
		EgressPolicy:   req.EgressPolicy,
		IdempotencyKey: strings.TrimSpace(r.Header.Get("Idempotency-Key")),
	})
	if err != nil {
		writeServiceError(w, true, retryAfter, err)
		return
	}
	statusCode := http.StatusCreated
	if replayed {
		statusCode = http.StatusOK
	}
	writeJSON(w, statusCode, toSessionResponse(sess))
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
		writeSessionNotFound(w)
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

	h, found, retryAfter, err := s.startExec(ctx, tenantID, sessionID, execParams{
		Command:        req.Cmd,
		Cwd:            req.Cwd,
		Env:            req.Env,
		TimeoutSec:     req.TimeoutSec,
		MaxOutputBytes: req.MaxOutputBytes,
	})
	if err != nil {
		writeServiceError(w, found, retryAfter, err)
		return
	}

	if wantsJSONExec(r) {
		resp, err := s.collectExecOutput(h)
		if err != nil {
			writeAppError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	s.serveExecSSE(w, h)
}

func (s *Server) serveExecSSE(w http.ResponseWriter, h execStreamHandle) {
	sse := stream.NewSSEWriter(w)
	var finalStatus = domain.ExecStatusExited
	var finalExitCode *int
	var stdoutBytes, stderrBytes, durationMS int64
	var truncated bool
	var finalErrCode domain.ErrorCode

	for {
		ev, err := h.Stream.Recv()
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
					"exec_id":    h.ExecID,
					"error_code": code,
					"message":    appErr.Error(),
				})
			}
			break
		}

		switch p := ev.Payload.(type) {
		case *sandboxv1.ExecEvent_Started:
			_ = sse.WriteEvent("start", ev.GetSeq(), map[string]any{
				"exec_id": h.ExecID,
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
				"exec_id":      h.ExecID,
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
				"exec_id":    h.ExecID,
				"error_code": p.Error.GetErrorCode(),
				"message":    p.Error.GetMessage(),
			})
		}
	}

	if durationMS == 0 {
		durationMS = time.Since(h.Started).Milliseconds()
	}
	_ = s.store.CompleteExecRun(context.Background(), h.ExecID, finalStatus, finalExitCode, stdoutBytes, stderrBytes, truncated, durationMS, finalErrCode, time.Now().UTC())
}

func (s *Server) handlePutFile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)
	sessionID := chi.URLParam(r, "id")

	res, found, retryAfter, err := s.putFile(ctx, tenantID, sessionID, r.URL.Query().Get("path"), r.Body, r.ContentLength)
	if err != nil {
		writeServiceError(w, found, retryAfter, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":       res.Path,
		"size_bytes": res.SizeBytes,
		"sha256":     res.SHA256,
	})
}

func (s *Server) handleGetFile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)
	sessionID := chi.URLParam(r, "id")

	getStream, found, retryAfter, err := s.openGetFile(ctx, tenantID, sessionID, r.URL.Query().Get("path"), s.cfg.MaxFileBytes)
	if err != nil {
		writeServiceError(w, found, retryAfter, err)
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

	destroyed, found, err := s.destroySession(ctx, tenantID, sessionID)
	if err != nil {
		writeServiceError(w, found, 0, err)
		return
	}
	writeJSON(w, http.StatusOK, toSessionResponse(destroyed))
}

func (s *Server) handlePauseSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)
	sessionID := chi.URLParam(r, "id")

	res, found, retryAfter, err := s.pauseSession(ctx, tenantID, sessionID)
	if err != nil {
		writeServiceError(w, found, retryAfter, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id":         res.Session.SessionID,
		"state":              res.Session.State,
		"snapshot_key":       res.Session.SnapshotKey,
		"snapshot_sha256":    res.SnapshotSHA256,
		"archive_size_bytes": res.ArchiveSizeBytes,
		"file_count":         res.FileCount,
	})
}

func (s *Server) handleResumeSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, _ := TenantIDFromContext(ctx)
	sessionID := chi.URLParam(r, "id")

	res, found, retryAfter, err := s.resumeSession(ctx, tenantID, sessionID)
	if err != nil {
		writeServiceError(w, found, retryAfter, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id":     res.Session.SessionID,
		"template":       res.Session.Template,
		"state":          res.Session.State,
		"source":         res.Session.Source,
		"cold_start_ms":  res.Session.ColdStartMS,
		"restored_bytes": res.RestoredBytes,
		"file_count":     res.FileCount,
		"expires_at":     res.Session.LeaseExpiresAt,
	})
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

func (s *Server) failCreatingSession(ctx context.Context, sessionID, tenantID, leaseTok, idemKey string) {
	if idemKey != "" {
		_ = s.store.DeleteIdempotencyKey(ctx, tenantID, idemKey)
	}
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
		SessionID:      s.SessionID,
		Template:       s.Template,
		State:          s.State,
		Source:         s.Source,
		SnapshotKey:    s.SnapshotKey,
		SnapshotSHA256: s.SnapshotSHA256,
		ColdStartMS:    s.ColdStartMS,
		EgressPolicy:   s.EgressPolicy,
		ExpiresAt:      s.LeaseExpiresAt,
		CreatedAt:      s.CreatedAt,
		LastActiveAt:   s.LastActiveAt,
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

func writeServiceError(w http.ResponseWriter, found bool, retryAfter time.Duration, err error) {
	if retryAfter > 0 {
		retrySec := int(retryAfter.Seconds())
		if retrySec < 1 {
			retrySec = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(retrySec))
	}
	if !found {
		if code, ok := domain.CodeOf(err); ok && code == domain.ErrSessionNotActive {
			writeSessionNotFound(w)
			return
		}
	}
	writeAppError(w, err)
}

func writeSessionNotFound(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]any{
		"error_code": domain.ErrSessionNotActive,
		"message":    "session not found",
	})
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
