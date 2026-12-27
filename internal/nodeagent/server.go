package nodeagent

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/egress"
	"github.com/kaii9/agent-sandbox/internal/objectstore"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/warmpool"
	"github.com/kaii9/agent-sandbox/internal/stream"
	"github.com/kaii9/agent-sandbox/internal/telemetry"
	"github.com/kaii9/agent-sandbox/internal/workspace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	// ServiceTokenHeader carries the shared Control Plane <-> Node auth token alongside mTLS.
	ServiceTokenHeader = "x-service-token"
)

// ServerConfig configures the Sandbox Node gRPC service.
type ServerConfig struct {
	NodeID                    string
	GRPCAddr                  string
	ServiceToken              string
	MaxSessions               int
	MaxFileBytes              int64
	ObjectStore               objectstore.Store
	EgressProxy               *egress.Proxy
	EgressProxyAddr           string // host:port reachable from containers (e.g. internal bridge gateway IP:18081)
	EgressNetworkMode         string // isolated --internal Docker network name required for allowlist sessions
	EgressAllowInsecureBridge bool   // explicit dev-only override allowing bridge fallback (default false = fail-closed)
	Metrics                   *telemetry.Metrics
}

type boundSandbox struct {
	sessionID   string
	leaseToken  string
	template    domain.Template
	allocatedAt time.Time
}

// Server implements sandboxv1.SandboxNodeServiceServer on a Sandbox Node.
type Server struct {
	sandboxv1.UnimplementedSandboxNodeServiceServer

	cfg       ServerConfig
	rt        runtime.SandboxRuntime
	pool      *warmpool.Manager
	admission *Admission
	sampler   *resourceSampler

	mu       sync.RWMutex
	draining bool
	active   map[string]boundSandbox // sandbox_ref -> boundSandbox
}

// NewServer constructs a SandboxNodeService server backed by rt, pool, and admission.
func NewServer(cfg ServerConfig, rt runtime.SandboxRuntime, pool *warmpool.Manager, admission *Admission) (*Server, error) {
	if rt == nil || pool == nil || admission == nil {
		return nil, domain.NewError(domain.ErrInvalidArgument, "runtime, warmpool, and admission are required")
	}
	if cfg.NodeID == "" {
		cfg.NodeID = "local-node"
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 32
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = workspace.DefaultMaxFileBytes
	}
	return &Server{
		cfg:       cfg,
		rt:        rt,
		pool:      pool,
		admission: admission,
		sampler:   newResourceSampler(),
		active:    make(map[string]boundSandbox),
	}, nil
}

// NewGRPCServer builds a *grpc.Server with telemetry, service-token auth, and SandboxNodeService registered.
func (s *Server) NewGRPCServer(extraOpts ...grpc.ServerOption) *grpc.Server {
	opts := make([]grpc.ServerOption, 0, len(extraOpts)+2)
	opts = append(opts,
		grpc.ChainUnaryInterceptor(telemetry.ServerUnary, s.unaryAuthInterceptor),
		grpc.ChainStreamInterceptor(telemetry.ServerStream, s.streamAuthInterceptor),
	)
	opts = append(opts, extraOpts...)
	srv := grpc.NewServer(opts...)
	sandboxv1.RegisterSandboxNodeServiceServer(srv, s)
	return srv
}

// BeginDrain marks the node draining so no new sandboxes or executions are admitted.
func (s *Server) BeginDrain() {
	s.mu.Lock()
	s.draining = true
	s.mu.Unlock()
	s.admission.BeginDrain()
}

// IsDraining reports whether the node has entered graceful drain mode (used by /readyz).
func (s *Server) IsDraining() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.draining
}

// ActiveCount returns the number of currently allocated sandboxes on this node.
func (s *Server) ActiveCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.active)
}

// BuildHeartbeat constructs a NodeHeartbeat payload reflecting live node state.
func (s *Server) BuildHeartbeat() *sandboxv1.NodeHeartbeat {
	s.mu.RLock()
	draining := s.draining
	activeCount := len(s.active)
	s.mu.RUnlock()

	nodeStatus := sandboxv1.NodeStatus_NODE_STATUS_READY
	if draining {
		nodeStatus = sandboxv1.NodeStatus_NODE_STATUS_DRAINING
	}

	wpStatus := s.pool.Status()
	warmSlots := make([]*sandboxv1.WarmPoolSlotStatus, 0, len(wpStatus))
	for tmpl, summary := range wpStatus {
		warmSlots = append(warmSlots, &sandboxv1.WarmPoolSlotStatus{
			Template:  tmpl,
			Available: int32(summary.Available),
			TargetMin: int32(summary.TargetMin),
			TargetMax: int32(summary.TargetMax),
		})
	}

	var cpuPct, memPct float64
	if s.sampler != nil {
		cpuPct, memPct = s.sampler.Sample()
	}

	return &sandboxv1.NodeHeartbeat{
		NodeId:          s.cfg.NodeID,
		GrpcAddr:        s.cfg.GRPCAddr,
		Status:          nodeStatus,
		WarmSlots:       warmSlots,
		ActiveSessions:  int32(activeCount),
		MaxSessions:     int32(s.cfg.MaxSessions),
		CpuUsagePct:     cpuPct,
		MemUsagePct:     memPct,
		TimestampUnixMs: time.Now().UTC().UnixMilli(),
		RuntimeName:     s.rt.Info().OCIHandler,
	}
}

func (s *Server) AllocateSandbox(ctx context.Context, req *sandboxv1.AllocateRequest) (*sandboxv1.AllocateResponse, error) {
	if req.GetSessionId() == "" || req.GetTenantId() == "" || !domain.IsValidLeaseToken(req.GetLeaseToken()) {
		return nil, toGRPCError(domain.NewError(domain.ErrInvalidArgument, "session_id, tenant_id, and valid lease_token are required"))
	}
	tmpl := domain.Template(req.GetTemplate())
	if !domain.IsValidTemplate(tmpl) {
		return nil, toGRPCError(domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("unsupported template %q", req.GetTemplate())))
	}

	s.mu.RLock()
	draining := s.draining
	activeCount := len(s.active)
	s.mu.RUnlock()
	if draining {
		return nil, toGRPCError(domain.NewError(domain.ErrNodeUnavailable, "sandbox node is draining"))
	}
	if activeCount >= s.cfg.MaxSessions {
		return nil, toGRPCError(domain.NewError(domain.ErrCapacityExhausted, "sandbox node max_sessions reached"))
	}

	egressPolicy := protoToEgressPolicy(req.GetEgressPolicy())
	opts := warmpool.AcquireOptions{
		EgressPolicy: egressPolicy,
	}
	if req.GetLimits() != nil {
		lim := protoToLimits(req.GetLimits())
		opts.Limits = &lim
	}

	registeredEgress := false
	if egressPolicy.Mode == domain.EgressModeAllowlist {
		if s.cfg.EgressProxy == nil || s.cfg.EgressProxyAddr == "" {
			return nil, toGRPCError(domain.NewError(domain.ErrEgressBlocked, "egress allowlist proxy is not configured on this node"))
		}
		netMode, netErr := resolveAllowlistNetworkMode(s.cfg.EgressNetworkMode, s.cfg.EgressAllowInsecureBridge)
		if netErr != nil {
			return nil, toGRPCError(netErr)
		}
		creds, regErr := s.cfg.EgressProxy.RegisterSession(req.GetSessionId(), egressPolicy)
		if regErr != nil {
			return nil, toGRPCError(regErr)
		}
		registeredEgress = true
		proxyURL := creds.ProxyURL(s.cfg.EgressProxyAddr)
		opts.ProxyEnv = map[string]string{
			"HTTP_PROXY":  proxyURL,
			"HTTPS_PROXY": proxyURL,
			"http_proxy":  proxyURL,
			"https_proxy": proxyURL,
			"NO_PROXY":    "",
		}
		opts.NetworkMode = netMode
	}

	acq, err := s.pool.Acquire(ctx, tmpl, opts)
	if err != nil {
		if registeredEgress {
			s.cfg.EgressProxy.UnregisterSession(req.GetSessionId())
		}
		return nil, toGRPCError(err)
	}

	s.mu.Lock()
	if s.draining || len(s.active) >= s.cfg.MaxSessions {
		s.mu.Unlock()
		if registeredEgress {
			s.cfg.EgressProxy.UnregisterSession(req.GetSessionId())
		}
		destroyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.rt.Destroy(destroyCtx, acq.Handle.Ref)
		cancel()
		if s.draining {
			return nil, toGRPCError(domain.NewError(domain.ErrNodeUnavailable, "sandbox node is draining"))
		}
		return nil, toGRPCError(domain.NewError(domain.ErrCapacityExhausted, "sandbox node max_sessions reached"))
	}
	s.active[acq.Handle.Ref] = boundSandbox{
		sessionID:   req.GetSessionId(),
		leaseToken:  req.GetLeaseToken(),
		template:    tmpl,
		allocatedAt: time.Now().UTC(),
	}
	tmplActive := s.countTemplateActiveLocked(tmpl)
	s.mu.Unlock()

	if s.cfg.Metrics != nil {
		s.cfg.Metrics.SetActiveSessions(string(tmpl), float64(tmplActive))
	}

	return &sandboxv1.AllocateResponse{
		SandboxRef:  acq.Handle.Ref,
		Source:      string(acq.Source),
		ColdStartMs: acq.Duration.Milliseconds(),
		RuntimeName: acq.Handle.RuntimeName,
	}, nil
}

func (s *Server) ExecStream(req *sandboxv1.ExecRequest, srv grpc.ServerStreamingServer[sandboxv1.ExecEvent]) error {
	bound, err := s.verifyFence(req.GetSandboxRef(), req.GetSessionId(), req.GetLeaseToken(), "exec")
	if err != nil {
		return toGRPCError(err)
	}
	if len(req.GetCmd()) == 0 {
		return toGRPCError(domain.NewError(domain.ErrInvalidArgument, "cmd must not be empty"))
	}

	execCtx, release, err := s.admission.Acquire(srv.Context())
	if err != nil {
		return toGRPCError(err)
	}
	defer release()

	if s.cfg.Metrics != nil {
		s.cfg.Metrics.ExecStarted()
	}

	maxOut := stream.NormalizeMaxOutputBytes(req.GetMaxOutputBytes())
	limiter := stream.NewOutputLimiter(maxOut)

	var seq atomic.Int64
	var sendMu sync.Mutex
	sendEvent := func(ev *sandboxv1.ExecEvent) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		ev.ExecId = req.GetExecId()
		ev.Seq = seq.Add(1)
		ev.TimestampUnixMs = time.Now().UTC().UnixMilli()
		return srv.Send(ev)
	}

	// Reuse ExecEvent wrappers under sendMu because gRPC ServerStream.Send
	// serializes the protobuf message synchronously before returning.
	var stdoutEvent sandboxv1.ExecEvent
	var stdoutPayload sandboxv1.ExecEvent_StdoutChunk
	stdoutEvent.Payload = &stdoutPayload

	var stderrEvent sandboxv1.ExecEvent
	var stderrPayload sandboxv1.ExecEvent_StderrChunk
	stderrEvent.Payload = &stderrPayload

	emitChunk := func(isStderr bool, raw []byte) error {
		admitted, justTruncated := limiter.Admit(isStderr, raw)
		if len(admitted) > 0 {
			for off := 0; off < len(admitted); {
				end := min(off+stream.DefaultChunkSize, len(admitted))
				slice := admitted[off:end]
				n := len(slice)
				off = end

				sendMu.Lock()
				var sendErr error
				if isStderr {
					stderrPayload.StderrChunk = slice
					stderrEvent.ExecId = req.GetExecId()
					stderrEvent.Seq = seq.Add(1)
					stderrEvent.TimestampUnixMs = time.Now().UTC().UnixMilli()
					sendErr = srv.Send(&stderrEvent)
					stderrPayload.StderrChunk = nil
					if s.cfg.Metrics != nil {
						s.cfg.Metrics.AddStreamBytes("stderr", int64(n))
					}
				} else {
					stdoutPayload.StdoutChunk = slice
					stdoutEvent.ExecId = req.GetExecId()
					stdoutEvent.Seq = seq.Add(1)
					stdoutEvent.TimestampUnixMs = time.Now().UTC().UnixMilli()
					sendErr = srv.Send(&stdoutEvent)
					stdoutPayload.StdoutChunk = nil
					if s.cfg.Metrics != nil {
						s.cfg.Metrics.AddStreamBytes("stdout", int64(n))
					}
				}
				sendMu.Unlock()
				if sendErr != nil {
					return sendErr
				}
			}
		}
		if justTruncated {
			outN, errN, _, capB := limiter.Stats()
			if s.cfg.Metrics != nil {
				s.cfg.Metrics.ObserveStreamTruncated(string(bound.template))
			}
			return sendEvent(&sandboxv1.ExecEvent{
				Payload: &sandboxv1.ExecEvent_Truncated{
					Truncated: &sandboxv1.ExecTruncated{
						MaxOutputBytes: capB,
						StdoutBytes:    outN,
						StderrBytes:    errN,
					},
				},
			})
		}
		return nil
	}

	timeout := time.Duration(req.GetTimeoutSec()) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}

	// Pass MaxOutputBytes: 0 to runtime.Exec so nodeagent's OutputLimiter is the
	// single authoritative cap that emits ExecTruncated immediately on byte maxOut+1
	// while dropping excess bytes with zero gRPC framing or heap growth.
	execRes, execErr := s.rt.Exec(execCtx, req.GetSandboxRef(), runtime.ExecSpec{
		ExecID:         req.GetExecId(),
		Command:        req.GetCmd(),
		Cwd:            req.GetCwd(),
		Env:            req.GetEnv(),
		Timeout:        timeout,
		MaxOutputBytes: 0,
	}, runtime.OutputSink{
		OnStart: func(pid int64) error {
			return sendEvent(&sandboxv1.ExecEvent{
				Payload: &sandboxv1.ExecEvent_Started{
					Started: &sandboxv1.ExecStarted{Pid: pid},
				},
			})
		},
		OnStdout: func(chunk []byte) error { return emitChunk(false, chunk) },
		OnStderr: func(chunk []byte) error { return emitChunk(true, chunk) },
	})

	outN, errN, trunc, capB := limiter.Stats()
	if execRes.Truncated && !trunc {
		trunc = true
		if s.cfg.Metrics != nil {
			s.cfg.Metrics.ObserveStreamTruncated(string(bound.template))
		}
		_ = sendEvent(&sandboxv1.ExecEvent{
			Payload: &sandboxv1.ExecEvent_Truncated{
				Truncated: &sandboxv1.ExecTruncated{
					MaxOutputBytes: capB,
					StdoutBytes:    outN,
					StderrBytes:    errN,
				},
			},
		})
	}

	if execErr != nil {
		if s.cfg.Metrics != nil {
			code, _ := domain.CodeOf(execErr)
			s.cfg.Metrics.ExecFinished(string(bound.template), string(domain.ExecStatusFailed), string(code), execRes.Duration)
		}
		if srv.Context().Err() != nil {
			return status.FromContextError(srv.Context().Err()).Err()
		}
		code, _ := domain.CodeOf(execErr)
		if code == "" {
			code = domain.ErrNodeUnavailable
		}
		_ = sendEvent(&sandboxv1.ExecEvent{
			Payload: &sandboxv1.ExecEvent_Error{
				Error: &sandboxv1.ExecError{ErrorCode: string(code), Message: execErr.Error()},
			},
		})
		return toGRPCError(execErr)
	}

	errCode := execRes.ErrorCode
	if trunc && errCode == "" {
		errCode = domain.ErrOutputTruncated
	}
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.ExecFinished(string(bound.template), string(execRes.Status), string(errCode), execRes.Duration)
	}

	if srv.Context().Err() != nil {
		return status.FromContextError(srv.Context().Err()).Err()
	}
	return sendEvent(&sandboxv1.ExecEvent{
		Payload: &sandboxv1.ExecEvent_Exited{
			Exited: &sandboxv1.ExecExited{
				ExitCode:    int32(execRes.ExitCode),
				DurationMs:  execRes.Duration.Milliseconds(),
				StdoutBytes: outN,
				StderrBytes: errN,
				Truncated:   trunc,
				Status:      string(execRes.Status),
				ErrorCode:   string(errCode),
			},
		},
	})
}

func (s *Server) PutFile(srv grpc.ClientStreamingServer[sandboxv1.PutFileChunk, sandboxv1.PutFileResponse]) error {
	first, err := srv.Recv()
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "missing PutFile metadata chunk: %v", err)
	}
	meta := first.GetMeta()
	if meta == nil {
		return toGRPCError(domain.NewError(domain.ErrInvalidArgument, "first PutFile chunk must contain meta"))
	}
	if _, err := s.verifyFence(meta.GetSandboxRef(), meta.GetSessionId(), meta.GetLeaseToken(), "put_file"); err != nil {
		return toGRPCError(err)
	}
	cleanPath, err := workspace.ValidateRelativePath(meta.GetPath())
	if err != nil {
		return toGRPCError(err)
	}
	if meta.GetDeclaredSizeBytes() > s.cfg.MaxFileBytes {
		return toGRPCError(domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("file exceeds max allowed size %d bytes", s.cfg.MaxFileBytes)))
	}

	pr, pw := io.Pipe()
	limited := workspace.NewSizeLimitedHashReader(pr, s.cfg.MaxFileBytes)

	recvErrCh := make(chan error, 1)
	go func() {
		defer pw.Close()
		for {
			chunk, recvErr := srv.Recv()
			if errors.Is(recvErr, io.EOF) {
				recvErrCh <- nil
				return
			}
			if recvErr != nil {
				_ = pw.CloseWithError(recvErr)
				recvErrCh <- recvErr
				return
			}
			data := chunk.GetData()
			if len(data) == 0 {
				continue
			}
			if _, wErr := pw.Write(data); wErr != nil {
				recvErrCh <- nil
				return
			}
		}
	}()

	written, putErr := s.rt.PutFile(srv.Context(), meta.GetSandboxRef(), cleanPath, limited, meta.GetMode())
	_ = pr.Close()
	recvErr := <-recvErrCh

	if putErr != nil {
		return toGRPCError(putErr)
	}
	if recvErr != nil {
		return toGRPCError(recvErr)
	}
	return srv.SendAndClose(&sandboxv1.PutFileResponse{
		Path:      cleanPath,
		SizeBytes: written,
		Sha256:    limited.SHA256Hex(),
	})
}

func (s *Server) GetFile(req *sandboxv1.GetFileRequest, srv grpc.ServerStreamingServer[sandboxv1.GetFileChunk]) error {
	if _, err := s.verifyFence(req.GetSandboxRef(), req.GetSessionId(), req.GetLeaseToken(), "get_file"); err != nil {
		return toGRPCError(err)
	}
	cleanPath, err := workspace.ValidateRelativePath(req.GetPath())
	if err != nil {
		return toGRPCError(err)
	}
	maxBytes := req.GetMaxBytes()
	if maxBytes <= 0 || maxBytes > s.cfg.MaxFileBytes {
		maxBytes = s.cfg.MaxFileBytes
	}

	h := sha256.New()
	var total int64
	writer := &grpcFileChunkWriter{
		maxBytes: maxBytes,
		onChunk: func(p []byte) error {
			total += int64(len(p))
			_, _ = h.Write(p)
			copied := make([]byte, len(p))
			copy(copied, p)
			return srv.Send(&sandboxv1.GetFileChunk{
				Payload: &sandboxv1.GetFileChunk_Data{Data: copied},
			})
		},
	}

	if _, err := s.rt.GetFile(srv.Context(), req.GetSandboxRef(), cleanPath, writer); err != nil {
		return toGRPCError(err)
	}
	return srv.Send(&sandboxv1.GetFileChunk{
		Payload: &sandboxv1.GetFileChunk_Meta{
			Meta: &sandboxv1.GetFileMeta{
				Path:      cleanPath,
				SizeBytes: total,
				Sha256:    hex.EncodeToString(h.Sum(nil)),
			},
		},
	})
}

func (s *Server) DestroySandbox(ctx context.Context, req *sandboxv1.DestroyRequest) (*sandboxv1.DestroyResponse, error) {
	ref := req.GetSandboxRef()
	if ref == "" {
		return &sandboxv1.DestroyResponse{Destroyed: false}, nil
	}

	s.mu.Lock()
	bound, tracked := s.active[ref]
	if tracked && !req.GetForce() {
		if bound.sessionID != req.GetSessionId() || subtle.ConstantTimeCompare([]byte(bound.leaseToken), []byte(req.GetLeaseToken())) != 1 {
			s.mu.Unlock()
			if s.cfg.Metrics != nil {
				s.cfg.Metrics.ObserveLeaseFenced("destroy")
			}
			return nil, toGRPCError(domain.NewError(domain.ErrLeaseFenced, "stale or mismatched lease_token on destroy"))
		}
	}
	delete(s.active, ref)
	var tmplActive int
	if tracked {
		tmplActive = s.countTemplateActiveLocked(bound.template)
	}
	s.mu.Unlock()

	if tracked && s.cfg.Metrics != nil {
		s.cfg.Metrics.SetActiveSessions(string(bound.template), float64(tmplActive))
	}
	if s.cfg.EgressProxy != nil {
		sid := req.GetSessionId()
		if sid == "" && tracked {
			sid = bound.sessionID
		}
		if sid != "" {
			s.cfg.EgressProxy.UnregisterSession(sid)
		}
	}

	if err := s.rt.Destroy(ctx, ref); err != nil {
		return nil, toGRPCError(err)
	}
	return &sandboxv1.DestroyResponse{Destroyed: true}, nil
}

func (s *Server) SnapshotWorkspace(ctx context.Context, req *sandboxv1.SnapshotRequest) (*sandboxv1.SnapshotResponse, error) {
	if _, err := s.verifyFence(req.GetSandboxRef(), req.GetSessionId(), req.GetLeaseToken(), "snapshot"); err != nil {
		return nil, toGRPCError(err)
	}
	if s.cfg.ObjectStore == nil {
		return nil, toGRPCError(domain.NewError(domain.ErrNodeUnavailable, "object store is not configured on this node"))
	}
	if req.GetObjectKey() == "" {
		return nil, toGRPCError(domain.NewError(domain.ErrInvalidArgument, "object_key is required"))
	}

	maxArchiveBytes := req.GetMaxArchiveBytes()
	if maxArchiveBytes <= 0 {
		maxArchiveBytes = workspace.DefaultMaxArchiveBytes
	}

	// Pipeline: rt.SnapshotWorkspace (tar) -> CompressTarToZstd (tar.zst) -> ObjectStore.PutStream.
	tarPR, tarPW := io.Pipe()
	zstdPR, zstdPW := io.Pipe()

	snapErrCh := make(chan error, 1)
	go func() {
		_, err := s.rt.SnapshotWorkspace(ctx, req.GetSandboxRef(), tarPW)
		_ = tarPW.CloseWithError(err)
		snapErrCh <- err
	}()

	type compressResult struct {
		stats workspace.ArchiveStats
		err   error
	}
	compCh := make(chan compressResult, 1)
	go func() {
		stats, err := workspace.CompressTarToZstd(ctx, tarPR, zstdPW, maxArchiveBytes)
		_ = tarPR.CloseWithError(err)
		_ = zstdPW.CloseWithError(err)
		compCh <- compressResult{stats: stats, err: err}
	}()

	_, putErr := s.cfg.ObjectStore.PutStream(ctx, req.GetObjectKey(), zstdPR, -1, "application/zstd")
	_ = zstdPR.CloseWithError(putErr)
	compRes := <-compCh
	snapErr := <-snapErrCh

	if putErr != nil {
		return nil, toGRPCError(domain.WrapError(domain.ErrNodeUnavailable, "upload workspace snapshot", putErr))
	}
	if compRes.err != nil {
		_ = s.cfg.ObjectStore.Delete(context.Background(), req.GetObjectKey())
		return nil, toGRPCError(compRes.err)
	}
	if snapErr != nil {
		_ = s.cfg.ObjectStore.Delete(context.Background(), req.GetObjectKey())
		return nil, toGRPCError(snapErr)
	}

	return &sandboxv1.SnapshotResponse{
		ObjectKey:        req.GetObjectKey(),
		ArchiveSizeBytes: compRes.stats.ArchiveBytes,
		Sha256:           compRes.stats.SHA256,
		FileCount:        compRes.stats.FileCount,
	}, nil
}

func (s *Server) RestoreWorkspace(ctx context.Context, req *sandboxv1.RestoreRequest) (*sandboxv1.RestoreResponse, error) {
	if _, err := s.verifyFence(req.GetSandboxRef(), req.GetSessionId(), req.GetLeaseToken(), "restore"); err != nil {
		return nil, toGRPCError(err)
	}
	if s.cfg.ObjectStore == nil {
		return nil, toGRPCError(domain.NewError(domain.ErrNodeUnavailable, "object store is not configured on this node"))
	}
	if req.GetObjectKey() == "" {
		return nil, toGRPCError(domain.NewError(domain.ErrInvalidArgument, "object_key is required"))
	}

	objReader, _, err := s.cfg.ObjectStore.GetStream(ctx, req.GetObjectKey())
	if err != nil {
		if errors.Is(err, objectstore.ErrNotFound) {
			return nil, toGRPCError(domain.NewError(domain.ErrInvalidArgument, "snapshot object not found"))
		}
		return nil, toGRPCError(domain.WrapError(domain.ErrNodeUnavailable, "download workspace snapshot", err))
	}
	defer objReader.Close()

	// Pipeline: ObjectStore.GetStream -> DecompressZstdToSanitizedTar -> rt.RestoreWorkspace.
	tarPR, tarPW := io.Pipe()

	type decompResult struct {
		stats workspace.RestoreStats
		err   error
	}
	decompCh := make(chan decompResult, 1)
	go func() {
		stats, dErr := workspace.DecompressZstdToSanitizedTar(ctx, objReader, tarPW, workspace.ExtractOptions{
			ExpectedSHA256: req.GetExpectedSha256(),
			MaxTotalBytes:  req.GetMaxExtractBytes(),
			MaxFileCount:   req.GetMaxFileCount(),
		})
		_ = tarPW.CloseWithError(dErr)
		decompCh <- decompResult{stats: stats, err: dErr}
	}()

	_, restoreErr := s.rt.RestoreWorkspace(ctx, req.GetSandboxRef(), tarPR)
	_ = tarPR.CloseWithError(restoreErr)
	decompRes := <-decompCh

	if decompRes.err != nil {
		return nil, toGRPCError(decompRes.err)
	}
	if restoreErr != nil {
		return nil, toGRPCError(restoreErr)
	}

	return &sandboxv1.RestoreResponse{
		RestoredBytes: decompRes.stats.RestoredBytes,
		FileCount:     decompRes.stats.FileCount,
	}, nil
}

func (s *Server) verifyFence(ref, sessionID, leaseToken, operation string) (boundSandbox, error) {
	if ref == "" || sessionID == "" || leaseToken == "" {
		return boundSandbox{}, domain.NewError(domain.ErrInvalidArgument, "sandbox_ref, session_id, and lease_token are required")
	}
	s.mu.RLock()
	bound, ok := s.active[ref]
	s.mu.RUnlock()
	if !ok {
		return boundSandbox{}, domain.NewError(domain.ErrSessionNotActive, fmt.Sprintf("sandbox %q is not active on this node", ref))
	}
	if bound.sessionID != sessionID || subtle.ConstantTimeCompare([]byte(bound.leaseToken), []byte(leaseToken)) != 1 {
		if s.cfg.Metrics != nil {
			s.cfg.Metrics.ObserveLeaseFenced(operation)
		}
		return boundSandbox{}, domain.NewError(domain.ErrLeaseFenced, "sandbox lease_token mismatch")
	}
	return bound, nil
}

func (s *Server) countTemplateActiveLocked(tmpl domain.Template) int {
	n := 0
	for _, b := range s.active {
		if b.template == tmpl {
			n++
		}
	}
	return n
}

func (s *Server) unaryAuthInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if err := s.checkServiceToken(ctx); err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

func (s *Server) streamAuthInterceptor(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if err := s.checkServiceToken(ss.Context()); err != nil {
		return err
	}
	return handler(srv, ss)
}

func (s *Server) checkServiceToken(ctx context.Context) error {
	if s.cfg.ServiceToken == "" {
		return nil
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "missing service authentication metadata")
	}
	vals := md.Get(ServiceTokenHeader)
	if len(vals) == 0 || subtle.ConstantTimeCompare([]byte(vals[0]), []byte(s.cfg.ServiceToken)) != 1 {
		return status.Error(codes.Unauthenticated, "invalid service token")
	}
	return nil
}

func toGRPCError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	if code, ok := domain.CodeOf(err); ok {
		return status.Errorf(code.GRPCCode(), "%s: %s", code, err.Error())
	}
	if errors.Is(err, context.Canceled) {
		return status.Error(codes.Canceled, err.Error())
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, err.Error())
	}
	return status.Error(codes.Internal, err.Error())
}

func resolveAllowlistNetworkMode(configured string, allowInsecureBridge bool) (string, error) {
	netMode := strings.TrimSpace(configured)
	switch strings.ToLower(netMode) {
	case "host", "none":
		return "", domain.NewError(domain.ErrEgressBlocked, fmt.Sprintf("egress allowlist forbids network mode %q", netMode))
	case "", "bridge", "default":
		if !allowInsecureBridge {
			return "", domain.NewError(domain.ErrEgressBlocked, "egress allowlist requires an isolated internal Docker network (SANDBOX_EGRESS_NETWORK); insecure bridge/default fallback is disabled")
		}
		if netMode == "" {
			return "bridge", nil
		}
		return netMode, nil
	default:
		return netMode, nil
	}
}

func protoToEgressPolicy(p *sandboxv1.EgressPolicy) domain.EgressPolicy {
	if p == nil {
		return domain.DefaultEgressPolicy()
	}
	mode := domain.EgressModeDenyAll
	if p.GetMode() == sandboxv1.EgressMode_EGRESS_MODE_ALLOWLIST {
		mode = domain.EgressModeAllowlist
	}
	ports := make([]int, 0, len(p.GetAllowedPorts()))
	for _, port := range p.GetAllowedPorts() {
		ports = append(ports, int(port))
	}
	return domain.EgressPolicy{
		Mode:           mode,
		AllowedDomains: append([]string(nil), p.GetAllowedDomains()...),
		AllowedPorts:   ports,
	}
}

func protoToLimits(l *sandboxv1.ResourceLimits) runtime.ResourceLimits {
	out := runtime.DefaultResourceLimits()
	if l.GetMemoryBytes() > 0 {
		out.MemoryBytes = l.GetMemoryBytes()
		out.MemorySwapBytes = l.GetMemoryBytes()
	}
	if l.GetNanoCpus() > 0 {
		out.NanoCPUs = l.GetNanoCpus()
	}
	if l.GetPidsLimit() > 0 {
		out.PidsLimit = l.GetPidsLimit()
	}
	if l.GetWorkspaceQuotaBytes() > 0 {
		out.WorkspaceQuotaBytes = l.GetWorkspaceQuotaBytes()
	}
	if l.GetTmpfsSizeBytes() > 0 {
		out.TmpfsSizeBytes = l.GetTmpfsSizeBytes()
	}
	return out
}

type grpcFileChunkWriter struct {
	maxBytes int64
	written  int64
	onChunk  func([]byte) error
}

func (w *grpcFileChunkWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if w.written+int64(len(p)) > w.maxBytes {
		return 0, domain.NewError(domain.ErrInvalidArgument, fmt.Sprintf("file exceeds max read size of %d bytes", w.maxBytes))
	}
	for off := 0; off < len(p); {
		end := off + stream.DefaultChunkSize
		if end > len(p) {
			end = len(p)
		}
		if err := w.onChunk(p[off:end]); err != nil {
			return off, err
		}
		w.written += int64(end - off)
		off = end
	}
	return len(p), nil
}
