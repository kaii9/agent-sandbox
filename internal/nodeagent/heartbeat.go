package nodeagent

import (
	"context"
	"io"
	"log/slog"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"google.golang.org/grpc/metadata"
)

// RunHeartbeatLoop maintains a resilient bidirectional Heartbeat stream to the
// Control Plane, periodically reporting node load & WarmPool slots and executing
// Control Plane directives (Drain / DestroySandbox).
func (s *Server) RunHeartbeatLoop(ctx context.Context, client sandboxv1.SandboxNodeServiceClient, interval time.Duration) {
	if client == nil {
		return
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}

	backoff := 500 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		err := s.runHeartbeatSession(ctx, client, interval)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("heartbeat stream disconnected; reconnecting", "node_id", s.cfg.NodeID, "error", err, "backoff", backoff)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
}

func (s *Server) runHeartbeatSession(ctx context.Context, client sandboxv1.SandboxNodeServiceClient, interval time.Duration) error {
	streamCtx := ctx
	if s.cfg.ServiceToken != "" {
		streamCtx = metadata.AppendToOutgoingContext(streamCtx, ServiceTokenHeader, s.cfg.ServiceToken)
	}
	hbStream, err := client.Heartbeat(streamCtx)
	if err != nil {
		return err
	}

	recvDone := make(chan error, 1)
	go func() {
		for {
			dir, recvErr := hbStream.Recv()
			if recvErr != nil {
				if recvErr == io.EOF {
					recvDone <- nil
				} else {
					recvDone <- recvErr
				}
				return
			}
			s.handleDirective(ctx, dir)
		}
	}()

	// Send immediate initial heartbeat upon connect.
	if err := hbStream.Send(s.BuildHeartbeat()); err != nil {
		return err
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = hbStream.CloseSend()
			return ctx.Err()
		case err := <-recvDone:
			return err
		case <-ticker.C:
			if err := hbStream.Send(s.BuildHeartbeat()); err != nil {
				return err
			}
		}
	}
}

// handleDirective processes asynchronous Control Plane advisories received on
// the bidirectional Heartbeat stream.
//
// Protocol division of labor:
//   - Direct unary/stream RPCs (AllocateSandbox, ExecStream, PutFile, GetFile,
//     SnapshotWorkspace, RestoreWorkspace, DestroySandbox) handle synchronous
//     session-scoped operations where callers require immediate error codes and
//     fencing verification.
//   - Heartbeat NodeDirectives handle asynchronous node-level control advisories
//     (Drain, dynamic WarmPool watermark reconciliation, and fallback async
//     DestroySandbox when direct dial is unavailable).
func (s *Server) handleDirective(ctx context.Context, dir *sandboxv1.NodeDirective) {
	if dir == nil {
		return
	}
	switch action := dir.Action.(type) {
	case *sandboxv1.NodeDirective_Drain:
		slog.Warn("received drain directive from control plane", "node_id", s.cfg.NodeID, "reason", action.Drain.GetReason())
		s.BeginDrain()
	case *sandboxv1.NodeDirective_ReconcileWarmPool:
		r := action.ReconcileWarmPool
		tmpl := domain.Template(r.GetTemplate())
		applied := s.pool.ReconcileTemplate(tmpl, int(r.GetTargetMin()), int(r.GetTargetMax()))
		slog.Info("processed reconcile_warm_pool directive",
			"node_id", s.cfg.NodeID,
			"template", r.GetTemplate(),
			"target_min", r.GetTargetMin(),
			"target_max", r.GetTargetMax(),
			"applied", applied,
		)
	case *sandboxv1.NodeDirective_DestroySandbox:
		d := action.DestroySandbox
		destroyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, err := s.DestroySandbox(destroyCtx, &sandboxv1.DestroyRequest{
			SessionId:  d.GetSessionId(),
			LeaseToken: d.GetLeaseToken(),
			SandboxRef: d.GetSandboxRef(),
			Force:      true,
		})
		if err != nil {
			slog.Warn("destroy directive failed", "sandbox_ref", d.GetSandboxRef(), "error", err)
		}
	}
}
