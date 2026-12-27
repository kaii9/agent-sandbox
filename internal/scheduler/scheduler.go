package scheduler

import (
	"context"
	"crypto/subtle"
	"io"
	"log/slog"
	"maps"
	"sort"
	"sync"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/nodeagent"
	"github.com/kaii9/agent-sandbox/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Config controls Control Plane node health and scheduling behavior.
type Config struct {
	HeartbeatTimeout time.Duration
	ServiceToken     string
	Now              func() time.Time
}

// Scheduler tracks Sandbox Node heartbeats and selects the best node for new
// sandbox allocations (preferring healthy nodes with warm slots for the requested
// template, then lowest session load).
type Scheduler struct {
	store store.Store
	cfg   Config
	nowFn func() time.Time

	mu    sync.RWMutex
	nodes map[string]*domain.Node
}

// New constructs a Scheduler backed by st.
func New(st store.Store, cfg Config) *Scheduler {
	if cfg.HeartbeatTimeout <= 0 {
		cfg.HeartbeatTimeout = 15 * time.Second
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Scheduler{
		store: st,
		cfg:   cfg,
		nowFn: nowFn,
		nodes: make(map[string]*domain.Node),
	}
}

// RecordHeartbeat updates the in-memory scheduling table and persists the node
// heartbeat into the Control Plane store.
func (s *Scheduler) RecordHeartbeat(ctx context.Context, hb *sandboxv1.NodeHeartbeat) error {
	if hb == nil || hb.GetNodeId() == "" || hb.GetGrpcAddr() == "" {
		return domain.NewError(domain.ErrInvalidArgument, "heartbeat requires node_id and grpc_addr")
	}
	now := s.nowFn()
	warmSlots := make(map[string]domain.WarmSlotSummary, len(hb.GetWarmSlots()))
	for _, slot := range hb.GetWarmSlots() {
		warmSlots[slot.GetTemplate()] = domain.WarmSlotSummary{
			Available: int(slot.GetAvailable()),
			TargetMin: int(slot.GetTargetMin()),
			TargetMax: int(slot.GetTargetMax()),
		}
	}
	node := domain.Node{
		NodeID:          hb.GetNodeId(),
		GRPCAddr:        hb.GetGrpcAddr(),
		Status:          protoNodeStatus(hb.GetStatus()),
		WarmSlots:       warmSlots,
		ActiveSessions:  int(hb.GetActiveSessions()),
		MaxSessions:     int(hb.GetMaxSessions()),
		CPUUsagePct:     hb.GetCpuUsagePct(),
		MemUsagePct:     hb.GetMemUsagePct(),
		LastHeartbeatAt: now,
		UpdatedAt:       now,
	}
	if s.store != nil {
		if err := s.store.UpsertNodeHeartbeat(ctx, node); err != nil {
			return err
		}
	}
	copied := cloneNode(node)
	s.mu.Lock()
	s.nodes[node.NodeID] = &copied
	s.mu.Unlock()
	return nil
}

// LookupNode returns the latest known metadata for nodeID from the local cache.
func (s *Scheduler) LookupNode(nodeID string) (domain.Node, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.nodes[nodeID]
	if !ok {
		return domain.Node{}, false
	}
	return cloneNode(*n), true
}

// LookupNodeCtx checks the local scheduling cache and falls back to syncing from
// the backing Store on a cache miss, enabling multi-replica Control Planes to
// route requests for sessions hosted on nodes that heartbeated to another replica.
func (s *Scheduler) LookupNodeCtx(ctx context.Context, nodeID string) (domain.Node, bool) {
	if node, ok := s.LookupNode(nodeID); ok {
		return node, true
	}
	if s.store == nil {
		return domain.Node{}, false
	}
	if err := s.SyncFromStore(ctx); err != nil {
		slog.Warn("scheduler store fallback sync failed", "node_id", nodeID, "error", err)
		return domain.Node{}, false
	}
	return s.LookupNode(nodeID)
}

// SyncFromStore merges node heartbeats persisted by peer Control Plane replicas
// into the local scheduling cache. Local entries with a newer or equal
// LastHeartbeatAt are preserved so optimistic active-session/warm-slot counters
// are not clobbered by stale snapshots, while peer OFFLINE transitions are
// propagated when UpdatedAt advances.
func (s *Scheduler) SyncFromStore(ctx context.Context) error {
	if s.store == nil {
		return nil
	}
	storeNodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sn := range storeNodes {
		local, exists := s.nodes[sn.NodeID]
		if !exists {
			copied := cloneNode(sn)
			s.nodes[sn.NodeID] = &copied
			continue
		}
		if sn.LastHeartbeatAt.After(local.LastHeartbeatAt) {
			copied := cloneNode(sn)
			s.nodes[sn.NodeID] = &copied
			continue
		}
		if sn.LastHeartbeatAt.Equal(local.LastHeartbeatAt) &&
			sn.Status == domain.NodeStatusOffline &&
			local.Status != domain.NodeStatusOffline &&
			sn.UpdatedAt.After(local.UpdatedAt) {
			local.Status = domain.NodeStatusOffline
			local.ActiveSessions = 0
			local.WarmSlots = nil
			local.UpdatedAt = sn.UpdatedAt
		}
	}
	return nil
}

// RunNodeSyncLoop periodically pulls node heartbeats from the shared Store so
// multi-replica Control Plane deployments share consistent scheduling state.
func (s *Scheduler) RunNodeSyncLoop(ctx context.Context, interval time.Duration) {
	if s.store == nil {
		return
	}
	if interval <= 0 {
		interval = 2 * time.Second
	}
	if err := s.SyncFromStore(ctx); err != nil && ctx.Err() == nil {
		slog.Warn("initial scheduler store sync failed", "error", err)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.SyncFromStore(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("scheduler store sync failed", "error", err)
			}
		}
	}
}

// OfflineNodes returns all nodes whose last heartbeat exceeded HeartbeatTimeout
// or whose status is OFFLINE.
func (s *Scheduler) OfflineNodes() []domain.Node {
	now := s.nowFn()
	s.mu.RLock()
	defer s.mu.RUnlock()

	var offline []domain.Node
	for _, n := range s.nodes {
		if n.Status == domain.NodeStatusOffline || now.Sub(n.LastHeartbeatAt) > s.cfg.HeartbeatTimeout {
			copied := cloneNode(*n)
			copied.Status = domain.NodeStatusOffline
			offline = append(offline, copied)
		}
	}
	sort.Slice(offline, func(i, j int) bool { return offline[i].NodeID < offline[j].NodeID })
	return offline
}

// SyncOfflineNodes transitions any timed-out nodes to OFFLINE in both the
// backing store (conditionally guarded by last_heartbeat_at <= staleBefore so a
// concurrent fresh READY heartbeat is never overwritten) and in-memory state,
// returning all currently offline nodes.
func (s *Scheduler) SyncOfflineNodes(ctx context.Context) []domain.Node {
	now := s.nowFn()
	staleBefore := now.Add(-s.cfg.HeartbeatTimeout)

	var toPersist []string
	var offline []domain.Node

	s.mu.RLock()
	for _, n := range s.nodes {
		isStale := now.Sub(n.LastHeartbeatAt) > s.cfg.HeartbeatTimeout
		if n.Status == domain.NodeStatusOffline || isStale {
			copied := cloneNode(*n)
			copied.Status = domain.NodeStatusOffline
			offline = append(offline, copied)
			if n.Status != domain.NodeStatusOffline && isStale {
				toPersist = append(toPersist, n.NodeID)
			}
		}
	}
	s.mu.RUnlock()

	for _, nodeID := range toPersist {
		if s.store != nil {
			if _, err := s.store.MarkNodeOffline(ctx, nodeID, staleBefore, now); err != nil {
				slog.Warn("persist offline node status failed", "node_id", nodeID, "error", err)
				continue
			}
		}
		s.mu.Lock()
		if n, ok := s.nodes[nodeID]; ok && now.Sub(n.LastHeartbeatAt) > s.cfg.HeartbeatTimeout {
			n.Status = domain.NodeStatusOffline
			n.ActiveSessions = 0
			n.WarmSlots = nil
			n.UpdatedAt = now
		}
		s.mu.Unlock()
	}

	sort.Slice(offline, func(i, j int) bool { return offline[i].NodeID < offline[j].NodeID })
	return offline
}

// SelectNode picks the highest-priority healthy node for template in a single
// allocation-free O(N) pass under the lock:
//  1. Must be READY with an unexpired heartbeat.
//  2. Must have capacity (ActiveSessions < MaxSessions).
//  3. Prefer nodes with WarmSlots[template].Available > 0.
//  4. Among equals, prefer lowest session load ratio, then lower CPU+Mem usage.
func (s *Scheduler) SelectNode(_ context.Context, template domain.Template) (domain.Node, error) {
	if !domain.IsValidTemplate(template) {
		return domain.Node{}, domain.NewError(domain.ErrInvalidArgument, "unsupported sandbox template")
	}

	now := s.nowFn()
	tmplKey := string(template)

	s.mu.Lock()
	readyCount := 0
	var best *domain.Node
	var bestWarm int
	var bestLoad float64
	var bestRes float64

	for _, n := range s.nodes {
		if n.Status != domain.NodeStatusReady {
			continue
		}
		if now.Sub(n.LastHeartbeatAt) > s.cfg.HeartbeatTimeout {
			continue
		}
		readyCount++
		if n.MaxSessions > 0 && n.ActiveSessions >= n.MaxSessions {
			continue
		}
		nWarm := n.WarmSlots[tmplKey].Available
		nLoad := loadRatio(*n)
		nRes := n.CPUUsagePct + n.MemUsagePct
		if best == nil || isBetterCandidate(n.NodeID, nWarm, nLoad, nRes, best.NodeID, bestWarm, bestLoad, bestRes) {
			best = n
			bestWarm = nWarm
			bestLoad = nLoad
			bestRes = nRes
		}
	}

	if readyCount == 0 {
		s.mu.Unlock()
		return domain.Node{}, domain.NewError(domain.ErrNodeUnavailable, "no healthy sandbox nodes registered")
	}
	if best == nil {
		s.mu.Unlock()
		return domain.Node{}, domain.NewError(domain.ErrCapacityExhausted, "all sandbox nodes are at session capacity")
	}

	// Snapshot scalar fields before mutating cached optimistic load in place (zero map clones!).
	selected := domain.Node{
		NodeID:          best.NodeID,
		GRPCAddr:        best.GRPCAddr,
		Status:          best.Status,
		ActiveSessions:  best.ActiveSessions,
		MaxSessions:     best.MaxSessions,
		CPUUsagePct:     best.CPUUsagePct,
		MemUsagePct:     best.MemUsagePct,
		LastHeartbeatAt: best.LastHeartbeatAt,
		UpdatedAt:       best.UpdatedAt,
	}
	best.ActiveSessions++
	if slot, ok := best.WarmSlots[tmplKey]; ok && slot.Available > 0 {
		slot.Available--
		best.WarmSlots[tmplKey] = slot
	}
	s.mu.Unlock()
	return selected, nil
}

func isBetterCandidate(aID string, aWarm int, aLoad, aRes float64, bID string, bWarm int, bLoad, bRes float64) bool {
	if (aWarm > 0) != (bWarm > 0) {
		return aWarm > 0
	}
	if aLoad != bLoad {
		return aLoad < bLoad
	}
	if aWarm != bWarm {
		return aWarm > bWarm
	}
	if aRes != bRes {
		return aRes < bRes
	}
	return aID < bID
}

// HeartbeatService exposes the Control Plane side of SandboxNodeService.Heartbeat
// so Sandbox Nodes can stream live heartbeats over mTLS gRPC.
type HeartbeatService struct {
	sandboxv1.UnimplementedSandboxNodeServiceServer
	sched *Scheduler
}

// NewHeartbeatService constructs a gRPC server handler feeding heartbeats into sched.
func NewHeartbeatService(sched *Scheduler) *HeartbeatService {
	return &HeartbeatService{sched: sched}
}

func (h *HeartbeatService) Heartbeat(stream grpc.BidiStreamingServer[sandboxv1.NodeHeartbeat, sandboxv1.NodeDirective]) error {
	if h.sched.cfg.ServiceToken != "" {
		md, ok := metadata.FromIncomingContext(stream.Context())
		if !ok {
			return status.Error(codes.Unauthenticated, "missing service token")
		}
		vals := md.Get(nodeagent.ServiceTokenHeader)
		if len(vals) == 0 || subtle.ConstantTimeCompare([]byte(vals[0]), []byte(h.sched.cfg.ServiceToken)) != 1 {
			return status.Error(codes.Unauthenticated, "invalid service token")
		}
	}
	for {
		hb, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := h.sched.RecordHeartbeat(stream.Context(), hb); err != nil {
			return status.Errorf(codes.InvalidArgument, "record heartbeat: %v", err)
		}
	}
}

func loadRatio(n domain.Node) float64 {
	if n.MaxSessions <= 0 {
		return float64(n.ActiveSessions)
	}
	return float64(n.ActiveSessions) / float64(n.MaxSessions)
}

func protoNodeStatus(s sandboxv1.NodeStatus) domain.NodeStatus {
	switch s {
	case sandboxv1.NodeStatus_NODE_STATUS_READY:
		return domain.NodeStatusReady
	case sandboxv1.NodeStatus_NODE_STATUS_DRAINING:
		return domain.NodeStatusDraining
	default:
		return domain.NodeStatusOffline
	}
}

func cloneNode(n domain.Node) domain.Node {
	out := n
	if n.WarmSlots != nil {
		out.WarmSlots = make(map[string]domain.WarmSlotSummary, len(n.WarmSlots))
		maps.Copy(out.WarmSlots, n.WarmSlots)
	}
	return out
}
