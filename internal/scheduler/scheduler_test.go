package scheduler_test

import (
	"context"
	"sync"
	"testing"
	"time"

	sandboxv1 "github.com/kaii9/agent-sandbox/api/gen/sandbox/v1"
	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/ratelimit"
	"github.com/kaii9/agent-sandbox/internal/scheduler"
	"github.com/kaii9/agent-sandbox/internal/store"
)

func TestSchedulerPrefersWarmSlotAndLowestLoadAndRejectsStaleOrFullNodes(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	now := time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	st := store.NewMemoryStore()
	sched := scheduler.New(st, scheduler.Config{
		HeartbeatTimeout: 15 * time.Second,
		Now:              clock,
	})
	ctx := context.Background()

	// node-cold: 0 active sessions, NO python3 warm slots.
	_ = sched.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
		NodeId: "node-cold", GrpcAddr: "10.0.0.1:8091", Status: sandboxv1.NodeStatus_NODE_STATUS_READY,
		ActiveSessions: 0, MaxSessions: 10,
	})
	// node-warm-busy: 5/10 active sessions, 2 python3 warm slots.
	_ = sched.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
		NodeId: "node-warm-busy", GrpcAddr: "10.0.0.2:8091", Status: sandboxv1.NodeStatus_NODE_STATUS_READY,
		ActiveSessions: 5, MaxSessions: 10,
		WarmSlots: []*sandboxv1.WarmPoolSlotStatus{{Template: "python3", Available: 2, TargetMin: 2, TargetMax: 4}},
	})
	// node-warm-light: 2/10 active sessions, 1 python3 warm slot -> MUST WIN!
	_ = sched.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
		NodeId: "node-warm-light", GrpcAddr: "10.0.0.3:8091", Status: sandboxv1.NodeStatus_NODE_STATUS_READY,
		ActiveSessions: 2, MaxSessions: 10,
		WarmSlots: []*sandboxv1.WarmPoolSlotStatus{{Template: "python3", Available: 1, TargetMin: 2, TargetMax: 4}},
	})
	// node-draining: warm slots present, but DRAINING -> MUST BE SKIPPED!
	_ = sched.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
		NodeId: "node-draining", GrpcAddr: "10.0.0.4:8091", Status: sandboxv1.NodeStatus_NODE_STATUS_DRAINING,
		ActiveSessions: 0, MaxSessions: 10,
		WarmSlots: []*sandboxv1.WarmPoolSlotStatus{{Template: "python3", Available: 5}},
	})

	// First pick: node-warm-light (has warm slot + lowest load among warm nodes).
	picked1, err := sched.SelectNode(ctx, domain.TemplatePython3)
	if err != nil || picked1.NodeID != "node-warm-light" {
		t.Fatalf("picked1 = %+v, %v; want node-warm-light", picked1, err)
	}
	// Second pick: node-warm-light's single warm slot was optimistically consumed -> node-warm-busy wins next!
	picked2, err := sched.SelectNode(ctx, domain.TemplatePython3)
	if err != nil || picked2.NodeID != "node-warm-busy" {
		t.Fatalf("picked2 = %+v, %v; want node-warm-busy", picked2, err)
	}

	// For go1.25 (no node has warm slots), lowest load (node-cold) wins!
	pickedGo, err := sched.SelectNode(ctx, domain.TemplateGo125)
	if err != nil || pickedGo.NodeID != "node-cold" {
		t.Fatalf("pickedGo = %+v, %v; want node-cold", pickedGo, err)
	}

	// Advance clock past HeartbeatTimeout -> all nodes become stale -> NODE_UNAVAILABLE.
	advance(20 * time.Second)
	if _, err := sched.SelectNode(ctx, domain.TemplatePython3); err == nil {
		t.Fatal("expected NODE_UNAVAILABLE when all heartbeats expired")
	} else if code, _ := domain.CodeOf(err); code != domain.ErrNodeUnavailable {
		t.Fatalf("code = %q, want NODE_UNAVAILABLE", code)
	}
}

func TestScavengerReclaimsExpiredAndOfflineNodeSessions(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	now := time.Date(2026, 12, 27, 19, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	ctx := context.Background()
	st := store.NewMemoryStore()
	quota := ratelimit.NewMemoryLimiter(60, 10, 5).WithClock(clock)
	sched := scheduler.New(st, scheduler.Config{HeartbeatTimeout: 10 * time.Second, Now: clock})

	// Register two nodes: node-alive and node-dies.
	_ = sched.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
		NodeId: "node-alive", GrpcAddr: "127.0.0.1:1", Status: sandboxv1.NodeStatus_NODE_STATUS_READY, MaxSessions: 10,
	})
	_ = sched.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
		NodeId: "node-dies", GrpcAddr: "127.0.0.1:2", Status: sandboxv1.NodeStatus_NODE_STATUS_READY, MaxSessions: 10,
	})

	createActive := func(nodeID string, leaseDur time.Duration) domain.Session {
		sess, _, err := st.CreateSession(ctx, store.CreateSessionParams{
			TenantID: "t1", Template: domain.TemplatePython3, Now: clock(),
		})
		if err != nil {
			t.Fatal(err)
		}
		tok, _ := domain.NewLeaseToken()
		_, _ = st.ClaimSessionLease(ctx, store.ClaimSessionParams{
			SessionID: sess.SessionID, TenantID: "t1",
			ExpectedState: domain.SessionStateCreating, TargetState: domain.SessionStateCreating,
			NodeID: nodeID, NewLeaseToken: tok, Now: clock(), LeaseDuration: leaseDur,
		})
		active, err := st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID: sess.SessionID, TenantID: "t1",
			ExpectedState: domain.SessionStateCreating, TargetState: domain.SessionStateActive,
			ExpectedLeaseToken: tok, NewLeaseToken: tok,
			NodeID: nodeID, SandboxRef: "sb-" + sess.SessionID, Now: clock(), LeaseDuration: leaseDur,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = quota.AcquireSession(ctx, "t1", sess.SessionID, time.Hour)
		return active
	}

	// s1 expires after 5s on node-alive; s2 has long lease (1h) on node-dies; s3 healthy on node-alive.
	s1 := createActive("node-alive", 5*time.Second)
	s2 := createActive("node-dies", time.Hour)
	s3 := createActive("node-alive", time.Hour)

	// Advance 12s, refresh heartbeat ONLY for node-alive -> s1 expired, node-dies offline (s2 orphaned), s3 healthy.
	advance(12 * time.Second)
	_ = sched.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
		NodeId: "node-alive", GrpcAddr: "127.0.0.1:1", Status: sandboxv1.NodeStatus_NODE_STATUS_READY, MaxSessions: 10,
	})

	scav := scheduler.NewScavenger(st, sched, nil, quota, nil).WithClock(clock)
	reclaimed, err := scav.SweepOnce(ctx)
	if err != nil || reclaimed != 2 {
		t.Fatalf("SweepOnce = %d, %v; want 2, nil", reclaimed, err)
	}

	got1, _, _ := st.GetSession(ctx, s1.SessionID, "t1")
	got2, _, _ := st.GetSession(ctx, s2.SessionID, "t1")
	got3, _, _ := st.GetSession(ctx, s3.SessionID, "t1")
	if got1.State != domain.SessionStateDestroyed || got2.State != domain.SessionStateDestroyed || got3.State != domain.SessionStateActive {
		t.Fatalf("states = (%s, %s, %s), want (DESTROYED, DESTROYED, ACTIVE)", got1.State, got2.State, got3.State)
	}
	if activeCnt, _ := quota.ActiveCount(ctx, "t1"); activeCnt != 1 {
		t.Fatalf("quota active count = %d, want 1", activeCnt)
	}

	// Verify node-dies was persisted as OFFLINE in the store while node-alive remains READY.
	nodes, err := st.ListNodes(ctx)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	nodeStatus := make(map[string]domain.NodeStatus, len(nodes))
	for _, n := range nodes {
		nodeStatus[n.NodeID] = n.Status
	}
	if nodeStatus["node-dies"] != domain.NodeStatusOffline || nodeStatus["node-alive"] != domain.NodeStatusReady {
		t.Fatalf("persisted node statuses = %+v, want node-dies=OFFLINE node-alive=READY", nodeStatus)
	}
	if n, ok := sched.LookupNode("node-dies"); !ok || n.Status != domain.NodeStatusOffline {
		t.Fatalf("scheduler LookupNode(node-dies) = %+v, %v; want OFFLINE", n, ok)
	}

	// Verify that when node-dies reconnects with a fresh READY heartbeat, both store and scheduler restore READY.
	advance(2 * time.Second)
	if err := sched.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
		NodeId: "node-dies", GrpcAddr: "127.0.0.1:2", Status: sandboxv1.NodeStatus_NODE_STATUS_READY, MaxSessions: 10,
	}); err != nil {
		t.Fatalf("reconnect RecordHeartbeat: %v", err)
	}
	nodes, err = st.ListNodes(ctx)
	if err != nil {
		t.Fatalf("ListNodes after reconnect: %v", err)
	}
	for _, n := range nodes {
		if n.NodeID == "node-dies" && n.Status != domain.NodeStatusReady {
			t.Fatalf("node-dies status after reconnect = %s, want READY", n.Status)
		}
	}
	if n, ok := sched.LookupNode("node-dies"); !ok || n.Status != domain.NodeStatusReady {
		t.Fatalf("scheduler LookupNode(node-dies) after reconnect = %+v, %v; want READY", n, ok)
	}
}

func TestMultiReplicaSchedulerSyncAndLookupFromSharedStore(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	now := time.Date(2026, 12, 27, 23, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	ctx := context.Background()
	sharedStore := store.NewMemoryStore()

	replicaA := scheduler.New(sharedStore, scheduler.Config{HeartbeatTimeout: 15 * time.Second, Now: clock})
	replicaB := scheduler.New(sharedStore, scheduler.Config{HeartbeatTimeout: 15 * time.Second, Now: clock})

	// Only Replica A receives heartbeats from node-a and node-b.
	if err := replicaA.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
		NodeId: "node-a", GrpcAddr: "10.140.0.2:8091", Status: sandboxv1.NodeStatus_NODE_STATUS_READY,
		ActiveSessions: 2, MaxSessions: 10,
	}); err != nil {
		t.Fatal(err)
	}
	if err := replicaA.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
		NodeId: "node-b", GrpcAddr: "10.140.0.3:8091", Status: sandboxv1.NodeStatus_NODE_STATUS_READY,
		ActiveSessions: 1, MaxSessions: 10,
		WarmSlots: []*sandboxv1.WarmPoolSlotStatus{{Template: "python3", Available: 2, TargetMin: 2, TargetMax: 4}},
	}); err != nil {
		t.Fatal(err)
	}

	// Replica B has never received a direct heartbeat, yet LookupNodeCtx falls back to Store.
	nodeA, ok := replicaB.LookupNodeCtx(ctx, "node-a")
	if !ok || nodeA.GRPCAddr != "10.140.0.2:8091" {
		t.Fatalf("replicaB.LookupNodeCtx(node-a) = %+v, %v", nodeA, ok)
	}

	// Replica B can schedule python3 onto node-b (warm pool winner) after sync.
	if err := replicaB.SyncFromStore(ctx); err != nil {
		t.Fatalf("replicaB.SyncFromStore: %v", err)
	}
	picked, err := replicaB.SelectNode(ctx, domain.TemplatePython3)
	if err != nil || picked.NodeID != "node-b" {
		t.Fatalf("replicaB.SelectNode = %+v, %v; want node-b", picked, err)
	}

	// Re-syncing the exact same heartbeat timestamp must NOT clobber Replica B's optimistic counter.
	if err := replicaB.SyncFromStore(ctx); err != nil {
		t.Fatalf("second SyncFromStore: %v", err)
	}
	nodeBLocal, _ := replicaB.LookupNode("node-b")
	if nodeBLocal.ActiveSessions != 2 || nodeBLocal.WarmSlots["python3"].Available != 1 {
		t.Fatalf("SyncFromStore clobbered optimistic counters: %+v", nodeBLocal)
	}

	// When Replica A marks node-b OFFLINE after timeout, Replica B observes OFFLINE via SyncFromStore.
	advance(20 * time.Second)
	_ = replicaA.RecordHeartbeat(ctx, &sandboxv1.NodeHeartbeat{
		NodeId: "node-a", GrpcAddr: "10.140.0.2:8091", Status: sandboxv1.NodeStatus_NODE_STATUS_READY,
		ActiveSessions: 2, MaxSessions: 10,
	})
	_ = replicaA.SyncOfflineNodes(ctx)

	if err := replicaB.SyncFromStore(ctx); err != nil {
		t.Fatalf("SyncFromStore after offline: %v", err)
	}
	nodeBOffline, ok := replicaB.LookupNode("node-b")
	if !ok || nodeBOffline.Status != domain.NodeStatusOffline {
		t.Fatalf("replicaB node-b after peer offline = %+v, %v; want OFFLINE", nodeBOffline, ok)
	}
	pickedFallback, err := replicaB.SelectNode(ctx, domain.TemplatePython3)
	if err != nil || pickedFallback.NodeID != "node-a" {
		t.Fatalf("replicaB fallback SelectNode = %+v, %v; want node-a", pickedFallback, err)
	}
}
