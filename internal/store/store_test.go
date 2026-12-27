package store_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/store"
)

func mustToken(t *testing.T) string {
	t.Helper()
	tok, err := domain.NewLeaseToken()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// runStoreConformanceSuite validates the full Session state-machine, concurrent
// double-Claim exclusivity, expired/stale lease_token fencing, takeover,
// idempotency keys, and tenant isolation against any Store implementation.
func runStoreConformanceSuite(t *testing.T, newStore func(t *testing.T) store.Store) {
	t.Helper()

	t.Run("ConcurrentDoubleClaimOnlyOneSucceeds", func(t *testing.T) {
		st := newStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

		sess, replayed, err := st.CreateSession(ctx, store.CreateSessionParams{
			TenantID: "tenant-alpha",
			Template: domain.TemplatePython3,
			Now:      now,
		})
		if err != nil || replayed {
			t.Fatalf("CreateSession = %+v, %v, %v", sess, replayed, err)
		}

		const contenders = 8
		results := make(chan store.ClaimResult, contenders)
		errs := make(chan error, contenders)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range contenders {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				res, claimErr := st.ClaimSessionLease(ctx, store.ClaimSessionParams{
					SessionID:     sess.SessionID,
					TenantID:      "tenant-alpha",
					ExpectedState: domain.SessionStateCreating,
					TargetState:   domain.SessionStateCreating,
					NodeID:        "node-1",
					NewLeaseToken: mustToken(t),
					Now:           now,
					LeaseDuration: 30 * time.Second,
				})
				results <- res
				errs <- claimErr
			}(i)
		}
		close(start)
		wg.Wait()
		close(results)
		close(errs)

		for err := range errs {
			if err != nil {
				t.Fatalf("ClaimSessionLease unexpected error: %v", err)
			}
		}

		acquired := 0
		alreadyLeased := 0
		for res := range results {
			switch res.State {
			case store.ClaimAcquired:
				acquired++
				if res.LeaseTakeover {
					t.Fatal("initial claim must not be classified as takeover")
				}
			case store.ClaimAlreadyLeased:
				alreadyLeased++
			default:
				t.Fatalf("unexpected claim state: %+v", res)
			}
		}
		if acquired != 1 || alreadyLeased != contenders-1 {
			t.Fatalf("acquired=%d alreadyLeased=%d, want 1 and %d", acquired, alreadyLeased, contenders-1)
		}
	})

	t.Run("ExpiredAndStaleLeaseTokenRejectedAndTakeoverRotatesToken", func(t *testing.T) {
		st := newStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC)

		sess, _, err := st.CreateSession(ctx, store.CreateSessionParams{
			TenantID: "tenant-beta",
			Template: domain.TemplateGo125,
			Now:      now,
		})
		if err != nil {
			t.Fatal(err)
		}

		tok1 := mustToken(t)
		claim1, err := st.ClaimSessionLease(ctx, store.ClaimSessionParams{
			SessionID:     sess.SessionID,
			TenantID:      "tenant-beta",
			ExpectedState: domain.SessionStateCreating,
			TargetState:   domain.SessionStateCreating,
			NodeID:        "node-a",
			NewLeaseToken: tok1,
			Now:           now,
			LeaseDuration: 30 * time.Second,
		})
		if err != nil || claim1.State != store.ClaimAcquired {
			t.Fatalf("claim1 = %+v, %v", claim1, err)
		}

		// Transition CREATING -> ACTIVE with tok1 -> tok2.
		tok2 := mustToken(t)
		active, err := st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID:          sess.SessionID,
			TenantID:           "tenant-beta",
			ExpectedState:      domain.SessionStateCreating,
			TargetState:        domain.SessionStateActive,
			ExpectedLeaseToken: tok1,
			NewLeaseToken:      tok2,
			NodeID:             "node-a",
			SandboxRef:         "ctr-100",
			ColdStartMS:        34,
			Source:             domain.SessionSourceWarmPool,
			Now:                now.Add(1 * time.Second),
			LeaseDuration:      30 * time.Second,
		})
		if err != nil || active.State != domain.SessionStateActive || active.LeaseToken != tok2 {
			t.Fatalf("transition to ACTIVE = %+v, %v", active, err)
		}

		// Stale tok1 cannot renew or transition.
		if ok, err := st.RenewSessionLease(ctx, sess.SessionID, "tenant-beta", tok1, now.Add(5*time.Second), 30*time.Second); err != nil || ok {
			t.Fatalf("stale token renewed lease: ok=%v err=%v", ok, err)
		}
		if _, err := st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID:          sess.SessionID,
			TenantID:           "tenant-beta",
			ExpectedState:      domain.SessionStateActive,
			TargetState:        domain.SessionStatePausing,
			ExpectedLeaseToken: tok1,
			NewLeaseToken:      mustToken(t),
			Now:                now.Add(5 * time.Second),
			LeaseDuration:      30 * time.Second,
		}); err == nil {
			t.Fatal("stale lease_token allowed state transition")
		} else if code, _ := domain.CodeOf(err); code != domain.ErrLeaseFenced {
			t.Fatalf("stale transition error code = %q, want LEASE_FENCED", code)
		}

		// Valid tok2 renews successfully before expiry (extends to +40s).
		if ok, err := st.RenewSessionLease(ctx, sess.SessionID, "tenant-beta", tok2, now.Add(10*time.Second), 30*time.Second); err != nil || !ok {
			t.Fatalf("valid token failed to renew: ok=%v err=%v", ok, err)
		}

		// Advance clock past lease expiry (+41s): expired tok2 must be rejected!
		afterExpiry := now.Add(41 * time.Second)
		if ok, err := st.RenewSessionLease(ctx, sess.SessionID, "tenant-beta", tok2, afterExpiry, 30*time.Second); err != nil || ok {
			t.Fatalf("expired token renewed lease: ok=%v err=%v", ok, err)
		}
		if _, err := st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID:          sess.SessionID,
			TenantID:           "tenant-beta",
			ExpectedState:      domain.SessionStateActive,
			TargetState:        domain.SessionStatePausing,
			ExpectedLeaseToken: tok2,
			NewLeaseToken:      mustToken(t),
			Now:                afterExpiry,
			LeaseDuration:      30 * time.Second,
		}); err == nil {
			t.Fatal("expired lease_token allowed state transition")
		} else if code, _ := domain.CodeOf(err); code != domain.ErrLeaseFenced {
			t.Fatalf("expired transition error code = %q, want LEASE_FENCED", code)
		}

		// Scavenger discovers expired session.
		expired, err := st.ListExpiredSessions(ctx, afterExpiry, 10)
		if err != nil || len(expired) != 1 || expired[0].SessionID != sess.SessionID {
			t.Fatalf("ListExpiredSessions = %+v, %v", expired, err)
		}

		// Takeover after expiry succeeds, sets LeaseTakeover=true, and rotates token to tok3.
		tok3 := mustToken(t)
		takeover, err := st.ClaimSessionLease(ctx, store.ClaimSessionParams{
			SessionID:     sess.SessionID,
			TenantID:      "tenant-beta",
			ExpectedState: domain.SessionStateActive,
			TargetState:   domain.SessionStateDestroying,
			NodeID:        "node-a",
			NewLeaseToken: tok3,
			Now:           afterExpiry,
			LeaseDuration: 30 * time.Second,
		})
		if err != nil || takeover.State != store.ClaimAcquired || !takeover.LeaseTakeover || takeover.Session.State != domain.SessionStateDestroying {
			t.Fatalf("takeover = %+v, %v", takeover, err)
		}

		// Complete destruction with tok3 clearing lease.
		destroyed, err := st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID:          sess.SessionID,
			TenantID:           "tenant-beta",
			ExpectedState:      domain.SessionStateDestroying,
			TargetState:        domain.SessionStateDestroyed,
			ExpectedLeaseToken: tok3,
			ClearLease:         true,
			Now:                afterExpiry.Add(time.Second),
		})
		if err != nil || destroyed.State != domain.SessionStateDestroyed || destroyed.LeaseToken != "" {
			t.Fatalf("destroy transition = %+v, %v", destroyed, err)
		}

		// Terminal session rejects subsequent claims.
		termClaim, err := st.ClaimSessionLease(ctx, store.ClaimSessionParams{
			SessionID:     sess.SessionID,
			TenantID:      "tenant-beta",
			NewLeaseToken: mustToken(t),
			Now:           afterExpiry.Add(2 * time.Second),
			LeaseDuration: 30 * time.Second,
		})
		if err != nil || termClaim.State != store.ClaimTerminal {
			t.Fatalf("terminal claim = %+v, %v", termClaim, err)
		}
	})

	t.Run("PauseResumeLifecycleAndConcurrentResumeProtection", func(t *testing.T) {
		st := newStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

		sess, _, err := st.CreateSession(ctx, store.CreateSessionParams{
			TenantID: "tenant-gamma",
			Template: domain.TemplateNode22,
			Now:      now,
		})
		if err != nil {
			t.Fatal(err)
		}
		tok1 := mustToken(t)
		_, _ = st.ClaimSessionLease(ctx, store.ClaimSessionParams{
			SessionID: sess.SessionID, TenantID: "tenant-gamma",
			ExpectedState: domain.SessionStateCreating, TargetState: domain.SessionStateCreating,
			NewLeaseToken: tok1, Now: now, LeaseDuration: 30 * time.Second,
		})
		tok2 := mustToken(t)
		_, err = st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID: sess.SessionID, TenantID: "tenant-gamma",
			ExpectedState: domain.SessionStateCreating, TargetState: domain.SessionStateActive,
			ExpectedLeaseToken: tok1, NewLeaseToken: tok2, SandboxRef: "ctr-1",
			Now: now.Add(time.Second), LeaseDuration: 30 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		// ACTIVE -> PAUSING -> PAUSED (clears lease)
		tok3 := mustToken(t)
		_, err = st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID: sess.SessionID, TenantID: "tenant-gamma",
			ExpectedState: domain.SessionStateActive, TargetState: domain.SessionStatePausing,
			ExpectedLeaseToken: tok2, NewLeaseToken: tok3,
			Now: now.Add(2 * time.Second), LeaseDuration: 30 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		paused, err := st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID: sess.SessionID, TenantID: "tenant-gamma",
			ExpectedState: domain.SessionStatePausing, TargetState: domain.SessionStatePaused,
			ExpectedLeaseToken: tok3, ClearLease: true, SnapshotKey: "snapshots/tenant-gamma/sess.tar.zst",
			Now: now.Add(3 * time.Second),
		})
		if err != nil || paused.State != domain.SessionStatePaused || paused.SnapshotKey != "snapshots/tenant-gamma/sess.tar.zst" {
			t.Fatalf("paused = %+v, %v", paused, err)
		}

		// Two concurrent Resume attempts: only one wins PAUSED -> RESUMING.
		var wg sync.WaitGroup
		outcomes := make(chan store.ClaimState, 2)
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, claimErr := st.ClaimSessionLease(ctx, store.ClaimSessionParams{
					SessionID: sess.SessionID, TenantID: "tenant-gamma",
					ExpectedState: domain.SessionStatePaused, TargetState: domain.SessionStateResuming,
					NodeID: "node-b", NewLeaseToken: mustToken(t),
					Now: now.Add(10 * time.Second), LeaseDuration: 30 * time.Second,
				})
				if claimErr != nil {
					t.Errorf("concurrent resume claim error: %v", claimErr)
					return
				}
				outcomes <- res.State
			}()
		}
		wg.Wait()
		close(outcomes)
		wins := 0
		for state := range outcomes {
			if state == store.ClaimAcquired {
				wins++
			}
		}
		if wins != 1 {
			t.Fatalf("concurrent resume wins = %d, want 1", wins)
		}
	})

	t.Run("IdempotencyKeyReplayConflictAndTenantIsolation", func(t *testing.T) {
		st := newStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
		hashA := strings.Repeat("a", 64)
		hashB := strings.Repeat("b", 64)

		first, replayed, err := st.CreateSession(ctx, store.CreateSessionParams{
			TenantID:       "tenant-1",
			Template:       domain.TemplatePython3,
			IdempotencyKey: "req-001",
			RequestHash:    hashA,
			Now:            now,
		})
		if err != nil || replayed {
			t.Fatalf("first create = %+v, %v, %v", first, replayed, err)
		}

		// Same key + same hash while still CREATING returns IDEMPOTENCY_CONFLICT (in-flight).
		if _, _, err := st.CreateSession(ctx, store.CreateSessionParams{
			TenantID:       "tenant-1",
			Template:       domain.TemplatePython3,
			IdempotencyKey: "req-001",
			RequestHash:    hashA,
			Now:            now.Add(500 * time.Millisecond),
		}); err == nil {
			t.Fatal("expected IDEMPOTENCY_CONFLICT for in-flight CREATING session")
		} else if code, ok := domain.CodeOf(err); !ok || code != domain.ErrIdempotencyConflict {
			t.Fatalf("in-flight err = %v, want IDEMPOTENCY_CONFLICT", err)
		}

		// Transition first session to ACTIVE -> same key + same hash replays original session.
		tok, _ := domain.NewLeaseToken()
		_, _ = st.ClaimSessionLease(ctx, store.ClaimSessionParams{
			SessionID: first.SessionID, TenantID: "tenant-1",
			ExpectedState: domain.SessionStateCreating, TargetState: domain.SessionStateCreating,
			NodeID: "node-1", NewLeaseToken: tok, Now: now, LeaseDuration: time.Minute,
		})
		_, err = st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID: first.SessionID, TenantID: "tenant-1",
			ExpectedState: domain.SessionStateCreating, TargetState: domain.SessionStateActive,
			ExpectedLeaseToken: tok, NewLeaseToken: tok,
			NodeID: "node-1", SandboxRef: "sb-1", Now: now.Add(time.Second), LeaseDuration: time.Minute,
		})
		if err != nil {
			t.Fatalf("activate first session: %v", err)
		}

		second, replayed, err := st.CreateSession(ctx, store.CreateSessionParams{
			TenantID:       "tenant-1",
			Template:       domain.TemplatePython3,
			IdempotencyKey: "req-001",
			RequestHash:    hashA,
			Now:            now.Add(2 * time.Second),
		})
		if err != nil || !replayed || second.SessionID != first.SessionID || second.State != domain.SessionStateActive {
			t.Fatalf("replay = %+v, %v, %v", second, replayed, err)
		}

		// Failed creation releases the idempotency key so caller can safely retry with same key.
		failedSess, replayed, err := st.CreateSession(ctx, store.CreateSessionParams{
			TenantID:       "tenant-1",
			Template:       domain.TemplatePython3,
			IdempotencyKey: "req-retry-fail",
			RequestHash:    hashA,
			Now:            now.Add(3 * time.Second),
		})
		if err != nil || replayed {
			t.Fatalf("failed-path create = %+v, %v, %v", failedSess, replayed, err)
		}
		ftok, _ := domain.NewLeaseToken()
		_, _ = st.ClaimSessionLease(ctx, store.ClaimSessionParams{
			SessionID: failedSess.SessionID, TenantID: "tenant-1",
			ExpectedState: domain.SessionStateCreating, TargetState: domain.SessionStateCreating,
			NewLeaseToken: ftok, Now: now.Add(3 * time.Second), LeaseDuration: time.Minute,
		})
		_, _ = st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID: failedSess.SessionID, TenantID: "tenant-1",
			ExpectedState: domain.SessionStateCreating, TargetState: domain.SessionStateFailed,
			ExpectedLeaseToken: ftok, ClearLease: true, Now: now.Add(4 * time.Second),
		})
		retried, replayed, err := st.CreateSession(ctx, store.CreateSessionParams{
			TenantID:       "tenant-1",
			Template:       domain.TemplatePython3,
			IdempotencyKey: "req-retry-fail",
			RequestHash:    hashA,
			Now:            now.Add(5 * time.Second),
		})
		if err != nil || replayed || retried.SessionID == failedSess.SessionID {
			t.Fatalf("retry after FAILED = %+v, replayed=%v, err=%v; want fresh session", retried, replayed, err)
		}
		if err := st.DeleteIdempotencyKey(ctx, "tenant-1", "req-retry-fail"); err != nil {
			t.Fatalf("DeleteIdempotencyKey: %v", err)
		}

		// SnapshotSHA256 round-trip persistence on Pause transition.
		shaHex := strings.Repeat("c", 64)
		_, err = st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID: first.SessionID, TenantID: "tenant-1",
			ExpectedState: domain.SessionStateActive, TargetState: domain.SessionStatePausing,
			ExpectedLeaseToken: tok, NewLeaseToken: tok,
			Now: now.Add(6 * time.Second), LeaseDuration: time.Minute,
		})
		if err != nil {
			t.Fatalf("ACTIVE->PAUSING: %v", err)
		}
		paused, err := st.TransitionSessionState(ctx, store.TransitionSessionParams{
			SessionID: first.SessionID, TenantID: "tenant-1",
			ExpectedState: domain.SessionStatePausing, TargetState: domain.SessionStatePaused,
			ExpectedLeaseToken: tok, ClearLease: true,
			SnapshotKey: "snapshots/t1/s1.tar.zst", SnapshotSHA256: shaHex,
			Now: now.Add(7 * time.Second),
		})
		if err != nil || paused.SnapshotSHA256 != shaHex {
			t.Fatalf("paused SnapshotSHA256 = %q, err=%v; want %q", paused.SnapshotSHA256, err, shaHex)
		}
		fetchedPaused, ok, err := st.GetSession(ctx, first.SessionID, "tenant-1")
		if err != nil || !ok || fetchedPaused.SnapshotSHA256 != shaHex {
			t.Fatalf("GetSession SnapshotSHA256 = %q, ok=%v, err=%v", fetchedPaused.SnapshotSHA256, ok, err)
		}

		// Same key + different hash returns IDEMPOTENCY_CONFLICT.
		_, _, err = st.CreateSession(ctx, store.CreateSessionParams{
			TenantID:       "tenant-1",
			Template:       domain.TemplateGo125,
			IdempotencyKey: "req-001",
			RequestHash:    hashB,
			Now:            now.Add(2 * time.Second),
		})
		if code, ok := domain.CodeOf(err); !ok || code != domain.ErrIdempotencyConflict {
			t.Fatalf("conflict err = %v, want IDEMPOTENCY_CONFLICT", err)
		}

		// Different tenant cannot read tenant-1's session and can reuse same key independently.
		if _, found, err := st.GetSession(ctx, first.SessionID, "tenant-2"); err != nil || found {
			t.Fatalf("cross-tenant GetSession = found=%v err=%v", found, err)
		}
		otherTenant, replayed, err := st.CreateSession(ctx, store.CreateSessionParams{
			TenantID:       "tenant-2",
			Template:       domain.TemplateGo125,
			IdempotencyKey: "req-001",
			RequestHash:    hashB,
			Now:            now.Add(2 * time.Second),
		})
		if err != nil || replayed || otherTenant.SessionID == first.SessionID {
			t.Fatalf("other tenant create = %+v, %v, %v", otherTenant, replayed, err)
		}
	})

	t.Run("NodesAndExecRunsPersistence", func(t *testing.T) {
		st := newStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)

		if err := st.UpsertNodeHeartbeat(ctx, domain.Node{
			NodeID:          "node-01",
			GRPCAddr:        "10.0.0.10:8091",
			Status:          domain.NodeStatusReady,
			WarmSlots:       map[string]domain.WarmSlotSummary{"python3": {Available: 3, TargetMin: 2, TargetMax: 5}},
			ActiveSessions:  1,
			MaxSessions:     32,
			CPUUsagePct:     12.5,
			MemUsagePct:     24.0,
			LastHeartbeatAt: now,
			UpdatedAt:       now,
		}); err != nil {
			t.Fatal(err)
		}
		nodes, err := st.ListNodes(ctx)
		if err != nil || len(nodes) != 1 || nodes[0].WarmSlots["python3"].Available != 3 {
			t.Fatalf("ListNodes = %+v, %v", nodes, err)
		}

		// MarkNodeOffline must NOT clobber a node whose heartbeat is newer than staleBefore.
		if changed, err := st.MarkNodeOffline(ctx, "node-01", now.Add(-time.Second), now.Add(time.Second)); err != nil || changed {
			t.Fatalf("MarkNodeOffline fresh node = %v, %v; want false, nil", changed, err)
		}
		// Once stale (last_heartbeat_at <= staleBefore), MarkNodeOffline transitions READY -> OFFLINE.
		if changed, err := st.MarkNodeOffline(ctx, "node-01", now.Add(10*time.Second), now.Add(15*time.Second)); err != nil || !changed {
			t.Fatalf("MarkNodeOffline stale node = %v, %v; want true, nil", changed, err)
		}
		nodes, err = st.ListNodes(ctx)
		if err != nil || len(nodes) != 1 || nodes[0].Status != domain.NodeStatusOffline || nodes[0].ActiveSessions != 0 {
			t.Fatalf("ListNodes after offline = %+v, %v", nodes, err)
		}
		// Repeating MarkNodeOffline is an idempotent no-op.
		if changed, err := st.MarkNodeOffline(ctx, "node-01", now.Add(20*time.Second), now.Add(25*time.Second)); err != nil || changed {
			t.Fatalf("MarkNodeOffline repeat = %v, %v; want false, nil", changed, err)
		}
		// Fresh heartbeat restores READY status cleanly.
		if err := st.UpsertNodeHeartbeat(ctx, domain.Node{
			NodeID:          "node-01",
			GRPCAddr:        "10.0.0.10:8091",
			Status:          domain.NodeStatusReady,
			WarmSlots:       map[string]domain.WarmSlotSummary{"python3": {Available: 2, TargetMin: 2, TargetMax: 5}},
			ActiveSessions:  0,
			MaxSessions:     32,
			LastHeartbeatAt: now.Add(30 * time.Second),
			UpdatedAt:       now.Add(30 * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
		nodes, err = st.ListNodes(ctx)
		if err != nil || len(nodes) != 1 || nodes[0].Status != domain.NodeStatusReady {
			t.Fatalf("ListNodes after reconnect = %+v, %v", nodes, err)
		}

		sess, _, err := st.CreateSession(ctx, store.CreateSessionParams{
			TenantID: "tenant-exec",
			Template: domain.TemplateBashAlpine,
			Now:      now,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.CreateExecRun(ctx, domain.ExecRun{
			ExecID:    "exec-1",
			SessionID: sess.SessionID,
			TenantID:  "tenant-exec",
			Command:   []string{"echo", "hello"},
			Status:    domain.ExecStatusRunning,
			CreatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		exitCode := 0
		if err := st.CompleteExecRun(ctx, "exec-1", domain.ExecStatusExited, &exitCode, 6, 0, false, 15, "", now.Add(15*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestMemoryStoreConformance(t *testing.T) {
	t.Parallel()
	runStoreConformanceSuite(t, func(*testing.T) store.Store {
		return store.NewMemoryStore()
	})
}

func TestEmbeddedMigrationsContainCoreSchemaAndIndexes(t *testing.T) {
	t.Parallel()
	migrations, err := store.LoadEmbeddedMigrations()
	if err != nil {
		t.Fatalf("LoadEmbeddedMigrations: %v", err)
	}
	if len(migrations) != 2 || migrations[0].Version != 1 || migrations[0].Name != "001_init.sql" ||
		migrations[1].Version != 2 || migrations[1].Name != "002_snapshot_sha256.sql" {
		t.Fatalf("unexpected migrations: %+v", migrations)
	}
	if !strings.Contains(migrations[1].SQL, "snapshot_sha256") {
		t.Fatalf("002 migration missing snapshot_sha256 column: %s", migrations[1].SQL)
	}
	sql := migrations[0].SQL
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS nodes",
		"CREATE TABLE IF NOT EXISTS sessions",
		"CREATE TABLE IF NOT EXISTS exec_runs",
		"CREATE TABLE IF NOT EXISTS idempotency_keys",
		"sessions_tenant_state_idx",
		"sessions_state_lease_expires_idx",
		"sessions_node_state_idx",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("001_init.sql missing %q", want)
		}
	}
}
