# ADR-002: Per-Template Sharded Warm Pool and Lease Fencing Tokens

- **Status**: Accepted (v1)
- **Date**: 2026-12-27

## Context

Cold-starting an isolated gVisor (`runsc`) container typically takes hundreds of milliseconds to over a second, creating noticeable latency in interactive Coding Agent tool loops. Conversely, pre-warming containers naively introduces three failure modes:
1. Cross-template lock contention under high concurrency;
2. Thundering-herd avalanches when traffic spikes exhaust the warm pool;
3. Split-brain session allocation or leaked orphan containers when Control Plane replicas race or a Sandbox Node crashes.

## Decision

1. **Per-Template Sharded Warm Pool (`internal/runtime/warmpool`)**:
   - Each template (`python3`, `node22`, `go1.25`, `bash-alpine`) maintains an independent mutex-protected shard with `(min_warm, max_warm, slot_ttl)` targets.
   - `Acquire()` pops the freshest non-expired warm slot in O(1) and emits a non-blocking async refill signal bounded by `MaxConcurrentRefills`.
   - When the warm pool is drained (or when bespoke `allowlist` egress/custom limits prevent warm-slot reuse), `Acquire()` falls back to a semaphore-bounded cold-start path (`MaxConcurrentColdStarts` + bounded wait queue + `ColdStartWaitTimeout`), failing fast with `CAPACITY_EXHAUSTED` rather than overloading the runtime daemon.
   - A background sweeper evicts slots past `slot_ttl` and destroys them cleanly.
   - On startup, `sandbox-node` executes `SweepOrphans()` using immutable container labels (`managed-by=agent-sandbox`, `node-id=<node_id>`) to purge any containers left behind by a prior crash.

2. **PostgreSQL Lease CAS & 128-bit Fencing Tokens (`internal/store`)**:
   - Session state transitions use conditional CAS updates requiring matching `(session_id, tenant_id, expected_state, expected_lease_token)` and an unexpired `lease_expires_at > NOW()`, rotating to a fresh cryptographically random 128-bit `lease_token`.
   - Concurrent `ClaimSessionLease()` calls serialize via row-level `FOR UPDATE`, ensuring strictly one winner per allocation or expired-lease takeover.
   - Every mutating/execution RPC to `SandboxNodeService` carries `(session_id, lease_token)` so nodes reject stale/fenced callers with `FAILED_PRECONDITION (LEASE_FENCED)`.

## Consequences

- Warm-hit session creation avoids container create/start latency on the critical path.
- Burst traffic degrades predictably under semaphore backpressure without exhausting host RAM/PIDs.
- Stale Control Plane workers or network-partitioned nodes cannot corrupt active sessions or double-allocate sandboxes.
