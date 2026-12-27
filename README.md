# Agent Sandbox

[![CI](https://github.com/kaii9/agent-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/kaii9/agent-sandbox/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Go Version](https://img.shields.io/badge/Go-1.25%2B-00ADD8?logo=go&logoColor=white)
![Isolation](https://img.shields.io/badge/Isolation-gVisor%20(runsc)%20%2B%20cgroup%20v2-blue)
![Protocol](https://img.shields.io/badge/Protocol-HTTP%2FSSE%20%7C%20MCP%20%7C%20mTLS%201.3%20gRPC-green)

Production-grade multi-tenant AI Agent code sandbox execution plane (`module github.com/kaii9/agent-sandbox`, Go 1.25+), designed for low-latency stateful code execution, kernel-level isolation, streaming backpressure, and native MCP integration.

## Verified Highlights (Real Linux + gVisor `runsc`)

| Dimension | Verified Result | Evidence |
|---|---|---|
| **Warm Pool Cold-Start Reduction** | Pure Acquire **P50 `0.00ms` / P99 `0.01ms`** (vs Cold `runsc` `151.23ms / 1961.20ms`); Acquire + first `python3` Exec **P50 `39.43ms` / P99 `52.75ms`** (**4.55×** speedup) on `n2-standard-4` (`Linux 7.0.0-1022-gcp`, `runsc release-20261226.0`, baseline commit `288cfdc`) | [coldstart-report.md](docs/benchmarks/coldstart-report.md) |
| **Security Isolation (`runsc` Redteam)** | **8/8 PASS (`18.116s`)** on real Linux `runsc` (`n2-standard-4`, `Linux 7.0.0-1022-gcp`, `Docker 29.10.2`, `runsc release-20261226.0`): Fork Bomb (`PIDS_EXHAUSTED`), Memory Bomb (`OOM_KILLED`), tmpfs Quota (`ENOSPC`), Read-Only Rootfs (`EROFS`), SSRF/DNS-Rebinding (`EGRESS_BLOCKED`), Egress Allowlist, Symlink/Path Traversal (`PATH_TRAVERSAL`), and **container-inside `--internal` network bypass + proxy allowlist** (`172.20.0.1` gateway) | [v1.1-verification-report.md](docs/benchmarks/v1.1-verification-report.md) |
| **200-Session Multi-Node `runsc` Load** | **200/200** concurrent active `runsc` sessions (**600/600** live SSE execs, **`0` create/exec errors**) evenly balanced `100/100` across 2 × GCP `n2-standard-4` (commit `288cfdc`); SSE disconnect kills sandbox PGID in **`116.36ms`**; 50 MiB flood capped at 64 KiB with **`0.08 MiB`** post-GC heap delta | [runtime-profiling-report.md](docs/benchmarks/runtime-profiling-report.md) |
| **Multi-Replica, Seccomp, SHA-256 & Fault Recovery** | Live `kill -9` on `gcp-node-2` (`288cfdc`): PG `nodes.status → OFFLINE`, 4 orphaned sessions `→ DESTROYED`, restart swept 8 orphans `→ READY`. **v1.1 Linux `runsc` live verification**: 2-replica CP scheduling via PG `SyncFromStore`, inline `seccomp-sandbox.json` (`runsc` + `runc`), `--internal` Egress allowlist, PG `002_snapshot_sha256.sql` Pause/Resume, real `/proc` CPU/Mem heartbeat (`2.76% / 6.42%`), and `/readyz` `200 → 503` drain-first shutdown (`exit 0`, `0` leaked containers) | [v1.1-verification-report.md](docs/benchmarks/v1.1-verification-report.md) / [runtime-profiling-report.md](docs/benchmarks/runtime-profiling-report.md) |

## Local Profiling & Deterministic Protocol Verification

| Dimension | Verified Result & Scope | Evidence |
|---|---|---|
| **Go Runtime `pprof` Optimization** | Controlled Apple M1 Pro (`FakeRuntime`, 220 concurrent sessions) Before/After: 3 hot-path fixes cut `pprof -alloc_space` by **`-53.3%`** (`495.63 MB → 231.31 MB`) and boosted SSE chunk write throughput **3.8×** (`0 allocs/op`) | [runtime-profiling-report.md](docs/benchmarks/runtime-profiling-report.md) |
| **Deterministic MCP E2E Self-Healing Trace** | Archived 9-step Streamable HTTP `/mcp` + MinIO Pause/Resume transcript captured on local macOS Docker Desktop (`runc`, `python:3.12-alpine`); the identical `TestM4DockerAgentSelfHealingMCPLoop` integration test also passed on Linux `runsc` (`2.31s`, commit `288cfdc`) | [agent-mcp-e2e-trace.md](docs/demos/agent-mcp-e2e-trace.md) |

## System Architecture

```mermaid
flowchart LR
    Agent["Coding Agent / CLI / MCP Client"] -->|"HTTP+SSE (/v1/*) & MCP (/mcp)"| CP["Control Plane (cmd/control-plane)"]
    CP -->|"Session 8-State Machine & Lease CAS"| PG[("PostgreSQL 16")]
    CP -->|"Lua RPM Token Bucket & ZSET Quota"| Redis[("Redis 7")]
    CP -->|"mTLS 1.3 gRPC (Heartbeat / Allocate / ExecStream)"| Node["Sandbox Node (cmd/sandbox-node)"]
    Node -->|"Sharded Warm Pool + Orphan Sweeper"| WP["gVisor (runsc) + cgroup v2"]
    WP -->|"ReadOnly Rootfs + NonRoot 65532 + /workspace"| SB["Isolated Sandbox PGID"]
    SB -->|"--internal Network + Per-Session Proxy Auth"| Egress["Egress Proxy (net.Dialer.Control Anti-SSRF)"]
    Node -->|"Streaming tar.zst Snapshots (Pause/Resume)"| MinIO[("MinIO / S3")]
```

## Milestones M0–M5 & v1.1 Production Hardening

- **M0–M5 Core Plane (`v1.0.0`, baseline commit `288cfdc`)**: Full Control Plane (`chi` HTTP/SSE, `/mcp` 5 typed tools, PG 8-state Lease CAS, Redis Lua RPM & ZSET quota, Warm-Pool-first scheduler, Lease Scavenger), Execution Plane (zero-SDK Docker/gVisor `runsc` driver, sharded Warm Pool, anti-SSRF Egress proxy, streaming MinIO `tar.zst` Pause/Resume, mTLS 1.3 gRPC), zero-dependency `CGO_ENABLED=0` 5-platform CLI, Go Runtime `pprof` optimizations, ADRs 001–003, Kustomize manifests, and distroless Dockerfiles.
- **v1.1 Production Hardening**:
  - **Fail-Closed Allowlist Egress**: Refuses `bridge`/`default`/`host` fallback unless explicitly opted in for local dev; adds `deploy/linux-host/setup-egress-network.sh` (`--internal` network) and live container-inside bypass + proxy redteam test (`TestRT05_06_ContainerInsideAllowlistInternalNetwork`).
  - **Docker REST API Inline Seccomp**: `resolveSeccompOption` reads, validates, and compacts seccomp JSON files (or inline JSON / `unconfined`) to match Docker Engine API requirements; verified with real `seccomp-sandbox.json` container execution.
  - **Multi-Replica Control Plane Sync**: `Scheduler.SyncFromStore`, `RunNodeSyncLoop`, and `LookupNodeCtx` synchronize heartbeats and peer `OFFLINE` transitions across replicas via `store.ListNodes`.
  - **Explicit Node Advertise Address & K8s DaemonSet Hardening**: `SANDBOX_NODE_ADVERTISE_ADDR` required when binding wildcards with a Control Plane; K8s DaemonSet injects `$(POD_IP):8091`, mounts `seccomp-sandbox.json` from ConfigMap (`seccomp-configmap.yaml`), sets non-root `supplementalGroups`, and moves `runtimeclass-gvisor.yaml` to `deploy/k8s/optional/`.
  - **Unified `controlapi` Orchestration & Full Protection**: Deduplicated HTTP + MCP orchestration (`internal/controlapi/service.go`), extended RPM rate-limiting to Exec/Files/Pause/Resume & MCP tools, added lease+quota renewal to `PutFile`/`GetFile`, and retained `DESTROYING` for Scavenger retry when an online node fails `DestroySandbox`.
  - **End-to-End Snapshot SHA-256 & Idempotency Hygiene**: Migration `002_snapshot_sha256.sql` persists `sessions.snapshot_sha256` (verified on `Resume` via `ExpectedSha256`), drops dead `response_json`, releases `Idempotency-Key` on creation failure, and returns `409 IDEMPOTENCY_CONFLICT` on in-flight `CREATING` collisions.
  - **Drain-First `/readyz` Shutdown, Real Host Metrics & 50-Stream Chaos**: Decoupled probe server stop from service `ctx` so `/readyz` flips to `503` during `ShutdownDrainDelay`; added Linux `/proc/stat` & `/proc/meminfo` heartbeat sampling + `ReconcileWarmPool` directive handling; scaled `Chaos-2` bulk SSE disconnect test to 50 simultaneous streams; expanded CI with Redis 7 + MinIO integration jobs.

## Documentation & Architecture Decisions

- [ADR-001: Runtime Isolation — gVisor vs DinD vs Firecracker](docs/adr/001-runtime-isolation-gvisor-vs-dind-firecracker.md)
- [ADR-002: Warm Pool Sharding & Lease Fencing](docs/adr/002-warm-pool-and-lease-fencing.md)
- [ADR-003: Controlled Egress Anti-SSRF, Streaming Backpressure & File TOCTOU Boundaries](docs/adr/003-egress-ssrf-and-streaming-backpressure.md)
- [Cold-Start vs Warm Pool Benchmark Report (Verified Linux `runsc`, `288cfdc`)](docs/benchmarks/coldstart-report.md)
- [Go Runtime Profiling & Multi-Node Linux `runsc` Load Report (`288cfdc`)](docs/benchmarks/runtime-profiling-report.md)
- [v1.1 Live Linux (`runsc`) Verification Report (8/8 Redteam, Multi-Replica, Seccomp, SHA-256, `/proc`, `/readyz` Drain)](docs/benchmarks/v1.1-verification-report.md)
- [Deterministic MCP E2E Self-Healing Trace (Local `runc` Capture)](docs/demos/agent-mcp-e2e-trace.md)

## Quick Commands

```bash
make proto                 # Regenerate api/gen/sandbox/v1 from api/proto/sandbox/v1/node.proto
make fmt-check             # Verify gofmt formatting
make vet                   # Run go vet (including -tags integration)
make test-race             # Run all unit + integration + chaos tests with -race
make test-docker           # Run live Docker (runc or TEST_DOCKER_OCI_RUNTIME=runsc) integration tests
make redteam               # Run 8-case automated redteam security suite (RT-01..RT-07 + internal allowlist)
make chaos                 # Run M5 chaos suite (node crash, 50-stream bulk SSE disconnect, Redis outage)
make bench-coldstart-local # Run cold-start vs Warm Pool harness (BENCH_RUNTIME=runsc on Linux)
make bench-streaming       # Run 220-session streaming SSE load bench (FakeRuntime or --endpoint)
bash scripts/collect-pprof-trace.sh # Capture cpu/allocs/heap/mutex/trace profiles
make build                 # Build control-plane, sandbox-node, and CGO_ENABLED=0 sandbox-cli
make build-cli-all         # Cross-compile CGO_ENABLED=0 sandbox-cli for 5 OS/Arch targets
bash scripts/demo-agent-mcp-loop.sh # Run deterministic Agent MCP self-healing + Pause/Resume loop
make compose-config        # Validate local dev dependency stack (PG + Redis + MinIO + Prom + Grafana)
make k8s-validate          # Validate Kubernetes Kustomize manifests (deploy/k8s/base)
```

## Verification Matrix (Real Linux `runsc` Baseline `288cfdc` + v1.1 Live Linux `runsc` Verification)

| Capability / Gate | Verification Status | Verified Environment / Evidence |
|---|---|---|
| Protobuf/gRPC contract (`node.proto`) & mTLS 1.3 handshake | **VERIFIED** | macOS + 2-node GCP Linux cluster (`288cfdc`) + v1.1 Linux host (`sandbox-v11-verify`) |
| Session 8-state machine, Lease CAS, Node `OFFLINE`, `002_snapshot_sha256.sql` | **VERIFIED (Linux PG16)** | Live PG16 on `sandbox-v11-verify`: `TestPostgresStoreConformance` PASS (`1.880s`), `schema_migrations=[1,2]`, 64-hex `snapshot_sha256` persisted & verified on Resume |
| Redis Lua RPM token bucket & ZSET active session quota | **VERIFIED (Linux Redis 7)** | Live Redis 7 on `sandbox-v11-verify`: `TestRedisTokenBucketAndActiveSessionQuota` PASS (`1.045s`) + live multi-replica CP |
| MinIO streaming `PutStream`/`GetStream` & forged-snapshot SHA-256 rejection | **VERIFIED (Linux MinIO + `runsc`)** | Live MinIO + `runsc`: `TestMinIOStreamingPutGetDelete` (`1.083s`), `TestM3DockerMinIOPauseResumeSHA256` (`0.84s`), `TestM3ResumeDetectsCorruptedSnapshotSHA256AndRollsBackToPaused` (`0.12s`), `TestM4DockerAgentSelfHealingMCPLoop` (`2.46s`) |
| `deploy/linux-host/install-gvisor.sh` & `setup-egress-network.sh` | **VERIFIED (Fresh Ubuntu 24.04.5)** | Fresh execution on `sandbox-v11-verify` (`Linux 7.0.0-1022-gcp`, `Docker 29.10.2`, `runsc release-20261226.0`); `--internal` bridge `agent-sandbox-egress` (`172.19.0.1`) |
| **Redteam suite (8/8) & inline `seccomp-sandbox.json` under real `runsc`** | **VERIFIED (8/8 PASS, Real Linux `runsc`)** | `tests/redteam` **8/8 PASS** (`18.116s`, incl. `TestRT05_06_ContainerInsideAllowlistInternalNetwork` on `172.20.0.1`); `TestDockerSeccompProfileContainerStartAndExec` PASS on both `runsc` (`0.30s`) and kernel `runc` (`0.29s`) |
| **Cold-start vs Warm Pool P50/P99 (`runsc`, 30 iterations)** | **VERIFIED (`288cfdc`)** | `python3`: Warm Acquire `0.00ms / 0.01ms`; Warm+Exec `39.43ms / 52.75ms` ([coldstart-report.md](docs/benchmarks/coldstart-report.md)) |
| **200-session multi-node `runsc` streaming load & mTLS `kill -9`** | **VERIFIED (`288cfdc`)** | 2 × GCP `n2-standard-4`: `200/200` sessions, `600/600` SSE execs, `0` errors; `kill -9` `→ OFFLINE` + 8 orphan sweep `→ READY` |
| v1.1 Multi-Replica CP Sync, Linux `/proc` CPU/Mem Heartbeat & `/readyz` Drain-First Shutdown | **VERIFIED (Live Linux `runsc`)** | `CP2` (no direct node heartbeat) scheduled & executed `allowlist` `runsc` session on `node-v11-live` via PG `SyncFromStore`; PG recorded real `/proc` `cpu=2.76% / mem=6.42%`; `SIGTERM` flipped `/readyz` `200 → 503` across 3s drain before clean `exit 0` (`0` leaked containers) |
| Distroless Dockerfiles & Kustomize manifests (`deploy/k8s/base`, optional `RuntimeClass`) | Render Verified / Cluster Apply `PENDING_K8S_CLUSTER` | `kubectl kustomize deploy/k8s/base` clean; live K8s cluster apply deferred until K8s cluster is provisioned |
