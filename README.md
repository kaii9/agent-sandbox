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
| **Warm Pool Cold-Start Reduction** | Pure Acquire **P50 `0.00ms` / P99 `0.01ms`** (vs Cold `runsc` `151.23ms / 1961.20ms`); Acquire + first `python3` Exec **P50 `39.43ms` / P99 `52.75ms`** (**4.55×** speedup) | [coldstart-report.md](docs/benchmarks/coldstart-report.md) |
| **Security Isolation (`runsc` Redteam)** | **7/7 PASS (`3.999s`)** on Linux `7.0.0-1022-gcp` + `runsc release-20261226.0`: Fork Bomb (`PIDS_EXHAUSTED`), Memory Bomb (`OOM_KILLED`), tmpfs Quota (`ENOSPC`), Read-Only Rootfs (`EROFS`), SSRF/DNS-Rebinding (`EGRESS_BLOCKED`), Egress Allowlist, Symlink/Path Traversal (`PATH_TRAVERSAL`) | [tests/redteam/redteam_test.go](tests/redteam/redteam_test.go) |
| **Go Runtime `pprof` Optimization** | 3 hot-path fixes (pooled zero-alloc SSE encoder, zero-copy gRPC chunk send, single-pass `O(N)` scheduler scan) cut `pprof -alloc_space` by **`-53.3%`** (`495.63 MB → 231.31 MB`) and boosted SSE chunk throughput **3.8×** (`0 allocs/op`) | [runtime-profiling-report.md](docs/benchmarks/runtime-profiling-report.md) |
| **200-Session Multi-Node `runsc` Load** | **200/200** concurrent active `runsc` sessions (**600/600** live SSE execs, **`0` create/exec errors**) evenly balanced `100/100` across 2 × GCP `n2-standard-4`; SSE disconnect kills sandbox PGID in **`116.36ms`**; 50 MiB flood capped at 64 KiB with **`0.08 MiB`** post-GC heap delta | [runtime-profiling-report.md](docs/benchmarks/runtime-profiling-report.md) |
| **Fault Tolerance & Native MCP** | Cross-node mTLS 1.3 `kill -9` verified: PG `nodes.status → OFFLINE`, sessions `→ DESTROYED`, restart sweeps all 8 orphan containers `→ READY`; native `/mcp` (5 typed tools) + zero-dep `CGO_ENABLED=0` CLI + live Agent self-healing & Pause/Resume loop | [agent-mcp-e2e-trace.md](docs/demos/agent-mcp-e2e-trace.md) |

## System Architecture

```mermaid
flowchart LR
    Agent["Coding Agent / CLI / MCP Client"] -->|"HTTP+SSE (/v1/*) & MCP (/mcp)"| CP["Control Plane (cmd/control-plane)"]
    CP -->|"Session 8-State Machine & Lease CAS"| PG[("PostgreSQL 16")]
    CP -->|"Lua RPM Token Bucket & ZSET Quota"| Redis[("Redis 7")]
    CP -->|"mTLS 1.3 gRPC (Heartbeat / Allocate / ExecStream)"| Node["Sandbox Node (cmd/sandbox-node)"]
    Node -->|"Sharded Warm Pool + Orphan Sweeper"| WP["gVisor (runsc) + cgroup v2"]
    WP -->|"ReadOnly Rootfs + NonRoot 65532 + /workspace"| SB["Isolated Sandbox PGID"]
    SB -->|"Per-Session Proxy Auth (Allowlist Only)"| Egress["Egress Proxy (net.Dialer.Control Anti-SSRF)"]
    Node -->|"Streaming tar.zst Snapshots (Pause/Resume)"| MinIO[("MinIO / S3")]
```

## Milestones M0–M5 Summary

- **M0**: Repository foundation, internal Control Plane ↔ Node gRPC contract (`node.proto`), mTLS 1.3 (`rpcsecurity`), OTel/Prometheus/loopback `pprof` (`telemetry`, `debugserver`), PostgreSQL migrations + Lease CAS state machine (`store`), and `SandboxRuntime` interface + `FakeRuntime`.
- **M1**: Zero-SDK Docker Engine HTTP/Unix-socket API runtime driver (`internal/runtime/docker`) supporting configurable `runsc` | `runc` (including gVisor `OOM_KILLED` exit-128 & `PIDS_EXHAUSTED` detection), per-template sharded Warm Pool with bounded cold-start fallback & startup/shutdown orphan sweeping (`internal/runtime/warmpool`), node admission/drain (`internal/nodeagent`), Linux `runsc` installer (`deploy/linux-host/install-gvisor.sh`), cold-start benchmark harness (`tests/bench/coldstart`), and ADRs 001–002.
- **M2**: Warm-Pool-first Control Plane scheduler + Lease Scavenger with persistent `OFFLINE` node state transitions (`internal/scheduler`), bounded streaming output cap + `sync.Pool` chunk buffers (`internal/stream`), strict workspace path/size guards (`internal/workspace`), Redis Lua RPM token bucket + ZSET active session quota (`internal/ratelimit`), full `SandboxNodeService` gRPC server (`internal/nodeagent`), and `chi` HTTP + SSE Control Plane API (`internal/controlapi`).
- **M3**: Controlled HTTP/HTTPS CONNECT Egress proxy with `net.Dialer.Control` anti-SSRF/DNS-Rebinding IP guard (`internal/egress`), streaming MinIO `PutStream`/`GetStream` (`internal/objectstore`), streaming `tar.zst` snapshots with Zip/Tar Bomb guards (`internal/workspace/archive.go`), `POST /v1/sessions/{id}/pause` & `/resume` with failure rollback, **7/7 automated redteam suite verified under live gVisor (`runsc`)** (`tests/redteam/`), and ADR-003.
- **M4**: Native MCP Streamable HTTP Server (`/mcp`, 5 typed tools via official `github.com/modelcontextprotocol/go-sdk`, `internal/mcpserver`), pure stdlib zero-dependency `CGO_ENABLED=0` `cmd/sandbox-cli` with 5-platform cross-builds, and live Agent self-healing + Pause/Resume e2e trace ([docs/demos/agent-mcp-e2e-trace.md](docs/demos/agent-mcp-e2e-trace.md)).
- **M5**: Go Runtime `pprof`/`trace` profiling & 3 hot-path optimizations ([docs/benchmarks/runtime-profiling-report.md](docs/benchmarks/runtime-profiling-report.md)), 200-session multi-node `runsc` validation, cross-node mTLS 1.3 `kill -9` chaos verification, Kubernetes Kustomize manifests with `RuntimeClass: gvisor`, PDB, and default-deny `NetworkPolicy` ([deploy/k8s/base/](deploy/k8s/base/)), distroless multi-stage Dockerfiles ([deploy/docker/](deploy/docker/)), and Linux runner ([deploy/linux-host/deploy-stack.sh](deploy/linux-host/deploy-stack.sh)).

## Documentation & Architecture Decisions

- [ADR-001: Runtime Isolation — gVisor vs DinD vs Firecracker](docs/adr/001-runtime-isolation-gvisor-vs-dind-firecracker.md)
- [ADR-002: Warm Pool Sharding & Lease Fencing](docs/adr/002-warm-pool-and-lease-fencing.md)
- [ADR-003: Controlled Egress Anti-SSRF & Streaming Backpressure](docs/adr/003-egress-ssrf-and-streaming-backpressure.md)
- [Cold-Start vs Warm Pool Benchmark Report (Verified Linux `runsc`)](docs/benchmarks/coldstart-report.md)
- [Go Runtime Profiling & Multi-Node Linux `runsc` Load Report](docs/benchmarks/runtime-profiling-report.md)
- [Live Agent MCP E2E Self-Healing & Pause/Resume Trace](docs/demos/agent-mcp-e2e-trace.md)

## Quick Commands

```bash
make proto                 # Regenerate api/gen/sandbox/v1 from api/proto/sandbox/v1/node.proto
make fmt-check             # Verify gofmt formatting
make vet                   # Run go vet (including -tags integration)
make test-race             # Run all unit + integration + chaos tests with -race
make test-docker           # Run live Docker (runc or TEST_DOCKER_OCI_RUNTIME=runsc) integration tests
make redteam               # Run 7-case automated redteam security suite (RT-01..RT-07)
make chaos                 # Run M5 chaos suite (node crash, bulk SSE disconnect, Redis outage)
make bench-coldstart-local # Run cold-start vs Warm Pool harness (BENCH_RUNTIME=runsc on Linux)
make bench-streaming       # Run 220-session streaming SSE load bench (FakeRuntime or --endpoint)
bash scripts/collect-pprof-trace.sh # Capture cpu/allocs/heap/mutex/trace profiles
make build                 # Build control-plane, sandbox-node, and CGO_ENABLED=0 sandbox-cli
make build-cli-all         # Cross-compile CGO_ENABLED=0 sandbox-cli for 5 OS/Arch targets
bash scripts/demo-agent-mcp-loop.sh # Run live Agent MCP self-healing + Pause/Resume loop
make compose-config        # Validate local dev dependency stack (PG + Redis + MinIO + Prom + Grafana)
make k8s-validate          # Validate Kubernetes Kustomize manifests (deploy/k8s/base)
```

## Verification Matrix (Real Linux `runsc` + Local macOS)

| Capability / Gate | Verification Status | Verified Environment / Evidence |
|---|---|---|
| Protobuf/gRPC contract (`node.proto`) & mTLS 1.3 handshake | **VERIFIED** | macOS + 2-node GCP Linux cluster (`10.140.0.2` ↔ `10.140.0.3`) |
| Session 8-state machine, Lease CAS, Node `OFFLINE` persistence | **VERIFIED** | `MemoryStore` + live PostgreSQL 16 (`TestPostgresStoreConformance` 5/5) + live `kill -9` |
| Redis Lua RPM token bucket & ZSET active session quota | **VERIFIED** | `Memory` + live Redis 7 (`TestRedisTokenBucketAndActiveSessionQuota`) |
| OTel tracing, Prometheus metrics, loopback `pprof` | **VERIFIED** | Unit tests + live GCP `127.0.0.1:6060/6061` `pprof`/`trace` capture |
| `deploy/linux-host/install-gvisor.sh` (`gvisor.tar.zstd` + SHA-512) | **VERIFIED** | Live execution on `sandbox-node-2` (`Linux 7.0.0-1022-gcp`, `runsc release-20261226.0`) |
| **7/7 Redteam suite (`RT-01..RT-07`) under real gVisor (`runsc`)** | **VERIFIED (7/7 PASS)** | `sandbox-node-2` (`runsc release-20261226.0`, Docker `29.10.2`, cgroup v2, 3.999s) |
| Full integration suite (PG16 + Redis7 + MinIO + `runsc` + MCP Agent loop) | **VERIFIED (100% PASS)** | `sandbox-cp-node1` (`TEST_DOCKER_OCI_RUNTIME=runsc -tags integration -race`) |
| **Cold-start vs Warm Pool P50/P99 (`runsc`, 30 iterations)** | **VERIFIED (`PASS`)** | `python3`: Warm Acquire `0.00ms P50 / 0.01ms P99` (vs Cold `151.23ms / 1961.20ms`); Warm+Exec `39.43ms P50 / 52.75ms P99` ([coldstart-report.md](docs/benchmarks/coldstart-report.md)) |
| **Go Runtime `pprof` optimizations & 200-session `runsc` streaming load** | **VERIFIED** | Local Before/After `-53.3%` allocs; 2-node GCP `200/200` `runsc` sessions, `600/600` SSE execs, `0` errors ([runtime-profiling-report.md](docs/benchmarks/runtime-profiling-report.md)) |
| Cross-node mTLS 1.3 `kill -9` -> `nodes.status=OFFLINE`, sessions `DESTROYED`, restart orphan sweep & `READY` | **VERIFIED** | Live 2-node GCP cluster (`gcp-node-2` killed -> `OFFLINE`, 4 sessions `DESTROYED`, restart swept 8 orphans -> `READY`) |
| Distroless Dockerfiles & Kubernetes Kustomize manifests (`RuntimeClass`, PDB, `NetworkPolicy`) | Render Verified / Cluster Apply `PENDING_LINUX_HOST` | `kubectl kustomize deploy/k8s/base` clean; live K8s cluster apply deferred until K8s cluster is provisioned |
