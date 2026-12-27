# Agent Sandbox

Production-grade multi-tenant AI Agent code sandbox execution plane (`module github.com/kaii9/agent-sandbox`, Go 1.25+).

## Current Status: Milestones M0–M5 Complete & Verified on Real Linux + gVisor (`runsc`)

- **M0**: Repository foundation, internal Control Plane ↔ Node gRPC contract (`node.proto`), mTLS 1.3 (`rpcsecurity`), OTel/Prometheus/loopback `pprof` (`telemetry`, `debugserver`), PostgreSQL migrations + Lease CAS state machine (`store`), and `SandboxRuntime` interface + `FakeRuntime`.
- **M1**: Docker Engine HTTP/Unix-socket API runtime driver (`internal/runtime/docker`) supporting configurable `runsc` | `runc` (including gVisor `OOM_KILLED` exit-128 & `PIDS_EXHAUSTED` detection), per-template sharded Warm Pool with bounded cold-start fallback & startup orphan sweeping (`internal/runtime/warmpool`), node admission/drain (`internal/nodeagent`), Linux `runsc` installer (`deploy/linux-host/install-gvisor.sh`, verified against `gvisor.tar.zstd`), cold-start benchmark harness (`tests/bench/coldstart`), and ADRs 001–002.
- **M2**: Warm-Pool-first Control Plane scheduler + Lease Scavenger with persistent `OFFLINE` node state transitions (`internal/scheduler`), bounded streaming output cap + `sync.Pool` chunk buffers (`internal/stream`), strict workspace path/size guards (`internal/workspace`), Redis Lua RPM token bucket + ZSET active session quota (`internal/ratelimit`), full `SandboxNodeService` gRPC server (`internal/nodeagent`), and `chi` HTTP + SSE Control Plane API (`internal/controlapi`).
- **M3**: Controlled HTTP/HTTPS CONNECT Egress proxy with `net.Dialer.Control` anti-SSRF/DNS-Rebinding IP guard (`internal/egress`), streaming MinIO `PutStream`/`GetStream` (`internal/objectstore`), streaming `tar.zst` snapshots with Zip/Tar Bomb guards (`internal/workspace/archive.go`), `POST /v1/sessions/{id}/pause` & `/resume` with failure rollback, **7/7 automated redteam suite verified under live gVisor (`runsc`)** (`tests/redteam/`), and ADR-003.
- **M4**: Native MCP Streamable HTTP Server (`/mcp`, 5 typed tools via official `github.com/modelcontextprotocol/go-sdk`, `internal/mcpserver`), pure stdlib zero-dependency `CGO_ENABLED=0` `cmd/sandbox-cli` with 5-platform cross-builds, and live Agent self-healing + Pause/Resume e2e trace ([docs/demos/agent-mcp-e2e-trace.md](docs/demos/agent-mcp-e2e-trace.md)).
- **M5**: Go Runtime `pprof`/`trace` profiling & 3 hot-path optimizations cutting `-alloc_space` by 53.3% ([docs/benchmarks/runtime-profiling-report.md](docs/benchmarks/runtime-profiling-report.md)), **200/200 concurrent active `runsc` sessions (600 SSE execs, 0 errors)** verified across 2 × GCP `n2-standard-4` VMs, cross-node mTLS 1.3 `kill -9` + `OFFLINE` persistence + startup orphan sweep recovery verified, Kubernetes Kustomize manifests with `RuntimeClass: gvisor`, PDB, and default-deny `NetworkPolicy` ([deploy/k8s/base/](deploy/k8s/base/)), and Linux one-command runner ([deploy/linux-host/deploy-stack.sh](deploy/linux-host/deploy-stack.sh)).

### Documentation & Architecture Decisions

- [ADR-001: Runtime Isolation — gVisor vs DinD vs Firecracker](docs/adr/001-runtime-isolation-gvisor-vs-dind-firecracker.md)
- [ADR-002: Warm Pool Sharding & Lease Fencing](docs/adr/002-warm-pool-and-lease-fencing.md)
- [ADR-003: Controlled Egress Anti-SSRF & Streaming Backpressure](docs/adr/003-egress-ssrf-and-streaming-backpressure.md)
- [Cold-Start vs Warm Pool Benchmark Report (Verified Linux `runsc`)](docs/benchmarks/coldstart-report.md)
- [Go Runtime Profiling & Multi-Node Linux `runsc` Load Report](docs/benchmarks/runtime-profiling-report.md)
- [Live Agent MCP E2E Self-Healing & Pause/Resume Trace](docs/demos/agent-mcp-e2e-trace.md)

### Quick Commands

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

### Verification Matrix (Real Linux `runsc` + Local macOS)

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
| Kubernetes Kustomize manifests (`RuntimeClass`, PDB, `NetworkPolicy`) | Render Verified / Cluster Apply `PENDING_LINUX_HOST` | `kubectl kustomize deploy/k8s/base` clean; live K8s cluster apply deferred until K8s cluster is provisioned |
