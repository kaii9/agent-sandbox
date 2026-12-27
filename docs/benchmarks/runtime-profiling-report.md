# Go Runtime Profiling & Optimization Report (M5)

## 1. Test Environments & Scope

1. **Controlled Go Runtime Micro/Macro Profiling (Before/After Comparison)**:
   - Host: `darwin/arm64` (Apple M1 Pro, 8 CPUs), Kernel `Darwin 24.6.0`, Go `1.25.4`
   - Mode: In-process Control Plane + gRPC NodeAgent + WarmPool + `FakeRuntime` (isolating Go Control Plane / gRPC / SSE serialization & scheduler lock behavior without external container I/O jitter)
2. **Production Linux `runsc` Multi-Node Cluster Validation (200 Concurrent Active gVisor Sessions)**:
   - Cluster: 2 × GCP `n2-standard-4` (`asia-east1-b`, 4 vCPU x86_64, 15 GiB RAM each):
     - `sandbox-cp-node1` (`10.140.0.2`): Control Plane + `gcp-node-1` + PostgreSQL 16 + Redis 7 + MinIO + Prometheus + Grafana + loopback `pprof` (`127.0.0.1:6060` CP / `127.0.0.1:6061` Node1)
     - `sandbox-node-2` (`10.140.0.3`): `gcp-node-2`
   - Kernel / Runtime: `Linux 7.0.0-1022-gcp`, `runsc version release-20261226.0` (systrap), Docker `29.10.2`, cgroup v2, Go `1.25.4`
   - Git Commit SHA: `288cfdc` (`288cfdc90735a980e27287e928219316729dc2db`, verified working tree baseline)

---

## 2. Bottlenecks Identified via `pprof -alloc_space` & Microbenchmarks

Running 220 concurrent active sessions × 5 streaming `Exec` rounds (1,100 SSE executions, 72.6 MiB SSE payload) with `go run ./tests/bench/streaming --sessions=220 --execs=5 --chunks=16 --chunk-bytes=4096` revealed three dominant Go Runtime bottlenecks:

1. **Hot-Path SSE JSON Serialization (`internal/stream` + `internal/controlapi`)**:
   - `pprof -alloc_space` BEFORE showed `encoding/json.Marshal` at **95.94 MB flat (19.36%)** and `controlapi.(*Server).serveExecSSE` at **71.75 MB flat / 259.52 MB cum (52.36% of all allocations)** caused by per-chunk `string(p.StdoutChunk)`, `map[string]any{"data": ...}`, `json.Marshal`, and `fmt.Fprintf`.
   - **Fix**: Added `SSEWriter.WriteDataChunk(event, seq, raw []byte)` backed by a `sync.Pool` byte-slice buffer (`sseBufPool`) with direct RFC-8259 inline JSON escaping (bulk-copying unescaped ASCII/UTF-8 spans), eliminating map, string-copy, reflection, and `fmt.Fprintf` allocations on stdout/stderr frames.

2. **Redundant Per-Chunk Allocation & Double Copy in gRPC `ExecStream` (`internal/nodeagent`)**:
   - `pprof -alloc_space` BEFORE showed `nodeagent.(*Server).ExecStream.func2` at **69.76 MB flat / 134.74 MB cum (27.19%)** caused by copying into a pooled buffer and then allocating `frame := make([]byte, n)` for every chunk.
   - **Fix**: Because gRPC `ServerStream.Send` serializes synchronously before returning and `sendMu` serializes writes, `emitChunk` now slices `admitted[off:end]` directly into reused `ExecEvent` wrappers under `sendMu` (zero per-chunk slice copy).

3. **Mutex Critical-Section Sorting & Double Map Cloning in `Scheduler.SelectNode` (`internal/scheduler`)**:
   - Under parallel scheduling bursts across 32 nodes, `SelectNode` allocated a `candidates` slice, ran `sort.Slice` (`O(N log N)`), and cloned the winning node's `WarmSlots` map twice inside `s.mu.Lock()`.
   - **Fix**: Replaced sorting with a single-pass allocation-free `O(N)` best-candidate scan (`isBetterCandidate`) and in-place optimistic load counter update on `map[string]*domain.Node`.

---

## 3. Controlled Before / After Comparison (Apple M1 Pro, `FakeRuntime`)

### 3.1 Exact Reproduction Commands

```bash
go test -bench='BenchmarkSSEStdoutChunkWrite|BenchmarkSchedulerSelectNodeContention' \
  -benchmem -count=3 ./internal/stream ./internal/scheduler

go run ./tests/bench/streaming --sessions=220 --execs=5 --chunks=16 --chunk-bytes=4096 \
  --cpuprofile=cpu.pprof --memprofile=mem.pprof --mutexprofile=mutex.pprof --trace=trace.out
go tool pprof -top -alloc_space -nodecount=12 mem.pprof
```

### 3.2 Hot-Path Microbenchmarks (`-count=3`)

| Benchmark | BEFORE (`ns/op`, `B/op`, `allocs/op`) | AFTER (`ns/op`, `B/op`, `allocs/op`) | Improvement |
|---|---|---|---|
| `BenchmarkSSEStdoutChunkWrite-8` (4.2 KiB chunk) | `3356–3483 ns/op`, `10405 B/op`, `11 allocs/op` (`1.24 GB/s`) | **`851–1001 ns/op`, `0 B/op`, `0 allocs/op` (`4.65–4.89 GB/s`)** | **3.8x faster, -100% allocs** |
| `BenchmarkSchedulerSelectNodeContention-8` (32 nodes) | `10001–10026 ns/op`, `5880 B/op`, `8 allocs/op` | **`1369–1395 ns/op`, `0 B/op`, `0 allocs/op`** | **7.2x faster, -100% allocs** |

### 3.3 220 Concurrent Active Sessions Streaming Load (1,100 SSE Execs, 72.6 MiB Payload)

| Metric | BEFORE | AFTER | Delta |
|---|---|---|---|
| `pprof -alloc_space` Total | `495.63 MB` | **`231.31 MB`** | **-53.3%** |
| `TotalAlloc` (`runtime.MemStats`) | `452.00 MB` | **`218.16 MB`** | **-51.7%** |
| `encoding/json.Marshal` (`alloc_space`) | `95.94 MB` (19.36%) | **`0 MB` (dropped)** | **-100%** |
| `controlapi.(*Server).serveExecSSE` (`cum`) | `259.52 MB` (52.36%) | **`< 1.16 MB` (dropped)** | **> -99%** |
| `nodeagent.(*Server).ExecStream.func2` (`flat`) | `69.76 MB` (14.08%) | **`< 1.16 MB` (dropped)** | **> -98%** |
| Total `Mallocs` | `1,123,138` | **`891,535`** | **-20.6%** |
| GC Cycles | `11` | **`8`** | **-27.3%** |
| Streaming Exec P99 | `96.39 ms` | **`80.30 ms`** | **-16.7%** |
| Create / Exec Errors | `0 / 0` | **`0 / 0`** | Zero errors |

---

## 4. Real Linux `runsc` 2-Node Cluster Verification (`VERIFIED_LINUX_HOST`)

### 4.1 200 Concurrent Active `runsc` Sessions + Live `pprof` / `trace` (2 × `n2-standard-4`)

Cluster configuration (demonstrating both Warm Pool hit + bounded cold-start fallback across 2 real gVisor nodes):
- Control Plane (`10.140.0.2:8080`, `PPROF_ADDR=127.0.0.1:6060`): PostgreSQL 16 (`DB_MAX_CONNS=50`), Redis 7, `TENANT_MAX_ACTIVE_SESSIONS=250`, `TENANT_RATE_LIMIT_RPM=12000`, `TENANT_RATE_LIMIT_BURST=500`.
- Each Sandbox Node (`gcp-node-1` `10.140.0.2:8091` with `PPROF_ADDR=127.0.0.1:6061`, `gcp-node-2` `10.140.0.3:8091`): `SANDBOX_RUNTIME=runsc`, `SANDBOX_MAX_SESSIONS=150`, `SANDBOX_MAX_EXEC_CONCURRENCY=64`, `SANDBOX_WARMPOOL_SPEC="bash-alpine=40:40"`, `SANDBOX_MAX_CONCURRENT_COLD_STARTS=16`, `SANDBOX_MAX_COLD_START_WAITERS=150`.
- Command: `go run ./tests/bench/streaming --endpoint=http://127.0.0.1:8080 --api-key=bench-key --sessions=200 --execs=3 --json`

| Field / Metric | Verified Linux `runsc` Value |
|---|---|
| Status | `VERIFIED_LINUX_HOST` (`2026-12-27T12:04:58Z`) |
| Cluster Spec | 2 × GCP `n2-standard-4` (`4 vCPU / 15 GiB RAM` each; 8 vCPU total) |
| Kernel & `runsc` Version | `Linux 7.0.0-1022-gcp` / `runsc release-20261226.0` / Docker `29.10.2` (cgroup v2) |
| Git Commit SHA | `288cfdc` |
| Concurrent Active `runsc` Sessions | **`200`** (`gcp-node-1`: 40 `warm_pool` + 60 `cold`; `gcp-node-2`: 40 `warm_pool` + 60 `cold`) |
| Create Errors / Exec Errors | **`0` / `0`** |
| Total Live `runsc` SSE Executions | **`600`** (`seq 1 200` × 3 rounds across all 200 concurrent sandboxes) |
| Total Wall Time | `14,391 ms` (create 200 + 600 streaming execs + destroy 200) |
| Live `runsc` Exec P50 / P95 / P99 (200 concurrent on 8 vCPU) | `1717.49 ms` / `2534.21 ms` / `2924.71 ms` |
| Control Plane Live `pprof -alloc_space` Total | **`25.70 MB`** (`serveExecSSE` & `encoding/json.Marshal` 0% in Top 8; mutex contention `0`) |
| `gcp-node-1` Live `pprof -alloc_space` Total | **`20.46 MB`** (`ExecStream` 0% in Top 8; mutex contention `0`) |

> **Admission Backpressure Verification (Default Conservative Quotas)**: Under single-node default conservative cold-start limits (`MaxConcurrentColdStarts=4`, `MaxColdStartWaiters=16`, `MinWarm=8` = 28 concurrent admissions), 50/100/200-session bursts cleanly admitted 28 `runsc` sessions with `0 exec_errors` (`P50 487–524ms`, `P99 772–1036ms`, `0` node OOMs) while shedding excess burst traffic cleanly via backpressure.

### 4.2 Cross-Node mTLS 1.3 `kill -9` & Recovery Verification (`VERIFIED_LINUX_HOST`)

- **Setup**: `control-plane` (`10.140.0.2:8090`) + `gcp-node-1` (`10.140.0.2:8091`) + `gcp-node-2` (`10.140.0.3:8091`) over mutual TLS 1.3 (`RPC_TLS_*`) with `NODE_HEARTBEAT_TIMEOUT=6s`, `LEASE_SCAVENGER_INTERVAL=2s`.
- **Execution**: Allocated 8 Warm Pool sessions (`cold_start_ms=0`, 4 on `gcp-node-1`, 4 on `gcp-node-2`), verified every session executed `uname -r -> 4.19.0-gvisor` in `41–50ms`.
- **Fault Injection (`kill -9` on `gcp-node-2`)**:
  - After heartbeat expiry + Scavenger sweep: PostgreSQL `nodes` persisted **`gcp-node-2 = OFFLINE (active_sessions=0)`**, `gcp-node-1 = READY (active_sessions=4)`; PostgreSQL `sessions` transitioned all 4 `gcp-node-2` sessions to **`DESTROYED`** while `gcp-node-1` sessions stayed **`ACTIVE`**.
- **Restart & Recovery**: Restarted `gcp-node-2` -> startup orphan sweeper logged `"startup orphan sweep completed","node_id":"gcp-node-2","swept":8` (all 4 active + 4 warm containers removed) and PostgreSQL `nodes` restored **`gcp-node-2 = READY`**.

### 4.3 Remaining Unverified Environments

| Item | Status |
|---|---|
| Real Linux `runsc` Redteam 7/7, Integration (PG/Redis/MinIO/`runsc`), Cold-Start, 200-Session Streaming & mTLS `kill -9` | **`VERIFIED_LINUX_HOST`** |
| Managed Kubernetes cluster deployment (`kubectl apply -k deploy/k8s/base` with live Calico/Cilium CNI) | `PENDING_LINUX_HOST` (Kustomize manifest rendering verified locally via `kubectl kustomize`) |
