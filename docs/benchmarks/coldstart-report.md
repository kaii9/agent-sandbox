# Cold-Start vs. Warm Pool Benchmark Report

## 1. Production Linux (`runsc` / gVisor) Verified Baseline

- **Verification Status**: `VERIFIED_LINUX_RUNSC`
- **Acceptance Gate Check**: Warm Pool Acquire **P50 < 50ms**, **P99 < 150ms** — **PASS** (both pure Warm Pool Acquire and Warm Pool Acquire + first `runsc` Exec are well within the gate).

### Host & Environment Metadata

| Field | Verified Value |
|---|---|
| Host Machine Spec | GCP `n2-standard-4` (`sandbox-node-2`, `asia-east1-b`, 4 vCPU x86_64, 15 GiB RAM) |
| Kernel Version (`uname -sr`) | `Linux 7.0.0-1022-gcp` |
| gVisor Version (`runsc --version`) | `runsc version release-20261226.0` (OCI spec `1.2.1`, `--platform=systrap`) |
| Container Engine & Cgroups | Docker Server `29.10.2`, `CgroupVersion=2` |
| Go Toolchain | `go1.25.4 linux/amd64` |
| Git Commit SHA | `288cfdc` (`288cfdc90735a980e27287e928219316729dc2db`, verified working tree baseline) |
| Measurement Timestamp (UTC) | `2026-12-27T11:39:48Z` – `2026-12-27T11:40:16Z` |

### Exact Reproduction Commands

```bash
sudo bash deploy/linux-host/install-gvisor.sh
bash deploy/linux-host/pull-template-images.sh

# 1) Pure Acquire latency (python3, 30 iterations)
go run ./tests/bench/coldstart --runtime=runsc --template=python3 --iterations=30 --verify-exec=false --json

# 2) Acquire + first live gVisor Exec latency (python3, 30 iterations)
go run ./tests/bench/coldstart --runtime=runsc --template=python3 --iterations=30 --verify-exec=true --json

# 3) Acquire + first live gVisor Exec latency (bash-alpine, 30 iterations)
go run ./tests/bench/coldstart --runtime=runsc --template=bash-alpine --iterations=30 --verify-exec=true --json
```

### Measured Results (`runsc`, 30 Iterations Each)

| Scenario | Cold `runsc` P50 | Cold `runsc` P95 | Cold `runsc` P99 | Warm Pool P50 | Warm Pool P95 | Warm Pool P99 | Speedup (P50 / P99) |
|---|---:|---:|---:|---:|---:|---:|---|
| `python3` (`python:3.12-alpine`, `--verify-exec=false`) | `151.23 ms` | `167.44 ms` | `1961.20 ms` | **`0.00 ms`** (`< 0.01 ms`) | **`0.00 ms`** | **`0.01 ms`** | **> 10,000x (in-memory slot pop)** |
| `python3` (`python:3.12-alpine`, `--verify-exec=true`) | `179.56 ms` | `196.13 ms` | `211.40 ms` | **`39.43 ms`** | **`49.56 ms`** | **`52.75 ms`** | **4.55x / 4.01x** |
| `bash-alpine` (`alpine:3.21`, `--verify-exec=true`) | `182.09 ms` | `197.62 ms` | `201.26 ms` | **`42.12 ms`** | **`52.59 ms`** | **`54.64 ms`** | **4.32x / 3.68x** |

> **Takeaway**: Pure Warm Pool slot acquisition completes in **< 0.01ms (P99 = 0.01ms)** vs. **151.23ms P50 / 1961.20ms P99** cold `runsc` startup (cold P99 captures occasional gVisor sentry/overlay tail spikes). Even including a full round-trip `docker exec` inside the gVisor sandbox (`--verify-exec=true`), Warm Pool achieves **39.43ms P50 / 52.75ms P99** (`python3`), comfortably meeting the **P50 < 50ms, P99 < 150ms** target gate.

---

## 2. Local macOS Functional Smoke (`runc` via Docker Desktop)

Local macOS Docker Desktop runs containers inside a Linux VM with `runc` (not `runsc`). Local runs are used only for functional validation of the harness, container lifecycle cleanup, and Warm Pool fallback behavior; all production latency numbers above come exclusively from the verified Linux `runsc` host (`sandbox-node-2`).
