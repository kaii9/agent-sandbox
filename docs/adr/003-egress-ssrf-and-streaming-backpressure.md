# ADR-003: Controlled Egress Anti-SSRF Proxy, Streaming Snapshots, and Output Backpressure

- **Status**: Accepted (v1)
- **Date**: 2026-12-27

## Context

Multi-tenant AI Coding Agent sandboxes introduce three high-severity operational and security risks:
1. **Outbound SSRF & Data Exfiltration**: Untrusted code may probe cloud instance metadata (`169.254.169.254`), internal cluster services (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), or host loopback via direct IP requests or DNS Rebinding.
2. **Memory Exhaustion from Unbounded Output & Large Snapshots**: Commands such as `yes | head -c 50m` or pausing a large `/workspace` can OOM the Sandbox Node or Control Plane if stdout/stderr or snapshots are buffered into `[]byte`.
3. **Decompression & Path Escape Attacks**: Restoring snapshots or reading `/workspace` files can be exploited via Zip/Tar Bombs or symlinks targeting `/etc/passwd`.

## Decision

1. **Network Isolation & Session-Bound Egress Proxy (`internal/egress`)**:
   - Default `egress_policy.mode == "deny_all"` launches containers with `NetworkMode = "none"` (zero network interfaces besides container loopback).
   - `allowlist` mode attaches containers to an isolated network with per-session random `Proxy-Authorization` credentials injected via `HTTP_PROXY`/`HTTPS_PROXY`.
   - The proxy enforces exact/wildcard domain allowlists, restricts ports strictly to `{80, 443}`, rejects raw IP literals, and installs `net.Dialer.Control` (`SafeDialControl`) to validate the resolved IP (unmapping IPv4-mapped IPv6) immediately before `connect(2)`, defeating both direct SSRF and DNS Rebinding.

2. **Streaming `tar.zst` Snapshots & Bomb Guards (`internal/objectstore`, `internal/workspace`)**:
   - Replace full `[]byte` object store reads/writes with strictly streaming `PutStream` (multipart upload with `size=-1`, 5 MiB parts) and `GetStream` (`io.ReadCloser`).
   - Connect `runtime.SnapshotWorkspace -> CompressTarToZstd -> ObjectStore.PutStream` and `ObjectStore.GetStream -> DecompressZstdToSanitizedTar -> runtime.RestoreWorkspace` through `io.Pipe`s with zero full-archive buffering.
   - Enforce hard ceilings on decompressed total bytes (`512 MiB`) and file count (`10,000`), reject symlinks/device nodes/traversal entries, and verify SHA-256 digests.
   - Roll back `PAUSING -> ACTIVE` or `RESUMING -> PAUSED` on snapshot/restore failures so workspace state is never silently lost.

3. **Streaming Output Backpressure (`internal/stream`, `internal/nodeagent`)**:
   - Pool 32 KiB transfer buffers via `sync.Pool` (`*[]byte` pointers) and enforce `OutputLimiter` per execution, emitting a single `OUTPUT_TRUNCATED` SSE/gRPC event on cap breach and dropping excess bytes without allocating.
   - Propagate HTTP SSE disconnect `r.Context()` cancellation end-to-end through gRPC `ExecStream` into synchronous sandbox process-group termination (`kill -KILL -pgid`).
