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

## Known Security Boundaries & v2 Hardening Roadmap

1. **In-Container File I/O Same-UID TOCTOU Window (`PutFile` / `GetFile`)**:
   - In v1.x, `internal/runtime/docker` verifies workspace symlinks inside the container via `readlink -f` followed by `cat` / shell redirection (`>`). While this reliably blocks static symlinks and `../` traversal (verified by `RT-07`), a malicious background process running concurrently under the same sandbox UID (`65532`) could theoretically race the window between `readlink -f` and `open(2)` (same-UID TOCTOU) to swap a regular file for a symlink targeting a world-readable file inside the container (e.g., `/etc/passwd`).
   - **Blast Radius Containment**: Even if won, the race remains strictly confined inside the single-tenant gVisor (`runsc`) sandbox with `ReadOnlyRootfs=true`, NonRoot `65532:65532`, `CapDrop=ALL`, and no host/cross-tenant secrets mounted.
   - **v2 Elimination Plan**: Replace the shell wrapper with either (a) a tiny static helper binary using Linux `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` anchored on an open `/workspace` dirfd, or (b) the Docker Engine `/containers/{id}/archive` API with host-side tar entry verification before extraction/streaming.

2. **Egress `allowlist` Isolation Requirement**:
   - As hardened in v1.1, `nodeagent` fails closed (`EGRESS_BLOCKED`) whenever an `allowlist` session is requested without an isolated `--internal` Docker network (`SANDBOX_EGRESS_NETWORK`, see `deploy/linux-host/setup-egress-network.sh`), preventing containers from bypassing `HTTP_PROXY` over a default routable `bridge`.

