# ADR-001: Sandbox Runtime Isolation — gVisor (`runsc`) vs. DinD vs. Firecracker

- **Status**: Accepted (v1)
- **Date**: 2026-12-27

## Context

AI Coding Agents execute untrusted, dynamically generated code (Python, Node.js, Go, shell) across multi-tenant sessions. The execution plane requires strong syscall/kernel boundary isolation, strict cgroup v2 CPU/memory/PID enforcement, fast allocation (sub-150ms P99 via Warm Pool), and operational portability across standard cloud Linux VMs and Kubernetes nodes (including nested/non-KVM cloud instances).

## Options Evaluated

1. **Docker-in-Docker (`runc` only)**
   - *Pros*: Native container performance, works everywhere Docker runs.
   - *Cons*: Shares the host Linux kernel directly; kernel CVEs and container breakout exploits expose the host and co-tenant sandboxes. Insufficient as the sole production isolation boundary for untrusted AI-generated code.
2. **gVisor (`runsc`) OCI Runtime**
   - *Pros*: Intercepts application syscalls in a user-space Sentry kernel written in Go; integrates cleanly with Docker/containerd (`--runtime=runsc`) and Kubernetes (`RuntimeClass: gvisor`); does **not** require bare-metal KVM nested virtualization; works with standard OCI images (`python3`, `node22`, `go1.25`, `bash-alpine`).
   - *Cons*: Higher cold-start latency and syscall overhead than `runc` (mitigated for session creation by our per-template Warm Pool in ADR-002).
3. **Firecracker microVMs**
   - *Pros*: Hardware virtualization boundary via KVM, strong multi-tenant isolation, microVM snapshot/restore.
   - *Cons*: Requires `/dev/kvm` (unavailable on many standard cloud VMs without bare-metal instances), custom rootfs/kernel/jailer lifecycle management, significantly higher v1 operational complexity.

## Decision

- **Production Linux v1**: Use **gVisor (`runsc`)** via Docker Engine API (`internal/runtime/docker`) combined with defense-in-depth container hardening (`ReadOnlyRootfs=true`, non-root `65532:65532`, `CapDrop=["ALL"]`, `no-new-privileges`, `MemorySwap=Memory`, `PidsLimit=64`, `/tmp` `noexec,nosuid`, `NetworkMode=none` by default).
- **Local macOS Development**: Allow explicit degradation to `runc` or `fake` with a prominent startup warning log (`status=PENDING_LINUX_HOST`), strictly forbidding local `runc` metrics from standing in for Linux `runsc` benchmarks.
- **Future Extensibility**: Abstract all runtime operations behind `internal/runtime.SandboxRuntime` so a Firecracker microVM driver can be plugged in during v2 without changing Control Plane scheduling, Warm Pool management, or MCP/HTTP contracts.
