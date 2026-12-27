#!/usr/bin/env bash
set -euo pipefail

# Collects Go Runtime pprof (cpu, allocs, heap, mutex, block) and execution trace
# from a running loopback debugserver (default 127.0.0.1:6060) during load tests.

PPROF_ADDR="${PPROF_ADDR:-127.0.0.1:6060}"
OUT_DIR="${OUT_DIR:-docs/benchmarks/profiles-$(date -u +%Y%m%dT%H%M%SZ)}"
CPU_SECONDS="${CPU_SECONDS:-15}"
TRACE_SECONDS="${TRACE_SECONDS:-5}"

mkdir -p "${OUT_DIR}"

echo "[1/5] Capturing ${CPU_SECONDS}s CPU profile from http://${PPROF_ADDR}..."
curl -fsS "http://${PPROF_ADDR}/debug/pprof/profile?seconds=${CPU_SECONDS}" -o "${OUT_DIR}/cpu.pprof"

echo "[2/5] Capturing allocs & heap profiles..."
curl -fsS "http://${PPROF_ADDR}/debug/pprof/allocs" -o "${OUT_DIR}/allocs.pprof"
curl -fsS "http://${PPROF_ADDR}/debug/pprof/heap" -o "${OUT_DIR}/heap.pprof"

echo "[3/5] Capturing mutex & block profiles..."
curl -fsS "http://${PPROF_ADDR}/debug/pprof/mutex" -o "${OUT_DIR}/mutex.pprof"
curl -fsS "http://${PPROF_ADDR}/debug/pprof/block" -o "${OUT_DIR}/block.pprof"

echo "[4/5] Capturing ${TRACE_SECONDS}s runtime execution trace..."
curl -fsS "http://${PPROF_ADDR}/debug/pprof/trace?seconds=${TRACE_SECONDS}" -o "${OUT_DIR}/trace.out"

echo "[5/5] Generating top summaries..."
go tool pprof -top -nodecount=15 "${OUT_DIR}/allocs.pprof" > "${OUT_DIR}/allocs-top.txt" 2>&1 || true
go tool pprof -top -nodecount=15 "${OUT_DIR}/cpu.pprof" > "${OUT_DIR}/cpu-top.txt" 2>&1 || true
go tool pprof -top -nodecount=15 "${OUT_DIR}/mutex.pprof" > "${OUT_DIR}/mutex-top.txt" 2>&1 || true

echo "Profiles saved under ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
