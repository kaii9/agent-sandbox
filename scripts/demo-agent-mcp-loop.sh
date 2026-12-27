#!/usr/bin/env bash
set -euo pipefail

# Reproduces the full M4 Coding Agent MCP self-healing + Pause/Resume closed loop
# against live Docker (python:3.12-alpine) and live MinIO, and archives the real
# captured trace transcript to docs/demos/agent-mcp-e2e-trace.md.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT_DIR}"

echo "[1/4] Ensuring python:3.12-alpine image is present..."
docker image inspect python:3.12-alpine >/dev/null 2>&1 || docker pull python:3.12-alpine

echo "[2/4] Starting local MinIO via docker compose..."
docker compose -f deploy/compose/docker-compose.yml up -d minio
trap 'docker compose -f deploy/compose/docker-compose.yml down >/dev/null 2>&1 || true' EXIT

for i in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:19001/minio/health/ready >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "[3/4] Running live Agent MCP self-healing + Pause/Resume loop..."
ARCHIVE_DEMO_TRACE=1 \
TEST_DOCKER_RUNTIME=1 \
TEST_DOCKER_OCI_RUNTIME="${TEST_DOCKER_OCI_RUNTIME:-runc}" \
TEST_MINIO_ENDPOINT="127.0.0.1:19001" \
TEST_MINIO_ACCESS_KEY="minioadmin" \
TEST_MINIO_SECRET_KEY="minioadmin" \
go test -tags integration -race -count=1 -v -run TestM4DockerAgentSelfHealingMCPLoop ./tests/integration

echo "[4/4] Trace archived at docs/demos/agent-mcp-e2e-trace.md"
