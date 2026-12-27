#!/usr/bin/env bash
set -euo pipefail

# End-to-end deployment and benchmark runner for a real Linux 4C8G+ host with gVisor (runsc).
# Produces raw evidence for docs/benchmarks/coldstart-report.md and runtime-profiling-report.md.

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: deploy-stack.sh targets a real Linux host with gVisor (runsc)." >&2
  echo "Status on $(uname -s): PENDING_LINUX_HOST" >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "${ROOT_DIR}"

echo "[1/5] Checking runsc & Docker..."
runsc --version
docker info --format 'ServerVersion={{.ServerVersion}} CgroupVersion={{.CgroupVersion}} Runtimes={{range $k,$v := .Runtimes}}{{$k}} {{end}}'

echo "[2/5] Pulling preset sandbox template images..."
bash deploy/linux-host/pull-template-images.sh

echo "[3/5] Starting dependency stack (PostgreSQL, Redis, MinIO, Prometheus, Grafana)..."
docker compose -f deploy/compose/docker-compose.yml up -d

echo "[4/5] Building production binaries..."
make build

echo "[5/5] Ready to run Linux gVisor benchmarks:"
echo "  1) Cold-start vs Warm Pool (runsc):"
echo "     go run ./tests/bench/coldstart --runtime=runsc --template=python3 --iterations=30 --verify-exec=false"
echo "     go run ./tests/bench/coldstart --runtime=runsc --template=python3 --iterations=30 --verify-exec=true"
echo "  2) 7/7 Redteam security suite under gVisor (runsc):"
echo "     TEST_DOCKER_RUNTIME=1 TEST_DOCKER_OCI_RUNTIME=runsc go test -race -count=1 -v ./tests/redteam/..."
echo "  3) 200+ concurrent streaming load + loopback pprof/trace capture:"
echo "     PPROF_ADDR=127.0.0.1:6060 bash scripts/collect-pprof-trace.sh"
