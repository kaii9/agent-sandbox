#!/usr/bin/env bash
set -euo pipefail

# Pre-pull the 4 preset v1 sandbox template images so Warm Pool & cold-start
# measurements never include registry download latency.

IMAGES=(
  "python:3.12-alpine"
  "node:22-alpine"
  "golang:1.25-alpine"
  "alpine:3.21"
)

for img in "${IMAGES[@]}"; do
  echo "Pulling ${img}..."
  docker pull "${img}"
done

echo "All preset sandbox template images are ready:"
docker images --format 'table {{.Repository}}:{{.Tag}}\t{{.Size}}\t{{.ID}}' | grep -E 'REPOSITORY|python:3\.12-alpine|node:22-alpine|golang:1\.25-alpine|alpine:3\.21' || true
