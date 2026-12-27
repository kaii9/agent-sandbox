#!/usr/bin/env bash
set -euo pipefail

# Create an isolated Docker --internal bridge network (no default route to the
# public internet or host cloud metadata) for allowlist Egress sessions, and
# print the exact SANDBOX_EGRESS_* environment variables to place in
# /etc/agent-sandbox/node.env.
#
# Containers attached to this network CANNOT bypass HTTP_PROXY/HTTPS_PROXY via
# direct sockets; outbound allowlisted traffic can ONLY leave through the
# sandbox-node Egress Proxy bound to the internal bridge gateway IP.

NETWORK_NAME="${SANDBOX_EGRESS_NETWORK:-agent-sandbox-egress}"
PROXY_PORT="${SANDBOX_EGRESS_PORT:-18081}"

if docker network inspect "${NETWORK_NAME}" >/dev/null 2>&1; then
  INTERNAL="$(docker network inspect "${NETWORK_NAME}" --format '{{.Internal}}')"
  if [[ "${INTERNAL}" != "true" ]]; then
    echo "ERROR: existing Docker network '${NETWORK_NAME}' has Internal=${INTERNAL}; must be --internal=true" >&2
    exit 1
  fi
  echo "Reusing existing isolated internal network: ${NETWORK_NAME}"
else
  echo "Creating isolated internal Docker network: ${NETWORK_NAME}"
  docker network create --driver bridge --internal "${NETWORK_NAME}" >/dev/null
fi

GATEWAY_IP="$(docker network inspect "${NETWORK_NAME}" --format '{{(index .IPAM.Config 0).Gateway}}')"
if [[ -z "${GATEWAY_IP}" ]]; then
  echo "ERROR: failed to determine gateway IP for network ${NETWORK_NAME}" >&2
  exit 1
fi

cat <<EOF

Isolated Egress network is ready. Add the following to /etc/agent-sandbox/node.env:

  SANDBOX_EGRESS_NETWORK=${NETWORK_NAME}
  SANDBOX_EGRESS_LISTEN_ADDR=${GATEWAY_IP}:${PROXY_PORT}
  SANDBOX_EGRESS_ADVERTISE_ADDR=${GATEWAY_IP}:${PROXY_PORT}
  SANDBOX_EGRESS_ALLOW_INSECURE_BRIDGE=false

EOF
