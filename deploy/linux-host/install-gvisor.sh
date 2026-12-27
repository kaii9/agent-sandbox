#!/usr/bin/env bash
set -euo pipefail

# Install gVisor (runsc) and register it as a Docker OCI runtime on Ubuntu/Debian Linux hosts.
# Must be executed as root on a real Linux host (x86_64 or aarch64) with Docker Engine installed.

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: install-gvisor.sh must be run on a Linux host (detected: $(uname -s))." >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: please run as root (e.g. sudo bash deploy/linux-host/install-gvisor.sh)." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|aarch64) ;;
  *)
    echo "ERROR: unsupported Linux architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

if command -v zstd >/dev/null 2>&1; then
  ARCHIVE="gvisor.tar.zstd"
  EXTRACT_ARGS=(--zstd -xf)
elif command -v bzip2 >/dev/null 2>&1; then
  ARCHIVE="gvisor.tar.bz2"
  EXTRACT_ARGS=(-xjf)
elif command -v apt-get >/dev/null 2>&1; then
  echo "[0/4] Installing zstd for gVisor archive extraction..."
  apt-get update -y
  apt-get install -y --no-install-recommends zstd
  ARCHIVE="gvisor.tar.zstd"
  EXTRACT_ARGS=(--zstd -xf)
else
  echo "ERROR: neither zstd nor bzip2 is available to extract gVisor release archive." >&2
  exit 1
fi

RELEASE_URL="${GVISOR_RELEASE_URL:-https://storage.googleapis.com/gvisor/releases/release/latest/${ARCH}}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[1/4] Downloading ${ARCHIVE} and SHA-512 checksum for ${ARCH}..."
curl -fsSL "${RELEASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${RELEASE_URL}/${ARCHIVE}.sha512" -o "${TMP_DIR}/${ARCHIVE}.sha512"

echo "[2/4] Verifying SHA-512 checksum..."
(cd "${TMP_DIR}" && sha512sum -c "${ARCHIVE}.sha512")

echo "[3/4] Extracting and installing runsc & containerd-shim-runsc-v1 into /usr/local/bin..."
mkdir -p "${TMP_DIR}/extract"
tar "${EXTRACT_ARGS[@]}" "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/extract" runsc containerd-shim-runsc-v1
install -m 0755 "${TMP_DIR}/extract/runsc" /usr/local/bin/runsc
install -m 0755 "${TMP_DIR}/extract/containerd-shim-runsc-v1" /usr/local/bin/containerd-shim-runsc-v1

echo "[4/4] Registering runsc runtime with Docker daemon and verifying cgroup v2..."
/usr/local/bin/runsc install -- --platform="${GVISOR_PLATFORM:-systrap}"
systemctl reload docker || systemctl restart docker

echo "=== Verification ==="
uname -a
runsc --version
docker info --format 'ServerVersion={{.ServerVersion}} CgroupVersion={{.CgroupVersion}} Runtimes={{range $k,$v := .Runtimes}}{{$k}} {{end}}'
docker run --rm --runtime=runsc --read-only --user 65532:65532 --cap-drop=ALL --network=none alpine:3.21 uname -a
echo "gVisor (runsc) installation and smoke check succeeded."
