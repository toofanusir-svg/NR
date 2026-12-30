#!/usr/bin/env bash
# ==============================================================================
# NR Server Self-Update Script with SHA-256 Verification & Automatic Rollback
# Usage:
#   sudo /opt/nr/bin/update-server.sh <bundle.tar.gz> [expected_sha256]
#   sudo /opt/nr/bin/update-server.sh --rollback
# ==============================================================================
set -euo pipefail

INSTALL_DIR="/opt/nr"
BACKUP_DIR="${INSTALL_DIR}/backup/latest"
HEALTH_URL="http://127.0.0.1:8080/api/v1/health"

rollback() {
  echo "[nr-update] Rolling back to previous server binaries..."
  if [[ -f "${BACKUP_DIR}/nr-server" ]]; then
    cp "${BACKUP_DIR}/nr-server" "${INSTALL_DIR}/bin/nr-server"
    cp "${BACKUP_DIR}/nr-relay" "${INSTALL_DIR}/bin/nr-relay"
    chmod +x "${INSTALL_DIR}/bin/nr-server" "${INSTALL_DIR}/bin/nr-relay"
    systemctl restart nr-server nr-relay
    echo "[nr-update] Rollback completed."
  else
    echo "[nr-update] ERROR: No backup found in ${BACKUP_DIR}"
    exit 1
  fi
}

if [[ "${1:-}" == "--rollback" ]]; then
  rollback
  exit 0
fi

BUNDLE="${1:-}"
EXPECTED_SHA="${2:-}"
if [[ -z "$BUNDLE" || ! -f "$BUNDLE" ]]; then
  echo "Usage: sudo $0 <bundle.tar.gz> [expected_sha256] | --rollback"
  exit 1
fi

if [[ -n "$EXPECTED_SHA" ]]; then
  ACTUAL_SHA="$(sha256sum "$BUNDLE" | awk '{print $1}')"
  if [[ "${ACTUAL_SHA,,}" != "${EXPECTED_SHA,,}" ]]; then
    echo "[nr-update] SHA-256 mismatch! expected=${EXPECTED_SHA} actual=${ACTUAL_SHA}"
    exit 1
  fi
  echo "[nr-update] SHA-256 verified OK."
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
tar -xzf "$BUNDLE" -C "$TMP_DIR"

mkdir -p "$BACKUP_DIR"
cp "${INSTALL_DIR}/bin/nr-server" "${BACKUP_DIR}/nr-server"
cp "${INSTALL_DIR}/bin/nr-relay" "${BACKUP_DIR}/nr-relay"

systemctl stop nr-server nr-relay
cp "$TMP_DIR/nr-server" "${INSTALL_DIR}/bin/nr-server"
cp "$TMP_DIR/nr-relay" "${INSTALL_DIR}/bin/nr-relay"
chmod +x "${INSTALL_DIR}/bin/nr-server" "${INSTALL_DIR}/bin/nr-relay"
systemctl start nr-server nr-relay

sleep 2
if curl -fsS "$HEALTH_URL" >/dev/null; then
  echo "[nr-update] Server update succeeded and passed health check!"
else
  echo "[nr-update] Health check failed! Triggering automatic rollback..."
  rollback
  exit 1
fi
