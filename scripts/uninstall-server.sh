#!/usr/bin/env bash
# ==============================================================================
# NR Remote Desktop — Server Uninstall Script (Ubuntu / Debian)
# Usage:
#   sudo bash scripts/uninstall-server.sh            # Removes services, binaries & nginx config (keeps data/env)
#   sudo bash scripts/uninstall-server.sh --purge    # Also deletes /var/lib/nr, /etc/nr, and PostgreSQL db `nr`
#   sudo bash scripts/uninstall-server.sh --purge --remove-ssl --domain rd.example.com
# ==============================================================================
set -euo pipefail

INSTALL_DIR="/opt/nr"
DATA_DIR="/var/lib/nr"
CONFIG_DIR="/etc/nr"
PURGE=0
REMOVE_SSL=0
DOMAIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge) PURGE=1; shift ;;
    --remove-ssl) REMOVE_SSL=1; shift ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: sudo bash $0 [--purge] [--remove-ssl --domain rd.example.com] [--install-dir /opt/nr]"
      exit 0
      ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo)."
  exit 1
fi

echo "[1/5] Stopping and disabling systemd services..."
for svc in nr-server nr-relay; do
  if systemctl list-unit-files | grep -q "^${svc}.service"; then
    systemctl stop "$svc" >/dev/null 2>&1 || true
    systemctl disable "$svc" >/dev/null 2>&1 || true
  fi
  rm -f "/etc/systemd/system/${svc}.service"
done
systemctl daemon-reload

echo "[2/5] Removing Nginx site configuration..."
rm -f /etc/nginx/sites-enabled/nr.conf /etc/nginx/sites-available/nr.conf
rm -f /etc/letsencrypt/renewal-hooks/deploy/nr-reload-nginx.sh
if command -v nginx >/dev/null 2>&1; then
  if nginx -t >/dev/null 2>&1; then
    systemctl reload nginx >/dev/null 2>&1 || true
  fi
fi

if [[ "$REMOVE_SSL" -eq 1 && -n "$DOMAIN" ]]; then
  echo "[3/5] Removing Let's Encrypt certificate for ${DOMAIN}..."
  if command -v certbot >/dev/null 2>&1; then
    certbot delete --cert-name "$DOMAIN" --non-interactive || true
  fi
else
  echo "[3/5] Keeping SSL certificates (pass --remove-ssl --domain <domain> to delete)."
fi

echo "[4/5] Removing installed binaries (${INSTALL_DIR})..."
rm -rf "$INSTALL_DIR"

if [[ "$PURGE" -eq 1 ]]; then
  echo "[5/5] Purging data, configs, database, and system user..."
  rm -rf "$DATA_DIR" "$CONFIG_DIR"
  if command -v psql >/dev/null 2>&1 && id -u postgres >/dev/null 2>&1; then
    sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname = 'nr'" | grep -q 1 && \
      sudo -u postgres dropdb nr || true
  fi
  if id -u nr >/dev/null 2>&1; then
    userdel nr >/dev/null 2>&1 || true
  fi
  echo "[OK] NR server completely uninstalled and purged."
else
  echo "[5/5] Preserved data (${DATA_DIR}) and config (${CONFIG_DIR})."
  echo "      Run again with --purge if you want a completely fresh database/secrets."
  echo "[OK] NR server uninstalled (ready for reinstall)."
fi
