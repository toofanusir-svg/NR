#!/usr/bin/env bash
# ==============================================================================
# NR Remote Desktop — One-Command Linux Server Installer (Ubuntu / Debian)
# Usage:
#   sudo bash scripts/install-server.sh --domain rd.example.com --email admin@example.com
#   sudo bash scripts/install-server.sh --local-only   (HTTP on port 8080 without TLS)
# ==============================================================================
set -euo pipefail

DOMAIN=""
EMAIL=""
ROOT_PASS_ARG=""
LOCAL_ONLY=0
INSTALL_DIR="/opt/nr"
DATA_DIR="/var/lib/nr"
CONFIG_DIR="/etc/nr"
RELAY_PORT="21117"
SERVER_PORT="8080"
HTTPS_PORT="4444"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --root-password) ROOT_PASS_ARG="$2"; shift 2 ;;
    --local-only) LOCAL_ONLY=1; shift ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --server-port) SERVER_PORT="$2"; shift 2 ;;
    --https-port) HTTPS_PORT="$2"; shift 2 ;;
    --relay-port) RELAY_PORT="$2"; shift 2 ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo)."
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "[1/7] Installing system packages (PostgreSQL, Redis, Nginx, build tools)..."
apt-get update -y
apt-get install -y --no-install-recommends curl ca-certificates build-essential pkg-config nginx postgresql redis-server ufw

echo "[2/7] Ensuring Rust toolchain is installed..."
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
fi

echo "[3/7] Building nr-server, nr-relay, and nr-cli (release)..."
cd "$REPO_ROOT"
cargo build --release -p nr-server -p nr-relay -p nr-cli

echo "[4/7] Creating system user and directories..."
id -u nr >/dev/null 2>&1 || useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin nr
mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/backup" "$DATA_DIR/releases" "$CONFIG_DIR"
cp "$REPO_ROOT/target/release/nr-server" "$INSTALL_DIR/bin/nr-server"
cp "$REPO_ROOT/target/release/nr-relay" "$INSTALL_DIR/bin/nr-relay"
cp "$REPO_ROOT/target/release/nr-cli" "$INSTALL_DIR/bin/nr-cli"
ln -sf "$INSTALL_DIR/bin/nr-cli" /usr/local/bin/nr-cli
cp "$REPO_ROOT/scripts/update-server.sh" "$INSTALL_DIR/bin/update-server.sh"
cp "$REPO_ROOT/scripts/setup-ssl.sh" "$INSTALL_DIR/bin/setup-ssl.sh"
cp "$REPO_ROOT/scripts/uninstall-server.sh" "$INSTALL_DIR/bin/uninstall-server.sh"
chmod +x "$INSTALL_DIR/bin/"*
chown -R nr:nr "$DATA_DIR"

echo "[5/7] Generating environment secrets and initializing PostgreSQL schema..."
if [[ ! -f "$CONFIG_DIR/nr.env" ]]; then
  # Auto-avoid port conflict if another service is already bound to SERVER_PORT
  if ss -tlnp 2>/dev/null | grep -qE "[:.]${SERVER_PORT}\b"; then
    echo "[WARN] Port ${SERVER_PORT} is already in use by another process!"
    for candidate in 18080 18081 8090 9080; do
      if ! ss -tlnp 2>/dev/null | grep -qE "[:.]${candidate}\b"; then
        echo "[INFO] Switching NR_SERVER_BIND to free port 127.0.0.1:${candidate}"
        SERVER_PORT="$candidate"
        break
      fi
    done
  fi
  TICKET_SECRET="$(openssl rand -hex 32)"
  ROOT_PASS="${ROOT_PASS_ARG:-$(openssl rand -base64 18 | tr -d '/+=')}"
  cat > "$CONFIG_DIR/nr.env" <<EOF
NR_SERVER_BIND=127.0.0.1:${SERVER_PORT}
NR_DATA_DIR=${DATA_DIR}
NR_TICKET_SECRET=${TICKET_SECRET}
NR_ROOT_EMAIL=${EMAIL:-root@nr.local}
NR_ROOT_PASSWORD=${ROOT_PASS}
NR_RELAY_BIND=0.0.0.0:${RELAY_PORT}
NR_RELAY_CODE=primary-relay-01
NR_RELAY_REGION=default
NR_SERVER_URL=http://127.0.0.1:${SERVER_PORT}
NR_REPO_DIR=${REPO_ROOT}
NR_UPDATE_REPO=toofanusir-svg/NR
NR_UPDATE_BRANCH=main
EOF
  chmod 600 "$CONFIG_DIR/nr.env"
  chown nr:nr "$CONFIG_DIR/nr.env"
  echo "============================================================"
  echo " Root Admin Email:    ${EMAIL:-root@nr.local}"
  echo " Root Admin Password: ${ROOT_PASS}"
  echo "     (Saved in $CONFIG_DIR/nr.env — change after first login!)"
  echo "============================================================"
else
  # Reuse port from existing nr.env if present
  EXISTING_PORT="$(grep -E '^NR_SERVER_BIND=' "$CONFIG_DIR/nr.env" | head -n1 | awk -F: '{print $NF}' | tr -d '[:space:]' || true)"
  if [[ -n "$EXISTING_PORT" ]]; then
    SERVER_PORT="$EXISTING_PORT"
  fi
fi

# Initialize PostgreSQL schema (ready for PG-backed deployments)
sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname = 'nr'" | grep -q 1 || \
  sudo -u postgres createdb nr
if [[ -f "$REPO_ROOT/db/migrations/0001_init.sql" ]]; then
  sudo -u postgres psql -d nr -f "$REPO_ROOT/db/migrations/0001_init.sql" >/dev/null 2>&1 || true
fi

echo "[6/7] Installing systemd services (nr-server & nr-relay)..."
cat > /etc/systemd/system/nr-server.service <<EOF
[Unit]
Description=NR Remote Desktop Central Server
After=network-online.target postgresql.service redis-server.service
Wants=network-online.target

[Service]
Type=simple
User=nr
EnvironmentFile=${CONFIG_DIR}/nr.env
ExecStart=${INSTALL_DIR}/bin/nr-server
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/nr-relay.service <<EOF
[Unit]
Description=NR Zero-Knowledge Relay Server
After=network-online.target nr-server.service

[Service]
Type=simple
User=nr
EnvironmentFile=${CONFIG_DIR}/nr.env
ExecStart=${INSTALL_DIR}/bin/nr-relay
Restart=always
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now nr-server nr-relay
bash "$INSTALL_DIR/bin/update-server.sh" --install-updater || true

echo "[7/7] Configuring firewall and reverse proxy (Nginx + SSL)..."
ufw allow OpenSSH || true
ufw allow "${RELAY_PORT}/tcp" || true
ufw allow 21116/udp || true
if [[ "$LOCAL_ONLY" -eq 0 ]]; then
  ufw allow 80/tcp || true
  ufw allow "${HTTPS_PORT}/tcp" || true
fi

if [[ "$LOCAL_ONLY" -eq 0 && -n "$DOMAIN" ]]; then
  bash "$INSTALL_DIR/bin/setup-ssl.sh" --domain "$DOMAIN" --email "${EMAIL:-admin@$DOMAIN}" --server-port "$SERVER_PORT" --https-port "$HTTPS_PORT" --relay-port "$RELAY_PORT" || {
    echo "[WARN] SSL setup did not complete yet. Once ports 80/${HTTPS_PORT} and DNS are open, run:"
    echo "       sudo bash $INSTALL_DIR/bin/setup-ssl.sh --domain ${DOMAIN} --email ${EMAIL:-admin@$DOMAIN} --https-port ${HTTPS_PORT}"
  }
fi

sleep 2
HEALTH_BODY="$(curl -fsS "http://127.0.0.1:${SERVER_PORT}/api/v1/health" 2>/dev/null || true)"
if echo "$HEALTH_BODY" | grep -q '"service":"nr-server"'; then
  echo "$HEALTH_BODY"
  echo "[OK] NR Server & Relay installed and verified on port ${SERVER_PORT}!"
else
  echo "[ERROR] Health check on http://127.0.0.1:${SERVER_PORT}/api/v1/health failed!"
  echo "        Response: ${HEALTH_BODY:-<empty>}"
  echo "        Check port conflict or logs with:"
  echo "          sudo ss -tlnp | grep ${SERVER_PORT}"
  echo "          sudo journalctl -u nr-server -n 30 --no-pager"
  exit 1
fi
ROOT_EMAIL_SHOW="$(grep -E '^NR_ROOT_EMAIL=' "$CONFIG_DIR/nr.env" | head -n1 | cut -d= -f2- || true)"
ROOT_PASS_SHOW="$(grep -E '^NR_ROOT_PASSWORD=' "$CONFIG_DIR/nr.env" | head -n1 | cut -d= -f2- || true)"
PANEL_URL="http://127.0.0.1:${SERVER_PORT}/panel"
if [[ "$LOCAL_ONLY" -eq 0 && -n "$DOMAIN" ]]; then
  PANEL_URL="https://${DOMAIN}:${HTTPS_PORT}/panel"
fi
echo "============================================================"
echo " Panel URL:           ${PANEL_URL}"
echo " Root Admin Email:    ${ROOT_EMAIL_SHOW}"
echo " Root Admin Password: ${ROOT_PASS_SHOW}"
echo " Config file:         ${CONFIG_DIR}/nr.env"
echo "============================================================"
echo "     Update later anytime with: sudo ${INSTALL_DIR}/bin/update-server.sh <release.tar.gz> <expected_sha256>"
