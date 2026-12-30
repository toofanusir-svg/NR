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
LOCAL_ONLY=0
INSTALL_DIR="/opt/nr"
DATA_DIR="/var/lib/nr"
CONFIG_DIR="/etc/nr"
RELAY_PORT="21117"
SERVER_PORT="8080"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --local-only) LOCAL_ONLY=1; shift ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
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

echo "[3/7] Building nr-server and nr-relay (release)..."
cd "$REPO_ROOT"
cargo build --release -p nr-server -p nr-relay

echo "[4/7] Creating system user and directories..."
id -u nr >/dev/null 2>&1 || useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin nr
mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/backup" "$DATA_DIR/releases" "$CONFIG_DIR"
cp "$REPO_ROOT/target/release/nr-server" "$INSTALL_DIR/bin/nr-server"
cp "$REPO_ROOT/target/release/nr-relay" "$INSTALL_DIR/bin/nr-relay"
cp "$REPO_ROOT/scripts/update-server.sh" "$INSTALL_DIR/bin/update-server.sh"
chmod +x "$INSTALL_DIR/bin/"*
chown -R nr:nr "$DATA_DIR"

echo "[5/7] Generating environment secrets and initializing PostgreSQL schema..."
if [[ ! -f "$CONFIG_DIR/nr.env" ]]; then
  TICKET_SECRET="$(openssl rand -hex 32)"
  ROOT_PASS="$(openssl rand -base64 18 | tr -d '/+=')"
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
EOF
  chmod 600 "$CONFIG_DIR/nr.env"
  chown nr:nr "$CONFIG_DIR/nr.env"
  echo "============================================================"
  echo " Root Admin Email:    ${EMAIL:-root@nr.local}"
  echo " Root Admin Password: ${ROOT_PASS}"
  echo " (Saved in $CONFIG_DIR/nr.env — change after first login!)"
  echo "============================================================"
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

echo "[7/7] Configuring reverse proxy (Nginx) and firewall..."
if [[ "$LOCAL_ONLY" -eq 0 && -n "$DOMAIN" ]]; then
  cat > "/etc/nginx/sites-available/nr.conf" <<EOF
server {
    listen 80;
    server_name ${DOMAIN};

    location /ws/v1/signal {
        proxy_pass http://127.0.0.1:${SERVER_PORT};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
    }

    location / {
        proxy_pass http://127.0.0.1:${SERVER_PORT};
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
  ln -sf /etc/nginx/sites-available/nr.conf /etc/nginx/sites-enabled/nr.conf
  nginx -t && systemctl reload nginx
  if command -v certbot >/dev/null 2>&1 || apt-get install -y certbot python3-certbot-nginx; then
    certbot --nginx -d "$DOMAIN" --non-interactive --agree-tos -m "${EMAIL:-admin@$DOMAIN}" || true
  fi
fi

ufw allow OpenSSH || true
ufw allow "${RELAY_PORT}/tcp" || true
if [[ "$LOCAL_ONLY" -eq 0 ]]; then
  ufw allow 80/tcp || true
  ufw allow 443/tcp || true
fi

sleep 2
curl -fsS "http://127.0.0.1:${SERVER_PORT}/api/v1/health" && echo ""
echo "[OK] NR Server & Relay installed successfully!"
echo "     Update later anytime with: sudo ${INSTALL_DIR}/bin/update-server.sh <release.tar.gz> <expected_sha256>"
