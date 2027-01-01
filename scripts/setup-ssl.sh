#!/usr/bin/env bash
# ==============================================================================
# NR Remote Desktop — SSL Setup & Renewal Script (Let's Encrypt + Nginx)
# Usage:
#   Issue/configure SSL:
#     sudo bash scripts/setup-ssl.sh --domain rd.example.com --email admin@example.com
#   Renew existing SSL & reload Nginx:
#     sudo bash scripts/setup-ssl.sh --renew
#   Test automatic renewal safely (dry-run):
#     sudo bash scripts/setup-ssl.sh --dry-run
#   Check certificate status:
#     sudo bash scripts/setup-ssl.sh --status
# ==============================================================================
set -euo pipefail

DOMAIN=""
EMAIL=""
SERVER_PORT="8080"
HTTPS_PORT="4444"
RELAY_PORT="21117"
MODE="setup"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --server-port) SERVER_PORT="$2"; shift 2 ;;
    --https-port) HTTPS_PORT="$2"; shift 2 ;;
    --relay-port) RELAY_PORT="$2"; shift 2 ;;
    --renew) MODE="renew"; shift ;;
    --dry-run) MODE="dry-run"; shift ;;
    --status) MODE="status"; shift ;;
    -h|--help)
      echo "Usage:"
      echo "  sudo bash $0 --domain rd.example.com --email admin@example.com [--server-port 8080]"
      echo "  sudo bash $0 --renew"
      echo "  sudo bash $0 --dry-run"
      echo "  sudo bash $0 --status"
      exit 0
      ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo)."
  exit 1
fi

install_deploy_hook() {
  mkdir -p /etc/letsencrypt/renewal-hooks/deploy
  cat > /etc/letsencrypt/renewal-hooks/deploy/nr-reload-nginx.sh <<'EOF'
#!/usr/bin/env bash
if nginx -t >/dev/null 2>&1; then
  systemctl reload nginx
fi
EOF
  chmod +x /etc/letsencrypt/renewal-hooks/deploy/nr-reload-nginx.sh
}

ensure_auto_renew() {
  install_deploy_hook
  if systemctl list-unit-files | grep -q "^certbot.timer"; then
    systemctl enable --now certbot.timer
    echo "[OK] Automatic SSL renewal enabled via systemd (certbot.timer)."
  else
    local cron_line="17 3 * * * /usr/bin/certbot renew --quiet --deploy-hook /etc/letsencrypt/renewal-hooks/deploy/nr-reload-nginx.sh"
    (crontab -l 2>/dev/null | grep -Fv "certbot renew" ; echo "$cron_line") | crontab -
    echo "[OK] Automatic SSL renewal enabled via cron."
  fi
}

case "$MODE" in
  status)
    command -v certbot >/dev/null 2>&1 || { echo "certbot is not installed."; exit 1; }
    certbot certificates
    systemctl status certbot.timer --no-pager 2>/dev/null || true
    exit 0
    ;;
  renew)
    command -v certbot >/dev/null 2>&1 || { echo "certbot is not installed."; exit 1; }
    install_deploy_hook
    certbot renew --deploy-hook /etc/letsencrypt/renewal-hooks/deploy/nr-reload-nginx.sh
    echo "[OK] SSL renewal check completed."
    exit 0
    ;;
  dry-run)
    command -v certbot >/dev/null 2>&1 || { echo "certbot is not installed."; exit 1; }
    certbot renew --dry-run
    echo "[OK] Dry-run renewal succeeded."
    exit 0
    ;;
esac

if [[ -z "$DOMAIN" || -z "$EMAIL" ]]; then
  echo "ERROR: --domain and --email are required for SSL setup."
  echo "Example: sudo bash $0 --domain rd.example.com --email admin@example.com"
  exit 1
fi

echo "[1/5] Ensuring Nginx and Certbot are installed..."
apt-get update -y
apt-get install -y --no-install-recommends nginx certbot python3-certbot-nginx curl

echo "[2/5] Opening firewall ports 80/tcp (ACME), ${HTTPS_PORT}/tcp (HTTPS), 21116/udp (STUN), and ${RELAY_PORT}/tcp..."
if command -v ufw >/dev/null 2>&1; then
  ufw allow OpenSSH >/dev/null 2>&1 || true
  ufw allow 80/tcp >/dev/null 2>&1 || true
  ufw allow "${HTTPS_PORT}/tcp" >/dev/null 2>&1 || true
  ufw allow 21116/udp >/dev/null 2>&1 || true
  ufw allow "${RELAY_PORT}/tcp" >/dev/null 2>&1 || true
fi

echo "[3/5] Writing Nginx reverse proxy config for ${DOMAIN}..."
mkdir -p /var/www/html
cat > /etc/nginx/sites-available/nr.conf <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN};

    client_max_body_size 512m;

    location /.well-known/acme-challenge/ {
        root /var/www/html;
    }

    location /ws/v1/signal {
        proxy_pass http://127.0.0.1:${SERVER_PORT};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 300s;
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
nginx -t
systemctl enable --now nginx
systemctl reload nginx

echo "[4/5] Requesting / updating Let's Encrypt SSL certificate for ${DOMAIN}..."
if ! certbot certonly --webroot -w /var/www/html -d "$DOMAIN" --non-interactive --agree-tos -m "$EMAIL" --keep-until-expiring; then
  echo "--------------------------------------------------------------------"
  echo "[ERROR] Certbot failed to issue SSL for ${DOMAIN}."
  echo "Please verify:"
  echo "  1. DNS A/AAAA record for ${DOMAIN} points to this server's public IP."
  echo "  2. TCP port 80 (for ACME) and TCP port ${HTTPS_PORT} (for HTTPS) are open."
  echo "  3. No other process is blocking port 80 or ${HTTPS_PORT}."
  echo "Then re-run: sudo bash $0 --domain ${DOMAIN} --email ${EMAIL} --https-port ${HTTPS_PORT}"
  echo "--------------------------------------------------------------------"
  exit 1
fi

# Configure Nginx HTTPS strictly on the chosen custom port (default 4444, no port 443 needed)
cat > /etc/nginx/sites-available/nr.conf <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name ${DOMAIN};

    location /.well-known/acme-challenge/ {
        root /var/www/html;
    }

    location / {
        return 301 https://\$host:${HTTPS_PORT}\$request_uri;
    }
}

server {
    listen ${HTTPS_PORT} ssl http2;
    listen [::]:${HTTPS_PORT} ssl http2;
    server_name ${DOMAIN};

    ssl_certificate /etc/letsencrypt/live/${DOMAIN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${DOMAIN}/privkey.pem;
    client_max_body_size 512m;

    location /ws/v1/signal {
        proxy_pass http://127.0.0.1:${SERVER_PORT};
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 300s;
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

echo "[5/5] Enabling automatic renewal & reload hook..."
ensure_auto_renew

nginx -t && systemctl reload nginx
echo "[OK] SSL is active for https://${DOMAIN}:${HTTPS_PORT}/panel"
echo "     Check status: sudo bash $0 --status"
echo "     Manual renew: sudo bash $0 --renew"
