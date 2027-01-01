#!/usr/bin/env bash
# ==============================================================================
# NR Server Self-Update Script with SHA-256 Verification & Automatic Rollback
# Usage:
#   sudo /opt/nr/bin/update-server.sh <bundle.tar.gz> [expected_sha256]
#   sudo /opt/nr/bin/update-server.sh --from-git
#   sudo /opt/nr/bin/update-server.sh --install-updater
#   sudo /opt/nr/bin/update-server.sh --from-request   (used by systemd watcher)
#   sudo /opt/nr/bin/update-server.sh --rollback
# ==============================================================================
set -euo pipefail

INSTALL_DIR="/opt/nr"
BACKUP_DIR="${INSTALL_DIR}/backup/latest"
ENV_FILE="/etc/nr/nr.env"
DATA_DIR="/var/lib/nr"
SERVER_PORT="8080"
UPDATE_REPO="toofanusir-svg/NR"
UPDATE_BRANCH="main"
REPO_DIR="${INSTALL_DIR}/src"

read_env_val() {
  local key="$1"
  local default="$2"
  if [[ -f "$ENV_FILE" ]]; then
    local val
    val="$(grep -E "^${key}=" "$ENV_FILE" | head -n1 | cut -d= -f2- | tr -d '\r' || true)"
    if [[ -n "$val" ]]; then
      printf '%s' "$val"
      return
    fi
  fi
  printf '%s' "$default"
}

DATA_DIR="$(read_env_val NR_DATA_DIR "$DATA_DIR")"
UPDATE_REPO="$(read_env_val NR_UPDATE_REPO "$UPDATE_REPO")"
UPDATE_BRANCH="$(read_env_val NR_UPDATE_BRANCH "$UPDATE_BRANCH")"
REPO_DIR="$(read_env_val NR_REPO_DIR "$REPO_DIR")"

PARSED_BIND="$(read_env_val NR_SERVER_BIND "127.0.0.1:8080")"
PARSED_PORT="$(printf '%s' "$PARSED_BIND" | awk -F: '{print $NF}' | tr -d '[:space:]' || true)"
if [[ -n "$PARSED_PORT" ]]; then
  SERVER_PORT="$PARSED_PORT"
fi

HEALTH_URL="http://127.0.0.1:${SERVER_PORT}/api/v1/health"
STATUS_FILE="${DATA_DIR}/update-status.json"
REQUEST_FILE="${DATA_DIR}/update-request.json"
UPDATER_MARKER="${DATA_DIR}/.updater_installed"
COMMIT_FILE="${DATA_DIR}/.installed_commit"

write_status() {
  local state="$1"
  local message="$2"
  local commit="${3:-}"
  local version="${4:-}"
  local now
  now="$(date +%s)"
  mkdir -p "$DATA_DIR"
  local esc_msg="${message//\\/\\\\}"
  esc_msg="${esc_msg//\"/\\\"}"
  esc_msg="${esc_msg//$'\n'/ }"
  local tmp="${STATUS_FILE}.tmp"
  cat > "$tmp" <<EOF
{
  "state": "${state}",
  "message": "${esc_msg}",
  "target_commit": "${commit}",
  "target_version": "${version}",
  "updated_at": ${now}
}
EOF
  if id -u nr >/dev/null 2>&1; then
    chown nr:nr "$tmp" || true
  fi
  mv -f "$tmp" "$STATUS_FILE"
}

install_updater() {
  mkdir -p "$DATA_DIR"
  cat > /etc/systemd/system/nr-updater.service <<EOF
[Unit]
Description=NR Server One-Click Self-Updater
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash ${INSTALL_DIR}/bin/update-server.sh --from-request
TimeoutStartSec=900
EOF

  cat > /etc/systemd/system/nr-updater.path <<EOF
[Unit]
Description=Watch for NR Web Panel Update Requests

[Path]
PathExists=${REQUEST_FILE}
Unit=nr-updater.service

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now nr-updater.path
  touch "$UPDATER_MARKER"
  if id -u nr >/dev/null 2>&1; then
    chown nr:nr "$UPDATER_MARKER" || true
  fi
  echo "[nr-update] Web panel one-click updater enabled (nr-updater.path)."
}

rollback() {
  echo "[nr-update] Rolling back to previous server binaries..."
  if [[ -f "${BACKUP_DIR}/nr-server" ]]; then
    cp -f "${BACKUP_DIR}/nr-server" "${INSTALL_DIR}/bin/nr-server.tmp"
    mv -f "${INSTALL_DIR}/bin/nr-server.tmp" "${INSTALL_DIR}/bin/nr-server"
    if [[ -f "${BACKUP_DIR}/nr-relay" ]]; then
      cp -f "${BACKUP_DIR}/nr-relay" "${INSTALL_DIR}/bin/nr-relay.tmp"
      mv -f "${INSTALL_DIR}/bin/nr-relay.tmp" "${INSTALL_DIR}/bin/nr-relay"
    fi
    chmod +x "${INSTALL_DIR}/bin/nr-server" "${INSTALL_DIR}/bin/nr-relay"
    systemctl restart nr-server nr-relay
    echo "[nr-update] Rollback completed."
  else
    echo "[nr-update] ERROR: No backup found in ${BACKUP_DIR}"
    exit 1
  fi
}

update_from_git() {
  if ! [[ "$UPDATE_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    write_status "failed" "مقدار NR_UPDATE_REPO نامعتبر است: ${UPDATE_REPO}"
    echo "[nr-update] ERROR: invalid NR_UPDATE_REPO=${UPDATE_REPO}"
    exit 1
  fi
  if ! [[ "$UPDATE_BRANCH" =~ ^[A-Za-z0-9_./-]+$ ]] || [[ "$UPDATE_BRANCH" == *".."* ]]; then
    write_status "failed" "مقدار NR_UPDATE_BRANCH نامعتبر است: ${UPDATE_BRANCH}"
    echo "[nr-update] ERROR: invalid NR_UPDATE_BRANCH=${UPDATE_BRANCH}"
    exit 1
  fi

  export HOME="${HOME:-/root}"
  export PATH="${HOME}/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

  if ! command -v git >/dev/null 2>&1; then
    write_status "failed" "git روی سرور نصب نیست."
    exit 1
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    if [[ -f /root/.cargo/env ]]; then
      # shellcheck disable=SC1091
      source /root/.cargo/env
    fi
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    write_status "failed" "ابزار Rust/cargo روی سرور یافت نشد."
    exit 1
  fi

  local repo_url="https://github.com/${UPDATE_REPO}.git"
  local gh_token
  gh_token="$(read_env_val NR_GITHUB_TOKEN "")"
  if [[ -n "$gh_token" ]]; then
    repo_url="https://x-access-token:${gh_token}@github.com/${UPDATE_REPO}.git"
  fi

  write_status "updating" "در حال دریافت آخرین نسخه از GitHub (${UPDATE_REPO}@${UPDATE_BRANCH})..."
  if [[ ! -d "${REPO_DIR}/.git" ]]; then
    mkdir -p "$(dirname "$REPO_DIR")"
    if ! git clone --branch "$UPDATE_BRANCH" --depth 1 "$repo_url" "$REPO_DIR"; then
      write_status "failed" "دریافت مخزن از GitHub ناموفق بود."
      exit 1
    fi
  else
    git -c safe.directory="$REPO_DIR" -C "$REPO_DIR" remote set-url origin "$repo_url" || true
    if ! git -c safe.directory="$REPO_DIR" -C "$REPO_DIR" fetch --depth 1 origin "$UPDATE_BRANCH" \
      || ! git -c safe.directory="$REPO_DIR" -C "$REPO_DIR" reset --hard "origin/${UPDATE_BRANCH}"; then
      write_status "failed" "دریافت آخرین کامیت از GitHub ناموفق بود."
      exit 1
    fi
  fi

  local new_commit new_version
  new_commit="$(git -c safe.directory="$REPO_DIR" -C "$REPO_DIR" rev-parse --short=7 HEAD)"
  new_version="$(grep -m1 '^version = ' "${REPO_DIR}/Cargo.toml" | cut -d'"' -f2 || echo '0.1.0')"
  echo "[nr-update] Building ${UPDATE_REPO}@${UPDATE_BRANCH} (v${new_version}, commit ${new_commit})..."
  write_status "updating" "در حال بیلد نسخه جدید (v${new_version} • ${new_commit})..." "$new_commit" "$new_version"

  if ! NR_BUILD_COMMIT="$new_commit" cargo build --release --manifest-path "${REPO_DIR}/Cargo.toml" -p nr-server -p nr-relay -p nr-cli; then
    write_status "failed" "بیلد نسخه جدید ناموفق بود؛ نسخه قبلی بدون تغییر باقی ماند." "$new_commit" "$new_version"
    exit 1
  fi

  write_status "updating" "در حال جایگزینی فایل‌ها و راه‌اندازی مجدد سرویس..." "$new_commit" "$new_version"
  mkdir -p "$BACKUP_DIR"
  [[ -f "${INSTALL_DIR}/bin/nr-server" ]] && cp -f "${INSTALL_DIR}/bin/nr-server" "${BACKUP_DIR}/nr-server"
  [[ -f "${INSTALL_DIR}/bin/nr-relay" ]] && cp -f "${INSTALL_DIR}/bin/nr-relay" "${BACKUP_DIR}/nr-relay"

  systemctl stop nr-server nr-relay || true
  cp -f "${REPO_DIR}/target/release/nr-server" "${INSTALL_DIR}/bin/nr-server.tmp"
  cp -f "${REPO_DIR}/target/release/nr-relay" "${INSTALL_DIR}/bin/nr-relay.tmp"
  cp -f "${REPO_DIR}/target/release/nr-cli" "${INSTALL_DIR}/bin/nr-cli.tmp"
  mv -f "${INSTALL_DIR}/bin/nr-server.tmp" "${INSTALL_DIR}/bin/nr-server"
  mv -f "${INSTALL_DIR}/bin/nr-relay.tmp" "${INSTALL_DIR}/bin/nr-relay"
  mv -f "${INSTALL_DIR}/bin/nr-cli.tmp" "${INSTALL_DIR}/bin/nr-cli"
  chmod +x "${INSTALL_DIR}/bin/nr-server" "${INSTALL_DIR}/bin/nr-relay" "${INSTALL_DIR}/bin/nr-cli"
  ln -sf "${INSTALL_DIR}/bin/nr-cli" /usr/local/bin/nr-cli

  for sc in update-server.sh setup-ssl.sh uninstall-server.sh; do
    if [[ -f "${REPO_DIR}/scripts/${sc}" ]]; then
      cp -f "${REPO_DIR}/scripts/${sc}" "${INSTALL_DIR}/bin/${sc}.tmp"
      chmod +x "${INSTALL_DIR}/bin/${sc}.tmp"
      mv -f "${INSTALL_DIR}/bin/${sc}.tmp" "${INSTALL_DIR}/bin/${sc}"
    fi
  done

  systemctl start nr-server nr-relay
  if command -v ufw >/dev/null 2>&1; then
    ufw allow 21116/udp >/dev/null 2>&1 || true
  fi
  sleep 2
  local ok=0
  for _ in 1 2 3 4 5; do
    if curl -fsS "$HEALTH_URL" 2>/dev/null | grep -q '"service":"nr-server"'; then
      ok=1
      break
    fi
    sleep 1
  done

  if [[ "$ok" -eq 1 ]]; then
    printf '%s\n' "$new_commit" > "$COMMIT_FILE"
    if id -u nr >/dev/null 2>&1; then
      chown nr:nr "$COMMIT_FILE" || true
    fi
    if [[ ! -f "$UPDATER_MARKER" || ! -f /etc/systemd/system/nr-updater.path ]]; then
      install_updater || true
    fi
    write_status "succeeded" "آپدیت با موفقیت انجام شد! نسخه فعلی: v${new_version} (${new_commit})" "$new_commit" "$new_version"
    echo "[nr-update] Server updated to v${new_version} (${new_commit}) and passed health check!"
  else
    echo "[nr-update] Health check failed! Triggering automatic rollback..."
    rollback
    write_status "failed" "بررسی سلامت نسخه جدید ناموفق بود و به نسخه قبلی بازگردانده شد (rollback)." "$new_commit" "$new_version"
    exit 1
  fi
}

case "${1:-}" in
  --rollback)
    rollback
    exit 0
    ;;
  --install-updater)
    install_updater
    exit 0
    ;;
  --from-request)
    if [[ -f "$REQUEST_FILE" ]]; then
      rm -f "$REQUEST_FILE"
    else
      exit 0
    fi
    update_from_git
    exit 0
    ;;
  --from-git)
    update_from_git
    exit 0
    ;;
esac

BUNDLE="${1:-}"
EXPECTED_SHA="${2:-}"
if [[ -z "$BUNDLE" || ! -f "$BUNDLE" ]]; then
  echo "Usage: sudo $0 <bundle.tar.gz> [expected_sha256] | --from-git | --install-updater | --rollback"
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
