#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! NR Desktop Client launcher (supports both User Mode and Admin Mode).
//!
//! Serves a rich RTL Persian desktop UI on a loopback port and launches it
//! in a standalone browser app window (Edge/Chrome `--app`) when available.
//! All server API calls are proxied locally via `curl` so HTTPS, self-signed
//! LAN certificates (when explicitly opted in), anonymous 12-digit ID claiming,
//! live screen sharing, and remote input control work seamlessly without
//! browser CORS/TLS blocking.

mod desktop;
mod p2p;
mod tray;
mod ui;

use nr_core::http::{read_request, HttpResponse};
use nr_crypto::rand::random_uuid_v4;
use nr_proto::json::{self, Json};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const DEFAULT_SERVER_URL: &str = match option_env!("NR_DEFAULT_SERVER_URL") {
    Some(v) => v,
    None => "https://192.168.0.1:4444",
};

#[derive(Clone)]
struct ActiveShare {
    session_id: String,
    token: String,
    stop: Arc<AtomicBool>,
    p2p: Option<Arc<p2p::P2pSession>>,
}

#[derive(Clone)]
struct ActiveViewer {
    session_id: String,
    stop: Arc<AtomicBool>,
    p2p: Arc<p2p::P2pSession>,
}

#[derive(Clone)]
struct ClientState {
    config_path: PathBuf,
    cfg: Json,
    presence: String,
    last_error: String,
    pending_sessions: Vec<Json>,
    active_share: Option<ActiveShare>,
    active_viewer: Option<ActiveViewer>,
    share_status: String,
    auth_token: Option<String>,
    auth_public_id: Option<String>,
    auth_email: Option<String>,
    auth_role: Option<String>,
    one_time_password: String,
    clear_perm_pending: bool,
}

impl ClientState {
    fn permanent_password(&self) -> String {
        self.cfg
            .get_str("permanent_password")
            .map(|s| s.trim())
            .filter(|s| s.len() >= 4)
            .unwrap_or("")
            .to_owned()
    }

    fn one_time_password_hash(&self) -> String {
        nr_crypto::sha256::sha256_hex(self.one_time_password.as_bytes())
    }

    fn permanent_password_hash(&self) -> String {
        let p = self.permanent_password();
        if p.is_empty() {
            String::new()
        } else {
            nr_crypto::sha256::sha256_hex(p.as_bytes())
        }
    }

    fn record_recent(&mut self, pid: &str, protocol: &str) {
        if pid.len() != 12 {
            return;
        }
        let now = nr_core::now_unix_secs();
        let mut items: Vec<Json> = self
            .cfg
            .get("recent_sessions")
            .and_then(Json::as_array)
            .map(|a| a.to_vec())
            .unwrap_or_default();
        let existing_label = items
            .iter()
            .find(|x| x.get_str("public_id") == Some(pid))
            .and_then(|x| x.get_str("label"))
            .unwrap_or("")
            .to_owned();
        items.retain(|x| x.get_str("public_id") != Some(pid));
        let mut rec = Json::obj();
        rec.set("public_id", Json::from(pid));
        rec.set("label", Json::from(existing_label));
        rec.set("protocol", Json::from(protocol));
        rec.set("last_connected_at", Json::from(now));
        items.insert(0, rec);
        items.truncate(20);
        self.cfg.set("recent_sessions", Json::Array(items));
        self.save();
    }

    fn save(&self) {
        let content = self.cfg.to_pretty_string();
        let tmp = self.config_path.with_extension("json.tmp");
        if fs::write(&tmp, &content).is_ok() {
            let _ = fs::remove_file(&self.config_path);
            let _ = fs::rename(&tmp, &self.config_path);
        } else {
            // Direct overwrite fallback when directory restricts new .tmp files (e.g. shared Program Files config.json)
            let _ = fs::write(&self.config_path, &content);
        }
    }

    fn mode(&self) -> String {
        self.cfg.get_str("mode").unwrap_or("user").to_owned()
    }

    fn server_url(&self) -> String {
        self.cfg
            .get_str("server_url")
            .unwrap_or(DEFAULT_SERVER_URL)
            .trim_end_matches('/')
            .to_owned()
    }

    fn allow_insecure_tls(&self) -> bool {
        self.cfg.get_bool("allow_insecure_tls").unwrap_or(false)
    }

    fn device_uid(&self) -> String {
        self.cfg.get_str("device_uid").unwrap_or("").to_owned()
    }

    fn device_token(&self) -> String {
        self.cfg.get_str("device_token").unwrap_or("").to_owned()
    }

    fn public_id(&self) -> String {
        self.cfg.get_str("public_id").unwrap_or("").to_owned()
    }
}

fn gen_one_time_password() -> String {
    const ALPHA: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let raw = nr_crypto::rand::random_bytes(6).unwrap_or_else(|_| vec![1, 5, 9, 13, 17, 21]);
    raw.iter()
        .map(|b| ALPHA[(*b as usize) % ALPHA.len()] as char)
        .collect()
}

fn default_mode_from_exe() -> &'static str {
    let name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    if name.contains("admin") {
        "admin"
    } else {
        "user"
    }
}

fn config_path() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let candidate = exe_dir.join("config.json");
    // Prefer shared config.json next to exe if writable (covers both portable mode and installed Program Files config.json with Users:M)
    if candidate.exists() {
        if fs::OpenOptions::new().write(true).open(&candidate).is_ok() {
            return candidate;
        }
    }
    let probe = exe_dir.join(".nr_write_probe");
    if fs::write(&probe, b"").is_ok() {
        let _ = fs::remove_file(&probe);
        return candidate;
    }
    #[cfg(windows)]
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(local).join("NR");
        let _ = fs::create_dir_all(&dir);
        return dir.join("config.json");
    }
    candidate
}

fn load_or_init_config(path: &PathBuf) -> Json {
    let mut cfg = fs::read_to_string(path)
        .ok()
        .and_then(|raw| json::parse(raw.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_else(Json::obj);
    let mut changed = false;

    if cfg.get_str("mode").unwrap_or("").is_empty() {
        cfg.set("mode", Json::from(default_mode_from_exe()));
        changed = true;
    }
    if cfg.get_str("server_url").unwrap_or("").is_empty() {
        cfg.set("server_url", Json::from(DEFAULT_SERVER_URL));
        changed = true;
    }
    if cfg.get_str("device_uid").unwrap_or("").is_empty() {
        cfg.set("device_uid", Json::from(random_uuid_v4()));
        changed = true;
    }
    cfg.set("current_version", Json::from(env!("CARGO_PKG_VERSION")));
    if cfg.get("unattended_enabled").is_none() {
        cfg.set("unattended_enabled", Json::from(false));
        changed = true;
    }
    if cfg.get("auto_update").is_none() {
        cfg.set("auto_update", Json::from(true));
        changed = true;
    }
    if cfg.get("allow_insecure_tls").is_none() {
        cfg.set("allow_insecure_tls", Json::from(false));
        changed = true;
    }

    if changed {
        let _ = fs::write(path, cfg.to_pretty_string());
    }
    cfg
}

fn normalize_server_url(raw: &str) -> String {
    let t = raw.trim().trim_end_matches('/');
    if t.is_empty() {
        return DEFAULT_SERVER_URL.to_owned();
    }
    let (scheme, rest) = if let Some(r) = t.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = t.strip_prefix("https://") {
        ("https", r)
    } else {
        ("https", t)
    };
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, String::new()),
    };
    let has_port = if host_port.starts_with('[') {
        host_port.contains("]:")
    } else {
        host_port.contains(':')
    };
    if has_port {
        format!("{scheme}://{host_port}{path}")
    } else {
        format!("{scheme}://{host_port}:4444{path}")
    }
}

fn apply_no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

fn quick_frame_hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 14695981039346656037u64 ^ (bytes.len() as u64);
    let step = (bytes.len() / 256).max(1);
    let mut idx = 0;
    while idx < bytes.len() {
        h ^= bytes[idx] as u64;
        h = h.wrapping_mul(1099511628211);
        idx += step;
    }
    h
}

fn curl_request_bytes(
    method: &str,
    url: &str,
    bearer_token: Option<&str>,
    content_type: &str,
    body: Option<&[u8]>,
    allow_insecure_tls: bool,
    timeout_secs: u32,
) -> Result<(u16, Vec<u8>), String> {
    let timeout_str = timeout_secs.to_string();
    let mut cmd = Command::new("curl");
    apply_no_window(&mut cmd);
    cmd.args(["-sS", "-L", "--max-time", &timeout_str]);
    if allow_insecure_tls {
        cmd.arg("-k");
    }
    cmd.args(["-X", method, "-H", "Accept: */*"]);
    if let Some(tok) = bearer_token {
        let t = tok.trim();
        if !t.is_empty() {
            cmd.args(["-H", &format!("Authorization: Bearer {t}")]);
        }
    }
    if body.is_some() {
        cmd.args([
            "-H",
            &format!("Content-Type: {content_type}"),
            "--data-binary",
            "@-",
        ]);
        cmd.stdin(Stdio::piped());
    }
    cmd.args(["-w", "\n%{http_code}", url]);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("اجرای curl ناموفق بود: {e}"))?;
    if let Some(payload) = body {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload);
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("خطا در انتظار پاسخ سرور: {e}"))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if err.contains("SEC_E_WRONG_PRINCIPAL")
            || err.contains("certificate")
            || err.contains("SSL")
            || output.status.code() == Some(60)
        {
            return Err("خطای گواهی TLS (نام گواهی با IP/آدرس مطابقت ندارد). از دامنه اصلی استفاده کنید یا گزینه «اجازه گواهی TLS محلی / خودامضا» را فعال کنید.".to_owned());
        }
        return Err(if err.is_empty() {
            "اتصال به سرور ناموفق بود.".to_owned()
        } else {
            format!("اتصال به سرور ناموفق بود: {err}")
        });
    }

    let raw = output.stdout;
    let split_pos = raw.iter().rposition(|&b| b == b'\n');
    let (resp_body, code_bytes) = match split_pos {
        Some(pos) => (&raw[..pos], &raw[pos + 1..]),
        None => (&raw[..0], &raw[..]),
    };
    let code_str = String::from_utf8_lossy(code_bytes).trim().to_owned();
    let status: u16 = code_str
        .parse()
        .map_err(|_| "پاسخ HTTP نامعتبر از سرور دریافت شد.".to_owned())?;
    Ok((status, resp_body.to_vec()))
}

fn curl_request(
    method: &str,
    url: &str,
    bearer_token: Option<&str>,
    body: Option<&str>,
    allow_insecure_tls: bool,
) -> Result<(u16, Vec<u8>), String> {
    curl_request_bytes(
        method,
        url,
        bearer_token,
        "application/json",
        body.map(|s| s.as_bytes()),
        allow_insecure_tls,
        12,
    )
}

fn curl_get_with_headers(
    url: &str,
    allow_insecure_tls: bool,
) -> Result<(u16, BTreeMap<String, String>, Vec<u8>), String> {
    let mut cmd = Command::new("curl");
    apply_no_window(&mut cmd);
    cmd.args(["-sS", "-i", "--max-time", "10"]);
    if allow_insecure_tls {
        cmd.arg("-k");
    }
    cmd.arg(url);
    let output = cmd.output().map_err(|e| format!("اجرای curl ناموفق بود: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    let raw = output.stdout;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "invalid http response".to_owned())?;
    let header_str = String::from_utf8_lossy(&raw[..sep]);
    let body = raw[sep + 4..].to_vec();
    let mut lines = header_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok((status, headers, body))
}

fn hostname_str() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Windows-PC".to_owned())
}

fn claim_device_id(state: &Arc<Mutex<ClientState>>) -> Result<Json, String> {
    let (server_url, insecure, device_uid, device_token, otp_hash, perm_hash) = {
        let st = state.lock().unwrap();
        (
            st.server_url(),
            st.allow_insecure_tls(),
            st.device_uid(),
            st.device_token(),
            st.one_time_password_hash(),
            st.permanent_password_hash(),
        )
    };
    let mut payload = Json::obj();
    payload.set("device_uid", Json::from(device_uid));
    if !device_token.is_empty() {
        payload.set("device_token", Json::from(device_token));
    }
    payload.set("hostname", Json::from(hostname_str()));
    payload.set("os_name", Json::from(if cfg!(windows) { "Windows" } else { "Linux" }));
    payload.set("client_version", Json::from(env!("CARGO_PKG_VERSION")));
    payload.set("one_time_password_hash", Json::from(otp_hash));
    if !perm_hash.is_empty() {
        payload.set("permanent_password_hash", Json::from(perm_hash));
    }
    let lan_ip = detect_lan_ip(&server_url);
    if !lan_ip.is_empty() {
        payload.set("lan_ip", Json::from(lan_ip));
    }

    let url = format!("{server_url}/api/v1/devices/claim-id");
    let res = curl_request("POST", &url, None, Some(&payload.to_json_string()), insecure);

    match res {
        Ok((st_code, body)) => {
            let parsed = json::parse(&String::from_utf8_lossy(&body))
                .map_err(|_| format!("پاسخ نامعتبر از سرور (HTTP {st_code})"))?;
            if st_code == 200 || st_code == 201 {
                let mut st = state.lock().unwrap();
                if let Some(pid) = parsed.get_str("public_id") {
                    st.cfg.set("public_id", Json::from(pid));
                }
                if let Some(tok) = parsed.get_str("device_token") {
                    if !tok.is_empty() {
                        st.cfg.set("device_token", Json::from(tok));
                    }
                }
                st.presence = "live".to_owned();
                st.last_error.clear();
                st.save();
                Ok(parsed)
            } else {
                let msg = parsed
                    .get("error")
                    .and_then(|e| e.get_str("message"))
                    .unwrap_or("دریافت شناسه ۱۲ رقمی ناموفق بود.")
                    .to_owned();
                let mut st = state.lock().unwrap();
                st.presence = "offline".to_owned();
                st.last_error = msg.clone();
                Err(msg)
            }
        }
        Err(e) => {
            let mut st = state.lock().unwrap();
            st.presence = "offline".to_owned();
            st.last_error = e.clone();
            Err(e)
        }
    }
}

fn detect_lan_ip(server_url: &str) -> String {
    let host = server_url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim();
    if host.is_empty() || host == "127.0.0.1" || host == "localhost" {
        return String::new();
    }
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect((host, 80)).is_ok() {
            if let Ok(local) = sock.local_addr() {
                let ip = local.ip().to_string();
                if !ip.starts_with("127.") && ip != "0.0.0.0" && ip != "::1" {
                    return ip;
                }
            }
        }
    }
    String::new()
}

fn send_heartbeat(state: &Arc<Mutex<ClientState>>) {
    let (server_url, insecure, device_uid, device_token, auth_token, otp_hash, perm_hash, clear_perm) = {
        let mut st = state.lock().unwrap();
        let cp = st.clear_perm_pending;
        st.clear_perm_pending = false;
        (
            st.server_url(),
            st.allow_insecure_tls(),
            st.device_uid(),
            st.device_token(),
            st.auth_token.clone(),
            st.one_time_password_hash(),
            st.permanent_password_hash(),
            cp,
        )
    };
    let lan_ip = detect_lan_ip(&server_url);

    // If logged in as a user/admin account, send authenticated user-heartbeat so the logged-in
    // account's 12-digit ID stays ONLINE (Live) and receives incoming remote connections!
    if let Some(tok) = auth_token {
        let mut payload = Json::obj();
        payload.set("device_uid", Json::from(device_uid));
        payload.set("hostname", Json::from(hostname_str()));
        payload.set("one_time_password_hash", Json::from(otp_hash));
        if clear_perm {
            payload.set("clear_permanent_password", Json::from(true));
        } else if !perm_hash.is_empty() {
            payload.set("permanent_password_hash", Json::from(perm_hash));
        }
        if !lan_ip.is_empty() {
            payload.set("lan_ip", Json::from(lan_ip));
        }
        let url = format!("{server_url}/api/v1/devices/user-heartbeat");
        match curl_request("POST", &url, Some(&tok), Some(&payload.to_json_string()), insecure) {
            Ok((200, body)) => {
                let parsed = json::parse(&String::from_utf8_lossy(&body)).ok();
                let pending = parsed
                    .as_ref()
                    .and_then(|j| j.get("pending_sessions").and_then(Json::as_array).map(|a| a.to_vec()))
                    .unwrap_or_default();
                let pub_id = parsed
                    .as_ref()
                    .and_then(|j| j.get_str("public_id"))
                    .map(|s| s.to_owned())
                    .filter(|s| !s.is_empty());
                let auto_start = {
                    let mut st = state.lock().unwrap();
                    st.presence = "live".to_owned();
                    st.last_error.clear();
                    if let Some(p) = pub_id {
                        st.auth_public_id = Some(p);
                    }
                    let auto_opt = pending
                        .iter()
                        .find(|p| p.get_bool("auto_accepted").unwrap_or(false))
                        .cloned();
                    st.pending_sessions = pending
                        .into_iter()
                        .filter(|p| !p.get_bool("auto_accepted").unwrap_or(false))
                        .collect();
                    let already = st.active_share.is_some();
                    if already { None } else { auto_opt }
                };
                if let Some(p) = auto_start {
                    let sid = p.get_str("session_id").unwrap_or("").to_owned();
                    let tok = p.get_str("supportee_token").unwrap_or("").to_owned();
                    let q = p.get_str("quality").unwrap_or("balanced").to_owned();
                    let pr = p.get_str("protocol").unwrap_or("video_stream").to_owned();
                    if !sid.is_empty() && !tok.is_empty() {
                        start_host_share(Arc::clone(state), sid, tok, q, pr);
                    }
                }
            }
            Ok((401, _)) => {
                // Never log out on 15m access token expiry! Try refresh_token rotation first.
                if let Some(new_tok) = try_refresh_client_tokens(state, &tok) {
                    let mut st = state.lock().unwrap();
                    st.auth_token = Some(new_tok);
                }
            }
            Ok(_) => {}
            Err(e) => {
                let mut st = state.lock().unwrap();
                st.presence = "offline".to_owned();
                st.last_error = e;
            }
        }
        return;
    }

    if device_token.is_empty() {
        let _ = claim_device_id(state);
        return;
    }
    let mut payload = Json::obj();
    payload.set("device_uid", Json::from(device_uid));
    payload.set("device_token", Json::from(device_token));
    payload.set("one_time_password_hash", Json::from(otp_hash));
    if clear_perm {
        payload.set("clear_permanent_password", Json::from(true));
    } else if !perm_hash.is_empty() {
        payload.set("permanent_password_hash", Json::from(perm_hash));
    }
    if !lan_ip.is_empty() {
        payload.set("lan_ip", Json::from(lan_ip));
    }
    let url = format!("{server_url}/api/v1/devices/guest-heartbeat");
    match curl_request("POST", &url, None, Some(&payload.to_json_string()), insecure) {
        Ok((200, body)) => {
            let pending = json::parse(&String::from_utf8_lossy(&body))
                .ok()
                .and_then(|j| j.get("pending_sessions").and_then(Json::as_array).map(|a| a.to_vec()))
                .unwrap_or_default();
            let auto_start = {
                let mut st = state.lock().unwrap();
                st.presence = "live".to_owned();
                st.last_error.clear();
                let auto_opt = pending
                    .iter()
                    .find(|p| p.get_bool("auto_accepted").unwrap_or(false))
                    .cloned();
                st.pending_sessions = pending
                    .into_iter()
                    .filter(|p| !p.get_bool("auto_accepted").unwrap_or(false))
                    .collect();
                if st.active_share.is_some() { None } else { auto_opt }
            };
            if let Some(p) = auto_start {
                let sid = p.get_str("session_id").unwrap_or("").to_owned();
                let tok = p.get_str("supportee_token").unwrap_or("").to_owned();
                let q = p.get_str("quality").unwrap_or("balanced").to_owned();
                let pr = p.get_str("protocol").unwrap_or("video_stream").to_owned();
                if !sid.is_empty() && !tok.is_empty() {
                    start_host_share(Arc::clone(state), sid, tok, q, pr);
                }
            }
        }
        Ok((404, _)) => {
            let _ = claim_device_id(state);
        }
        Ok(_) => {}
        Err(e) => {
            let mut st = state.lock().unwrap();
            st.presence = "offline".to_owned();
            st.last_error = e;
        }
    }
}

fn start_host_share(
    state: Arc<Mutex<ClientState>>,
    session_id: String,
    supportee_token: String,
    initial_quality: String,
    initial_protocol: String,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let quality = Arc::new(Mutex::new(if initial_quality.is_empty() {
        "balanced".to_owned()
    } else {
        initial_quality
    }));
    let protocol = Arc::new(Mutex::new(if initial_protocol == "vnc_frame" {
        "vnc_frame".to_owned()
    } else {
        "video_stream".to_owned()
    }));
    let (server_url, insecure) = {
        let st = state.lock().unwrap();
        (st.server_url(), st.allow_insecure_tls())
    };
    let lan_ip = detect_lan_ip(&server_url);
    let p2p_opt = p2p::P2pSession::start(
        server_url,
        insecure,
        session_id.clone(),
        supportee_token.clone(),
        false,
        lan_ip,
        Arc::clone(&stop),
    )
    .ok();

    {
        let mut st = state.lock().unwrap();
        if let Some(prev) = st.active_share.take() {
            prev.stop.store(true, Ordering::Relaxed);
        }
        st.active_share = Some(ActiveShare {
            session_id: session_id.clone(),
            token: supportee_token.clone(),
            stop: Arc::clone(&stop),
            p2p: p2p_opt.clone(),
        });
        st.share_status = "در حال اشتراک صفحه (مذاکره P2P...)".to_owned();
        st.pending_sessions
            .retain(|p| p.get_str("session_id") != Some(&session_id));
    }

    // Input polling + live quality/protocol sync + Win32 virtual-desktop input injection thread
    let in_state = Arc::clone(&state);
    let in_sid = session_id.clone();
    let in_tok = supportee_token.clone();
    let in_stop = Arc::clone(&stop);
    let in_quality = Arc::clone(&quality);
    let in_protocol = Arc::clone(&protocol);
    let in_p2p = p2p_opt.clone();
    thread::spawn(move || {
        let mut last_poll = std::time::Instant::now() - Duration::from_secs(10);
        while !in_stop.load(Ordering::Relaxed) {
            // Drain direct P2P input & control (quality/protocol) immediately (<5ms latency!)
            if let Some(ref p) = in_p2p {
                for ev in p.pop_input_events() {
                    desktop::inject_input_event(&ev);
                }
                for ctrl in p.pop_control_events() {
                    match ctrl.get_str("type").unwrap_or("") {
                        "quality" => {
                            if let Some(q) = ctrl.get_str("value") {
                                if matches!(q, "speed_priority" | "balanced" | "quality_priority") {
                                    *in_quality.lock().unwrap() = q.to_owned();
                                }
                            }
                        }
                        "protocol" => {
                            if let Some(pr) = ctrl.get_str("value") {
                                if matches!(pr, "video_stream" | "vnc_frame" | "rdp") {
                                    *in_protocol.lock().unwrap() = pr.to_owned();
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            let direct = in_p2p
                .as_ref()
                .map(|p| p.is_direct_connected())
                .unwrap_or(false);
            let poll_interval = if direct {
                Duration::from_millis(300)
            } else {
                Duration::from_millis(45)
            };
            if last_poll.elapsed() >= poll_interval {
                last_poll = std::time::Instant::now();
                let (server_url, insecure) = {
                    let st = in_state.lock().unwrap();
                    (st.server_url(), st.allow_insecure_tls())
                };
                let url = format!("{server_url}/api/v1/sessions/input?session_id={in_sid}&token={in_tok}");
                match curl_request("GET", &url, None, None, insecure) {
                    Ok((200, body)) => {
                        if let Ok(j) = json::parse(&String::from_utf8_lossy(&body)) {
                            let s = j.get_str("state").unwrap_or("active");
                            if s != "active" {
                                in_stop.store(true, Ordering::Relaxed);
                                break;
                            }
                            if let Some(q) = j.get_str("quality") {
                                if matches!(q, "speed_priority" | "balanced" | "quality_priority") {
                                    let mut ql = in_quality.lock().unwrap();
                                    if *ql != q {
                                        *ql = q.to_owned();
                                    }
                                }
                            }
                            if let Some(p) = j.get_str("protocol") {
                                if matches!(p, "video_stream" | "vnc_frame" | "rdp") {
                                    let mut pl = in_protocol.lock().unwrap();
                                    if *pl != p {
                                        *pl = p.to_owned();
                                    }
                                }
                            }
                            if let Some(events) = j.get("events").and_then(Json::as_array) {
                                for ev in events {
                                    desktop::inject_input_event(ev);
                                }
                            }
                        }
                    }
                    Ok((404, _)) | Ok((403, _)) => {
                        in_stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    _ => {}
                }
            }
            thread::sleep(Duration::from_millis(12));
        }
    });

    // Screen capture (DPI-aware full virtual desktop, GDI+ JPEG quality) + P2P-first / relay-fallback upload
    let tx_p2p = p2p_opt;
    thread::spawn(move || {
        let mut last_hash: u64 = 0;
        let mut last_quality = String::new();
        let mut last_protocol = String::new();
        let mut last_relay_keepalive = std::time::Instant::now() - Duration::from_secs(10);
        while !stop.load(Ordering::Relaxed) {
            let (server_url, insecure) = {
                let st = state.lock().unwrap();
                (st.server_url(), st.allow_insecure_tls())
            };
            let q = quality.lock().unwrap().clone();
            let p = protocol.lock().unwrap().clone();
            if p == "rdp" {
                let rdp_msg = tx_p2p
                    .as_ref()
                    .map(|ps| ps.rdp_status.lock().unwrap().clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "حالت RDP فعال است (منتظر اتصال تونل رمزنگاری‌شده)".to_owned());
                let mut st = state.lock().unwrap();
                st.share_status = rdp_msg;
                drop(st);
                thread::sleep(Duration::from_millis(400));
                continue;
            }
            let prof = desktop::profile_for(&q, &p);
            match desktop::capture_screen_jpeg(prof.max_width, prof.jpeg_quality) {
                Ok((w, h, jpeg)) => {
                    let hval = quick_frame_hash(&jpeg);
                    if hval == last_hash && q == last_quality && p == last_protocol {
                        thread::sleep(Duration::from_millis(prof.capture_delay_ms));
                        continue;
                    }
                    let kb = jpeg.len() / 1024;
                    let p2p_direct = tx_p2p
                        .as_ref()
                        .map(|ps| ps.is_direct_connected())
                        .unwrap_or(false);
                    if p2p_direct {
                        if let Some(ref ps) = tx_p2p {
                            if ps.send_frame_jpeg(w, h, &jpeg) {
                                last_hash = hval;
                                last_quality = q.clone();
                                last_protocol = p.clone();
                                let mode_lbl = if ps.mode_string() == "direct_lan" {
                                    "P2P مستقیم LAN"
                                } else {
                                    "P2P مستقیم NAT"
                                };
                                let rtt = ps.rtt_ms();
                                let mut st = state.lock().unwrap();
                                st.share_status = format!("{mode_lbl} ({rtt}ms) • {w}×{h} • {kb} KB • {q}");
                                drop(st);
                                // Also refresh server copy rarely so initial viewer render never sees blank screen
                                if last_relay_keepalive.elapsed() >= Duration::from_secs(5) {
                                    last_relay_keepalive = std::time::Instant::now();
                                    let url = format!(
                                        "{server_url}/api/v1/sessions/frame?session_id={session_id}&token={supportee_token}&w={w}&h={h}"
                                    );
                                    let _ = curl_request_bytes("POST", &url, None, "image/jpeg", Some(&jpeg), insecure, 5);
                                }
                                thread::sleep(Duration::from_millis(prof.capture_delay_ms.min(35)));
                                continue;
                            }
                        }
                    }
                    let url = format!(
                        "{server_url}/api/v1/sessions/frame?session_id={session_id}&token={supportee_token}&w={w}&h={h}"
                    );
                    match curl_request_bytes("POST", &url, None, "image/jpeg", Some(&jpeg), insecure, 8) {
                        Ok((204, _)) | Ok((200, _)) => {
                            last_hash = hval;
                            last_quality = q.clone();
                            last_protocol = p.clone();
                            let p_lbl = if p == "video_stream" { "رله امن (استریم)" } else { "رله امن (VNC)" };
                            let mut st = state.lock().unwrap();
                            st.share_status = format!("{p_lbl} • {w}×{h} • {kb} KB • {q}");
                        }
                        Ok((404, _)) | Ok((409, _)) | Ok((403, _)) => {
                            stop.store(true, Ordering::Relaxed);
                            break;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            let mut st = state.lock().unwrap();
                            st.share_status = format!("خطا در ارسال فریم: {e}");
                        }
                    }
                }
                Err(e) => {
                    let mut st = state.lock().unwrap();
                    st.share_status = format!("خطا در تصویربرداری صفحه: {e}");
                }
            }
            thread::sleep(Duration::from_millis(prof.capture_delay_ms));
        }
        let mut st = state.lock().unwrap();
        if st
            .active_share
            .as_ref()
            .map(|a| a.session_id == session_id)
            .unwrap_or(false)
        {
            st.active_share = None;
            st.share_status.clear();
        }
    });
}

fn stop_host_share(state: &Arc<Mutex<ClientState>>) {
    let info = {
        let mut st = state.lock().unwrap();
        st.share_status.clear();
        st.active_share.take().map(|a| {
            a.stop.store(true, Ordering::Relaxed);
            (st.server_url(), st.allow_insecure_tls(), a.session_id, a.token)
        })
    };
    if let Some((server_url, insecure, sid, tok)) = info {
        let mut body = Json::obj();
        body.set("session_id", Json::from(sid));
        body.set("token", Json::from(tok));
        let url = format!("{server_url}/api/v1/sessions/end");
        let _ = curl_request("POST", &url, None, Some(&body.to_json_string()), insecure);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Service Control Manager (SCM), Tray companion, & elevated install/uninstall modes
    if args.iter().any(|a| a == "--tray") {
        tray::run_tray_loop();
        return;
    }
    if args.iter().any(|a| a == "--run-service") {
        if let Err(e) = nr_core::win_service::run_as_windows_service(client_service_worker) {
            eprintln!("[nr-client] SCM error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--install-self") {
        if let Err(e) = perform_self_install() {
            eprintln!("[nr-client] install failed: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.iter().any(|a| a == "--uninstall-self") {
        if let Err(e) = perform_self_uninstall() {
            eprintln!("[nr-client] uninstall failed: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Some(pos) = args.iter().position(|a| a == "--control-service") {
        let action = args.get(pos + 1).map(|s| s.as_str()).unwrap_or("restart");
        if let Err(e) = nr_core::win_service::control_service(action) {
            eprintln!("[nr-client] service {action} failed: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Some(pos) = args.iter().position(|a| a == "--host-session") {
        // Headless unattended host runner spawned by NRRemoteService inside active console/Winlogon session
        let sid = args.get(pos + 1).cloned().unwrap_or_default();
        let tok = args.get(pos + 2).cloned().unwrap_or_default();
        let quality = args.get(pos + 3).cloned().unwrap_or_else(|| "balanced".to_owned());
        let protocol = args.get(pos + 4).cloned().unwrap_or_else(|| "video_stream".to_owned());
        if !sid.is_empty() && !tok.is_empty() {
            desktop::init_dpi_awareness();
            let cfg_path = config_path();
            let cfg = load_or_init_config(&cfg_path);
            let st = Arc::new(Mutex::new(ClientState {
                config_path: cfg_path,
                cfg,
                presence: "live".to_owned(),
                last_error: String::new(),
                pending_sessions: Vec::new(),
                active_share: None,
                active_viewer: None,
                share_status: String::new(),
                auth_token: None,
                auth_public_id: None,
                auth_email: None,
                auth_role: None,
                one_time_password: gen_one_time_password(),
                clear_perm_pending: false,
            }));
            start_host_share(Arc::clone(&st), sid.clone(), tok, quality, protocol);
            loop {
                thread::sleep(Duration::from_millis(500));
                let active = st
                    .lock()
                    .unwrap()
                    .active_share
                    .as_ref()
                    .map(|a| a.session_id == sid)
                    .unwrap_or(false);
                if !active {
                    break;
                }
            }
        }
        return;
    }

    desktop::init_dpi_awareness();
    let cfg_path = config_path();
    let mut cfg = load_or_init_config(&cfg_path);
    let mut no_open = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                println!("nr-client {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--mode" if i + 1 < args.len() => {
                cfg.set("mode", Json::from(args[i + 1].as_str()));
                i += 1;
            }
            "--server-url" if i + 1 < args.len() => {
                cfg.set("server_url", Json::from(normalize_server_url(&args[i + 1])));
                i += 1;
            }
            "--allow-insecure-tls" => {
                cfg.set("allow_insecure_tls", Json::from(true));
            }
            "--no-open" => no_open = true,
            _ => {}
        }
        i += 1;
    }

    // Single-instance check for GUI mode so duplicate hidden processes never fight over OTP!
    let mode_now = cfg.get_str("mode").unwrap_or("user").to_owned();
    let ui_url_file = std::env::temp_dir().join(format!("nr-client-ui-{mode_now}.url"));
    if !no_open {
        if let Ok(existing_url) = fs::read_to_string(&ui_url_file) {
            let u = existing_url.trim().to_owned();
            if u.starts_with("http://127.0.0.1:") {
                let probe = format!("{u}local/status");
                if let Ok((200, _)) = curl_request_bytes("GET", &probe, None, "application/json", None, false, 1) {
                    open_app_window(&u);
                    return;
                }
            }
        }
    }

    // Reuse persisted one_time_password if present (prevents OTP drift across relaunches/UI reloads)
    let init_otp = cfg
        .get_str("one_time_password")
        .map(|s| s.trim())
        .filter(|s| s.len() >= 4)
        .map(|s| s.to_owned())
        .unwrap_or_else(|| {
            let p = gen_one_time_password();
            cfg.set("one_time_password", Json::from(p.as_str()));
            p
        });

    // Restore persisted login session from config.json (survives Windows logoff/reboot until explicit Logout!)
    let init_auth_token = cfg
        .get_str("auth_access_token")
        .filter(|s| !s.is_empty())
        .map(|s| s.to_owned());
    let init_auth_pid = cfg
        .get_str("auth_public_id")
        .filter(|s| !s.is_empty())
        .map(|s| s.to_owned());
    let init_auth_email = cfg
        .get_str("auth_email")
        .filter(|s| !s.is_empty())
        .map(|s| s.to_owned());
    let init_auth_role = cfg
        .get_str("auth_role")
        .filter(|s| !s.is_empty())
        .map(|s| s.to_owned());

    let state = Arc::new(Mutex::new(ClientState {
        config_path: cfg_path,
        cfg,
        presence: "connecting".to_owned(),
        last_error: String::new(),
        pending_sessions: Vec::new(),
        active_share: None,
        active_viewer: None,
        share_status: String::new(),
        auth_token: init_auth_token,
        auth_public_id: init_auth_pid,
        auth_email: init_auth_email,
        auth_role: init_auth_role,
        one_time_password: init_otp,
        clear_perm_pending: false,
    }));
    state.lock().unwrap().save();

    // Claim persistent 12-digit ID immediately (no login or admin required) and poll every 3s
    let init_state = Arc::clone(&state);
    thread::spawn(move || {
        let _ = claim_device_id(&init_state);
        loop {
            thread::sleep(Duration::from_secs(3));
            send_heartbeat(&init_state);
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback UI port");
    let port = listener.local_addr().unwrap().port();
    let ui_url = format!("http://127.0.0.1:{port}/");
    if !no_open {
        let _ = fs::write(&ui_url_file, &ui_url);
    }
    {
        let st = state.lock().unwrap();
        println!(
            "[nr-client] v{} mode={} server={} ui={ui_url}",
            env!("CARGO_PKG_VERSION"),
            st.mode(),
            st.server_url()
        );
    }

    if !no_open {
        tray::ensure_tray_running();
        open_app_window(&ui_url);
    }

    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        let st = Arc::clone(&state);
        thread::spawn(move || handle_ui_conn(stream, st));
    }
}

fn status_json(state: &Arc<Mutex<ClientState>>) -> Json {
    let st = state.lock().unwrap();
    let effective_pid = st
        .auth_public_id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| st.public_id());
    let mut o = Json::obj();
    o.set("mode", Json::from(st.mode()));
    o.set("server_url", Json::from(st.server_url()));
    o.set("allow_insecure_tls", Json::from(st.allow_insecure_tls()));
    o.set("device_uid", Json::from(st.device_uid()));
    o.set("public_id", Json::from(effective_pid));
    o.set("guest_public_id", Json::from(st.public_id()));
    o.set("auth_email", Json::from(st.auth_email.clone().unwrap_or_default()));
    o.set("auth_role", Json::from(st.auth_role.clone().unwrap_or_default()));
    o.set("auth_token", Json::from(st.auth_token.clone().unwrap_or_default()));
    o.set("logged_in", Json::from(st.auth_token.is_some()));
    o.set("presence", Json::from(st.presence.clone()));
    o.set("last_error", Json::from(st.last_error.clone()));
    o.set("pending_sessions", Json::Array(st.pending_sessions.clone()));
    o.set("sharing", Json::from(st.active_share.is_some()));
    o.set("share_status", Json::from(st.share_status.clone()));
    if let Some(ref ash) = st.active_share {
        if let Some(ref ps) = ash.p2p {
            o.set("share_p2p", ps.status_json());
        }
    }
    let perm_pw = st.permanent_password();
    o.set("one_time_password", Json::from(st.one_time_password.clone()));
    o.set("permanent_password", Json::from(perm_pw.clone()));
    o.set("has_permanent_password", Json::from(!perm_pw.is_empty()));
    o.set("access_password", Json::from(st.one_time_password.clone()));
    o.set("is_permanent_password", Json::from(false));
    o.set(
        "recent_sessions",
        st.cfg
            .get("recent_sessions")
            .cloned()
            .unwrap_or_else(|| Json::Array(Vec::new())),
    );
    o.set(
        "favorites",
        st.cfg
            .get("favorites")
            .cloned()
            .unwrap_or_else(|| Json::Array(Vec::new())),
    );
    let svc = nr_core::win_service::query_service();
    let mut svc_j = Json::obj();
    svc_j.set("installed", Json::from(svc.installed));
    svc_j.set("running", Json::from(svc.running));
    svc_j.set("state", Json::from(svc.state));
    svc_j.set("bin_path", Json::from(svc.bin_path));
    o.set("service", svc_j);
    o.set("version", Json::from(env!("CARGO_PKG_VERSION")));
    o
}

fn try_refresh_tokens_file(cfg_path: &PathBuf, server_url: &str, insecure: bool, failed_access: &str) -> Option<String> {
    let mut cfg = load_or_init_config(cfg_path);
    let cur = cfg.get_str("auth_access_token").unwrap_or("").to_owned();
    if !cur.is_empty() && cur != failed_access {
        return Some(cur);
    }
    let refresh = cfg.get_str("auth_refresh_token").unwrap_or("").to_owned();
    if refresh.is_empty() {
        return None;
    }
    let mut b = Json::obj();
    b.set("refresh_token", Json::from(refresh.as_str()));
    let url = format!("{server_url}/api/v1/auth/refresh");
    if let Ok((200, resp)) = curl_request("POST", &url, None, Some(&b.to_json_string()), insecure) {
        if let Ok(j) = json::parse(&String::from_utf8_lossy(&resp)) {
            if let Some(new_acc) = j.get_str("access_token").filter(|s| !s.is_empty()) {
                cfg.set("auth_access_token", Json::from(new_acc));
                if let Some(new_ref) = j.get_str("refresh_token").filter(|s| !s.is_empty()) {
                    cfg.set("auth_refresh_token", Json::from(new_ref));
                }
                let _ = fs::write(cfg_path, cfg.to_pretty_string());
                return Some(new_acc.to_owned());
            }
        }
    }
    None
}

fn try_refresh_client_tokens(state: &Arc<Mutex<ClientState>>, failed_access: &str) -> Option<String> {
    let (cfg_path, server_url, insecure) = {
        let st = state.lock().unwrap();
        (st.config_path.clone(), st.server_url(), st.allow_insecure_tls())
    };
    let new_tok = try_refresh_tokens_file(&cfg_path, &server_url, insecure, failed_access)?;
    let disk_cfg = load_or_init_config(&cfg_path);
    let mut st = state.lock().unwrap();
    st.cfg.set("auth_access_token", Json::from(new_tok.as_str()));
    if let Some(r) = disk_cfg.get_str("auth_refresh_token").filter(|s| !s.is_empty()) {
        st.cfg.set("auth_refresh_token", Json::from(r));
    }
    st.save();
    Some(new_tok)
}

fn client_service_worker(stop: &AtomicBool) {
    use std::collections::HashSet;
    let cfg_path = config_path();
    let cur_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("nr-client.exe"));
    let mut spawned: HashSet<String> = HashSet::new();
    while !stop.load(Ordering::SeqCst) {
        let mut cfg = load_or_init_config(&cfg_path);
        let server_url = cfg
            .get_str("server_url")
            .unwrap_or(DEFAULT_SERVER_URL)
            .trim_end_matches('/')
            .to_owned();
        let insecure = cfg.get_bool("allow_insecure_tls").unwrap_or(false);
        let duid = cfg.get_str("device_uid").unwrap_or("").to_owned();
        let dtok = cfg.get_str("device_token").unwrap_or("").to_owned();
        let perm_pw = cfg.get_str("permanent_password").unwrap_or("").trim().to_owned();
        let perm_hash = if perm_pw.len() >= 4 {
            nr_crypto::sha256::sha256_hex(perm_pw.as_bytes())
        } else {
            String::new()
        };
        let auth_access = cfg.get_str("auth_access_token").unwrap_or("").to_owned();
        let auth_refresh = cfg.get_str("auth_refresh_token").unwrap_or("").to_owned();
        let mut handled_resp: Option<Vec<u8>> = None;

        if !auth_access.is_empty() || !auth_refresh.is_empty() {
            let mut body = Json::obj();
            body.set("device_uid", Json::from(duid.as_str()));
            body.set("hostname", Json::from(hostname_str()));
            if !perm_hash.is_empty() {
                body.set("permanent_password_hash", Json::from(perm_hash.as_str()));
            }
            let url = format!("{server_url}/api/v1/devices/user-heartbeat");
            match curl_request("POST", &url, Some(&auth_access), Some(&body.to_json_string()), insecure) {
                Ok((200, resp)) => handled_resp = Some(resp),
                Ok((401, _)) => {
                    if let Some(new_tok) = try_refresh_tokens_file(&cfg_path, &server_url, insecure, &auth_access) {
                        if let Ok((200, resp)) = curl_request("POST", &url, Some(&new_tok), Some(&body.to_json_string()), insecure) {
                            handled_resp = Some(resp);
                        }
                    }
                }
                _ => {}
            }
        } else if dtok.is_empty() && !duid.is_empty() {
            let mut claim = Json::obj();
            claim.set("device_uid", Json::from(duid.as_str()));
            claim.set("hostname", Json::from(hostname_str()));
            claim.set("os_name", Json::from("Windows"));
            claim.set("client_version", Json::from(env!("CARGO_PKG_VERSION")));
            if !perm_hash.is_empty() {
                claim.set("permanent_password_hash", Json::from(perm_hash.as_str()));
            }
            let url = format!("{server_url}/api/v1/devices/claim-id");
            if let Ok((st, resp)) = curl_request("POST", &url, None, Some(&claim.to_json_string()), insecure) {
                if st == 200 || st == 201 {
                    if let Ok(j) = json::parse(&String::from_utf8_lossy(&resp)) {
                        if let Some(pid) = j.get_str("public_id") {
                            cfg.set("public_id", Json::from(pid));
                        }
                        if let Some(t) = j.get_str("device_token").filter(|s| !s.is_empty()) {
                            cfg.set("device_token", Json::from(t));
                        }
                        let _ = fs::write(&cfg_path, cfg.to_pretty_string());
                    }
                }
            }
        } else if !duid.is_empty() && !dtok.is_empty() {
            let mut body = Json::obj();
            body.set("device_uid", Json::from(duid.as_str()));
            body.set("device_token", Json::from(dtok.as_str()));
            if !perm_hash.is_empty() {
                body.set("permanent_password_hash", Json::from(perm_hash.as_str()));
            }
            let url = format!("{server_url}/api/v1/devices/guest-heartbeat");
            if let Ok((200, resp)) = curl_request("POST", &url, None, Some(&body.to_json_string()), insecure) {
                handled_resp = Some(resp);
            }
        }

        if let Some(resp) = handled_resp {
            if let Ok(j) = json::parse(&String::from_utf8_lossy(&resp)) {
                if let Some(pending) = j.get("pending_sessions").and_then(Json::as_array) {
                    for p in pending {
                        if !p.get_bool("auto_accepted").unwrap_or(false) {
                            continue;
                        }
                        let sid = p.get_str("session_id").unwrap_or("");
                        let tok = p.get_str("supportee_token").unwrap_or("");
                        let q = p.get_str("quality").unwrap_or("balanced");
                        let pr = p.get_str("protocol").unwrap_or("video_stream");
                        if sid.is_empty() || tok.is_empty() || spawned.contains(sid) {
                            continue;
                        }
                        let args = format!("--host-session {sid} {tok} {q} {pr}");
                        let exe_s = cur_exe.display().to_string();
                        if nr_core::win_service::spawn_in_active_console_session(&exe_s, &args).is_ok() {
                            spawned.insert(sid.to_owned());
                            if spawned.len() > 200 {
                                spawned.clear();
                            }
                        }
                    }
                }
            }
        }
        for _ in 0..6 {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(500));
        }
    }
}

fn perform_self_install() -> Result<(), String> {
    let cur_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let cur_dir = cur_exe.parent().unwrap_or_else(|| std::path::Path::new("."));
    #[cfg(windows)]
    let install_dir = PathBuf::from(r"C:\Program Files\NR");
    #[cfg(not(windows))]
    let install_dir = PathBuf::from("/opt/nr-client");
    fs::create_dir_all(&install_dir).map_err(|e| format!("ساخت پوشه نصب ناموفق بود: {e}"))?;

    let dest_client = install_dir.join(if cfg!(windows) { "nr-client.exe" } else { "nr-client" });
    if cur_exe != dest_client {
        fs::copy(&cur_exe, &dest_client).map_err(|e| format!("کپی فایل اجرایی ناموفق بود: {e}"))?;
    }

    // Copy sibling nr-service / nr-agent if running from installer folder
    let svc_name = if cfg!(windows) { "nr-service.exe" } else { "nr-service" };
    let agent_name = if cfg!(windows) { "nr-agent.exe" } else { "nr-agent" };
    let src_svc = cur_dir.join(svc_name);
    let dest_svc = install_dir.join(svc_name);
    if src_svc.exists() && src_svc != dest_svc {
        let _ = fs::copy(&src_svc, &dest_svc);
    }
    let src_agent = cur_dir.join(agent_name);
    let dest_agent = install_dir.join(agent_name);
    if src_agent.exists() && src_agent != dest_agent {
        let _ = fs::copy(&src_agent, &dest_agent);
    }

    // Preserve portable config.json into installed folder & allow standard users to update shared config
    let src_cfg = cur_dir.join("config.json");
    let dest_cfg = install_dir.join("config.json");
    if src_cfg.exists() && src_cfg != dest_cfg {
        let _ = fs::copy(&src_cfg, &dest_cfg);
    }
    #[cfg(windows)]
    if dest_cfg.exists() {
        let mut ic = Command::new("icacls");
        apply_no_window(&mut ic);
        let _ = ic.args([&dest_cfg.display().to_string(), "/grant", "*S-1-5-32-545:M"]).status();
    }

    let svc_bin = if dest_svc.exists() {
        format!("\"{}\" --run-service", dest_svc.display())
    } else {
        format!("\"{}\" --run-service", dest_client.display())
    };
    nr_core::win_service::register_and_start_service(&svc_bin)?;

    #[cfg(windows)]
    {
        // Create Desktop & Start Menu shortcuts with embedded NR icon
        let ps = format!(
            "$ws=New-Object -ComObject WScript.Shell; foreach ($lnk in @([Environment]::GetFolderPath('CommonDesktopDirectory')+'\\NR Remote Desktop.lnk', [Environment]::GetFolderPath('CommonPrograms')+'\\NR Remote Desktop.lnk')) {{ $s=$ws.CreateShortcut($lnk); $s.TargetPath='{}'; $s.WorkingDirectory='{}'; $s.IconLocation='{},0'; $s.Save() }}",
            dest_client.display(),
            install_dir.display(),
            dest_client.display()
        );
        let mut c = Command::new("powershell.exe");
        apply_no_window(&mut c);
        let _ = c.args(["-NoProfile", "-Command", &ps]).status();

        // Auto-start system tray companion icon next to the clock on user login
        let tray_val = format!("\"{}\" --tray", dest_client.display());
        let mut reg = Command::new("reg.exe");
        apply_no_window(&mut reg);
        let _ = reg
            .args([
                "add",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "NRTray",
                "/t",
                "REG_SZ",
                "/d",
                &tray_val,
                "/f",
            ])
            .status();
    }
    Ok(())
}

fn perform_self_uninstall() -> Result<(), String> {
    nr_core::win_service::remove_service()?;
    #[cfg(windows)]
    {
        for p in [
            r"C:\Users\Public\Desktop\NR Remote Desktop.lnk",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\NR Remote Desktop.lnk",
        ] {
            let _ = fs::remove_file(p);
        }
        let mut reg = Command::new("reg.exe");
        apply_no_window(&mut reg);
        let _ = reg
            .args([
                "delete",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "NRTray",
                "/f",
            ])
            .status();
    }
    Ok(())
}

fn proxy_pass(
    state: &Arc<Mutex<ClientState>>,
    method: &str,
    api_path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> HttpResponse {
    let (server_url, insecure) = {
        let st = state.lock().unwrap();
        (st.server_url(), st.allow_insecure_tls())
    };
    let url = format!("{server_url}{api_path}");
    match curl_request(method, &url, bearer, body, insecure) {
        Ok((code, resp_body)) => HttpResponse::new(
            code,
            nr_core::http::status_reason(code),
            "application/json; charset=utf-8",
            resp_body,
        ),
        Err(e) => HttpResponse::error(502, "SERVER_UNREACHABLE", &e),
    }
}

fn handle_ui_conn(mut stream: TcpStream, state: Arc<Mutex<ClientState>>) {
    let Ok(Some(req)) = read_request(&mut stream, 4 * 1024 * 1024) else {
        return;
    };
    let bearer = req.bearer_token().map(|s| s.to_owned());
    let resp = match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => {
            let (mode, server_url) = {
                let st = state.lock().unwrap();
                (st.mode(), st.server_url())
            };
            HttpResponse::html(&ui::build_ui_html(&mode, &server_url))
        }
        ("GET", "/local/config") | ("GET", "/local/status") => {
            HttpResponse::json(200, &status_json(&state))
        }
        ("POST", "/local/save-config") => match json::parse(req.body_str()) {
            Ok(b) => {
                {
                    let mut st = state.lock().unwrap();
                    if let Some(su) = b.get_str("server_url") {
                        st.cfg.set("server_url", Json::from(normalize_server_url(su)));
                    }
                    if let Some(ins) = b.get_bool("allow_insecure_tls") {
                        st.cfg.set("allow_insecure_tls", Json::from(ins));
                    }
                    if let Some(m) = b.get_str("mode") {
                        if matches!(m, "user" | "admin") {
                            st.cfg.set("mode", Json::from(m));
                        }
                    }
                    st.presence = "connecting".to_owned();
                    st.last_error.clear();
                    st.save();
                }
                let _ = claim_device_id(&state);
                HttpResponse::json(200, &status_json(&state))
            }
            Err(_) => HttpResponse::error(400, "INVALID_JSON", "JSON نامعتبر است."),
        },
        ("POST", "/local/claim-id") => match claim_device_id(&state) {
            Ok(_) => HttpResponse::json(200, &status_json(&state)),
            Err(e) => HttpResponse::error(502, "CLAIM_FAILED", &e),
        },
        ("POST", "/local/login") => {
            let mut body = json::parse(req.body_str()).unwrap_or_else(|_| Json::obj());
            let (server_url, dev_uid, dev_tok) = {
                let st = state.lock().unwrap();
                (st.server_url(), st.device_uid(), st.device_token())
            };
            body.set("device_uid", Json::from(dev_uid));
            if !dev_tok.is_empty() {
                body.set("device_token", Json::from(dev_tok));
            }
            body.set("hostname", Json::from(hostname_str()));
            let lan_ip = detect_lan_ip(&server_url);
            if !lan_ip.is_empty() {
                body.set("lan_ip", Json::from(lan_ip));
            }
            let resp = proxy_pass(&state, "POST", "/api/v1/auth/login", None, Some(&body.to_json_string()));
            if resp.status == 200 {
                if let Ok(d) = json::parse(&String::from_utf8_lossy(&resp.body)) {
                    let mut st = state.lock().unwrap();
                    let acc_tok = d.get_str("access_token").map(|s| s.to_owned());
                    let ref_tok = d.get_str("refresh_token").map(|s| s.to_owned());
                    let pid = d.get_str("public_id").filter(|s| !s.is_empty()).map(|s| s.to_owned());
                    let email = d.get("account").and_then(|a| a.get_str("email")).map(|s| s.to_owned());
                    let role = d.get("account").and_then(|a| a.get_str("role")).map(|s| s.to_owned());
                    st.auth_token = acc_tok.clone();
                    st.auth_public_id = pid.clone();
                    st.auth_email = email.clone();
                    st.auth_role = role.clone();
                    if let Some(v) = acc_tok { st.cfg.set("auth_access_token", Json::from(v)); }
                    if let Some(v) = ref_tok { st.cfg.set("auth_refresh_token", Json::from(v)); }
                    if let Some(v) = pid {
                        st.cfg.set("auth_public_id", Json::from(v.as_str()));
                        st.cfg.set("public_id", Json::from(v.as_str()));
                    }
                    if let Some(v) = email { st.cfg.set("auth_email", Json::from(v)); }
                    if let Some(v) = role { st.cfg.set("auth_role", Json::from(v)); }
                    st.presence = "live".to_owned();
                    st.last_error.clear();
                    st.pending_sessions.clear();
                    st.save();
                }
                let hb_state = Arc::clone(&state);
                thread::spawn(move || send_heartbeat(&hb_state));
            }
            resp
        }
        ("POST", "/local/logout") => {
            {
                let mut st = state.lock().unwrap();
                st.auth_token = None;
                st.auth_public_id = None;
                st.auth_email = None;
                st.auth_role = None;
                st.pending_sessions.clear();
                if let Json::Object(ref mut m) = st.cfg {
                    m.remove("auth_access_token");
                    m.remove("auth_refresh_token");
                    m.remove("auth_public_id");
                    m.remove("auth_email");
                    m.remove("auth_role");
                }
                st.save();
            }
            let hb_state = Arc::clone(&state);
            thread::spawn(move || send_heartbeat(&hb_state));
            HttpResponse::json(200, &status_json(&state))
        }
        ("POST", "/local/register") => {
            proxy_pass(&state, "POST", "/api/v1/auth/register", None, Some(req.body_str()))
        }
        ("POST", "/local/verify-email") => {
            proxy_pass(&state, "POST", "/api/v1/auth/verify-email", None, Some(req.body_str()))
        }
        ("POST", "/local/session-request") => {
            let req_body_j = json::parse(req.body_str()).unwrap_or_else(|_| Json::obj());
            let target_pid = req_body_j.get_str("target_public_id").unwrap_or("").to_owned();
            let proto = req_body_j.get_str("protocol").unwrap_or("video_stream").to_owned();
            let resp = if bearer.is_some() {
                proxy_pass(
                    &state,
                    "POST",
                    "/api/v1/sessions/request",
                    bearer.as_deref(),
                    Some(req.body_str()),
                )
            } else {
                let mut body = req_body_j;
                let need_claim = state.lock().unwrap().device_token().is_empty();
                if need_claim {
                    let _ = claim_device_id(&state);
                }
                let (duid, dtok) = {
                    let st = state.lock().unwrap();
                    (st.device_uid(), st.device_token())
                };
                body.set("device_uid", Json::from(duid));
                body.set("device_token", Json::from(dtok));
                proxy_pass(
                    &state,
                    "POST",
                    "/api/v1/sessions/guest-request",
                    None,
                    Some(&body.to_json_string()),
                )
            };
            if resp.status == 200 || resp.status == 201 {
                state.lock().unwrap().record_recent(&target_pid, &proto);
            }
            resp
        }
        ("POST", "/local/password") => match json::parse(req.body_str()) {
            Ok(b) => {
                let action = b.get_str("action").unwrap_or("rotate");
                {
                    let mut st = state.lock().unwrap();
                    match action {
                        "set" | "set_perm" => {
                            let pw = b.get_str("password").unwrap_or("").trim();
                            if pw.len() >= 4 {
                                st.cfg.set("permanent_password", Json::from(pw));
                                st.clear_perm_pending = false;
                                st.save();
                            }
                        }
                        "clear" | "clear_perm" => {
                            if let Json::Object(ref mut m) = st.cfg {
                                m.remove("permanent_password");
                            }
                            st.clear_perm_pending = true;
                            st.save();
                        }
                        _ => {
                            let fresh = gen_one_time_password();
                            st.one_time_password = fresh.clone();
                            st.cfg.set("one_time_password", Json::from(fresh));
                            st.save();
                        }
                    }
                }
                let hb = Arc::clone(&state);
                thread::spawn(move || send_heartbeat(&hb));
                HttpResponse::json(200, &status_json(&state))
            }
            Err(_) => HttpResponse::error(400, "INVALID_JSON", "JSON نامعتبر است."),
        },
        ("POST", "/local/favorites/toggle") => match json::parse(req.body_str()) {
            Ok(b) => {
                let pid = b.get_str("public_id").unwrap_or("").trim();
                let label = b.get_str("label").unwrap_or("").trim();
                if pid.len() == 12 {
                    let mut st = state.lock().unwrap();
                    let mut favs: Vec<Json> = st
                        .cfg
                        .get("favorites")
                        .and_then(Json::as_array)
                        .map(|a| a.to_vec())
                        .unwrap_or_default();
                    if let Some(pos) = favs.iter().position(|x| x.get_str("public_id") == Some(pid)) {
                        favs.remove(pos);
                    } else {
                        let mut o = Json::obj();
                        o.set("public_id", Json::from(pid));
                        o.set("label", Json::from(label));
                        favs.insert(0, o);
                    }
                    st.cfg.set("favorites", Json::Array(favs));
                    st.save();
                }
                HttpResponse::json(200, &status_json(&state))
            }
            Err(_) => HttpResponse::error(400, "INVALID_JSON", "JSON نامعتبر است."),
        },
        ("POST", "/local/recent/delete") => match json::parse(req.body_str()) {
            Ok(b) => {
                let pid = b.get_str("public_id").unwrap_or("").trim();
                {
                    let mut st = state.lock().unwrap();
                    let mut rec: Vec<Json> = st
                        .cfg
                        .get("recent_sessions")
                        .and_then(Json::as_array)
                        .map(|a| a.to_vec())
                        .unwrap_or_default();
                    rec.retain(|x| x.get_str("public_id") != Some(pid));
                    st.cfg.set("recent_sessions", Json::Array(rec));
                    st.save();
                }
                HttpResponse::json(200, &status_json(&state))
            }
            Err(_) => HttpResponse::error(400, "INVALID_JSON", "JSON نامعتبر است."),
        },
        ("POST", "/local/service/install") => {
            let exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            match nr_core::win_service::run_elevated_and_wait(&exe, "--install-self") {
                Ok(true) => HttpResponse::json(200, &status_json(&state)),
                Ok(false) => HttpResponse::error(500, "INSTALL_CANCELLED", "نصب لغو شد یا دسترسی Administrator داده نشد."),
                Err(e) => HttpResponse::error(500, "INSTALL_FAILED", &e),
            }
        }
        ("POST", "/local/service/uninstall") => {
            let exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            match nr_core::win_service::run_elevated_and_wait(&exe, "--uninstall-self") {
                Ok(true) => HttpResponse::json(200, &status_json(&state)),
                Ok(false) => HttpResponse::error(500, "UNINSTALL_FAILED", "حذف سرویس لغو شد یا ناموفق بود."),
                Err(e) => HttpResponse::error(500, "UNINSTALL_FAILED", &e),
            }
        }
        ("POST", "/local/service/control") => match json::parse(req.body_str()) {
            Ok(b) => {
                let action = b.get_str("action").unwrap_or("restart");
                match nr_core::win_service::control_service(action) {
                    Ok(()) => HttpResponse::json(200, &status_json(&state)),
                    Err(e) if e.starts_with("ACCESS_DENIED:") => {
                        let exe = std::env::current_exe()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default();
                        match nr_core::win_service::run_elevated_and_wait(
                            &exe,
                            &format!("--control-service {action}"),
                        ) {
                            Ok(true) => HttpResponse::json(200, &status_json(&state)),
                            Ok(false) => HttpResponse::error(
                                403,
                                "UAC_CANCELLED",
                                "درخواست دسترسی Administrator (UAC) لغو شد یا ناموفق بود.",
                            ),
                            Err(err) => HttpResponse::error(500, "SERVICE_ERROR", &err),
                        }
                    }
                    Err(e) => HttpResponse::error(500, "SERVICE_ERROR", &e),
                }
            }
            Err(_) => HttpResponse::error(400, "INVALID_JSON", "JSON نامعتبر است."),
        },
        ("POST", "/local/session-respond") => match json::parse(req.body_str()) {
            Ok(b) => {
                let sid = b.get_str("session_id").unwrap_or("").to_owned();
                let tok = b.get_str("supportee_token").unwrap_or("").to_owned();
                let accept = b.get_bool("accept").unwrap_or(false);
                let resp = proxy_pass(
                    &state,
                    "POST",
                    "/api/v1/sessions/respond",
                    None,
                    Some(req.body_str()),
                );
                if resp.status == 200 {
                    if accept && !sid.is_empty() && !tok.is_empty() {
                        let (initial_q, initial_p) = {
                            let st = state.lock().unwrap();
                            let p_opt = st
                                .pending_sessions
                                .iter()
                                .find(|p| p.get_str("session_id") == Some(&sid));
                            (
                                p_opt
                                    .and_then(|p| p.get_str("quality"))
                                    .unwrap_or("balanced")
                                    .to_owned(),
                                p_opt
                                    .and_then(|p| p.get_str("protocol"))
                                    .unwrap_or("video_stream")
                                    .to_owned(),
                            )
                        };
                        start_host_share(Arc::clone(&state), sid, tok, initial_q, initial_p);
                    } else {
                        let mut st = state.lock().unwrap();
                        st.pending_sessions
                            .retain(|p| p.get_str("session_id") != Some(&sid));
                    }
                }
                resp
            }
            Err(_) => HttpResponse::error(400, "INVALID_JSON", "JSON نامعتبر است."),
        },
        ("POST", "/local/share-stop") => {
            stop_host_share(&state);
            HttpResponse::json(200, &status_json(&state))
        }
        ("POST", "/local/session-quality") => {
            if let Ok(b) = json::parse(req.body_str()) {
                if let (Some(sid), Some(q)) = (b.get_str("session_id"), b.get_str("quality")) {
                    let viewer_p2p = state
                        .lock()
                        .unwrap()
                        .active_viewer
                        .as_ref()
                        .filter(|v| v.session_id == sid)
                        .map(|v| Arc::clone(&v.p2p));
                    if let Some(p) = viewer_p2p {
                        let mut ctrl = Json::obj();
                        ctrl.set("type", Json::from("quality"));
                        ctrl.set("value", Json::from(q));
                        let _ = p.send_control_json(&ctrl.to_json_string());
                    }
                }
            }
            proxy_pass(&state, "POST", "/api/v1/sessions/quality", None, Some(req.body_str()))
        }
        ("POST", "/local/session-protocol") => {
            if let Ok(b) = json::parse(req.body_str()) {
                if let (Some(sid), Some(pr)) = (b.get_str("session_id"), b.get_str("protocol")) {
                    let viewer_p2p = state
                        .lock()
                        .unwrap()
                        .active_viewer
                        .as_ref()
                        .filter(|v| v.session_id == sid)
                        .map(|v| Arc::clone(&v.p2p));
                    if let Some(p) = viewer_p2p {
                        let mut ctrl = Json::obj();
                        ctrl.set("type", Json::from("protocol"));
                        ctrl.set("value", Json::from(pr));
                        let _ = p.send_control_json(&ctrl.to_json_string());
                    }
                }
            }
            proxy_pass(&state, "POST", "/api/v1/sessions/protocol", None, Some(req.body_str()))
        }
        ("GET", "/local/session-status") => {
            let sid = req.query_param("session_id").unwrap_or("");
            let tok = req.query_param("token").unwrap_or("");
            let api_path = format!("/api/v1/sessions/status?session_id={sid}&token={tok}");
            proxy_pass(&state, "GET", &api_path, None, None)
        }
        ("GET", "/local/session-stream") => {
            // Direct unbuffered MJPEG stream relay from central server to Edge/Chrome <img>
            use std::io::Read;
            let sid = req.query_param("session_id").unwrap_or("");
            let tok = req.query_param("token").unwrap_or("");
            let (server_url, insecure) = {
                let st = state.lock().unwrap();
                (st.server_url(), st.allow_insecure_tls())
            };
            let url = format!("{server_url}/api/v1/sessions/stream?session_id={sid}&token={tok}");
            let mut cmd = Command::new("curl");
            apply_no_window(&mut cmd);
            cmd.args(["-sS", "-N", "--no-buffer"]);
            if insecure {
                cmd.arg("-k");
            }
            cmd.arg(&url).stdout(Stdio::piped()).stderr(Stdio::null());
            if let Ok(mut child) = cmd.spawn() {
                if let Some(mut stdout) = child.stdout.take() {
                    let hdr = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: multipart/x-mixed-replace; boundary=nrframe\r\n",
                        "Cache-Control: no-store, no-cache, must-revalidate\r\n",
                        "Pragma: no-cache\r\n",
                        "Connection: close\r\n\r\n"
                    );
                    if stream.write_all(hdr.as_bytes()).is_ok() && stream.flush().is_ok() {
                        let mut buf = [0u8; 16 * 1024];
                        loop {
                            match stdout.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if stream.write_all(&buf[..n]).is_err() || stream.flush().is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
            }
            return;
        }
        ("GET", "/local/session-frame") => {
            let sid = req.query_param("session_id").unwrap_or("");
            let tok = req.query_param("token").unwrap_or("");
            let after_seq = req.query_param("after_seq").unwrap_or("0");
            let (server_url, insecure) = {
                let st = state.lock().unwrap();
                (st.server_url(), st.allow_insecure_tls())
            };
            let url = format!(
                "{server_url}/api/v1/sessions/frame?session_id={sid}&token={tok}&after_seq={after_seq}&wait_ms=1000"
            );
            match curl_get_with_headers(&url, insecure) {
                Ok((code, hdrs, body)) => {
                    let ctype = hdrs
                        .get("content-type")
                        .cloned()
                        .unwrap_or_else(|| "image/jpeg".to_owned());
                    let mut out = HttpResponse::new(
                        code,
                        nr_core::http::status_reason(code),
                        &ctype,
                        body,
                    );
                    for k in ["x-nr-state", "x-nr-frame-seq", "x-nr-width", "x-nr-height", "x-nr-quality"] {
                        if let Some(v) = hdrs.get(k) {
                            out.headers.push((k.to_owned(), v.clone()));
                        }
                    }
                    out.headers.push(("Cache-Control".to_owned(), "no-store".to_owned()));
                    out
                }
                Err(e) => HttpResponse::error(502, "SERVER_UNREACHABLE", &e),
            }
        }
        ("POST", "/local/session-input") => {
            // Fast path: send input straight over direct encrypted P2P UDP if connected!
            let sent_p2p = json::parse(req.body_str())
                .ok()
                .and_then(|b| {
                    let sid = b.get_str("session_id")?.to_owned();
                    let evs = b.get("events")?.to_json_string();
                    let viewer_p2p = state
                        .lock()
                        .unwrap()
                        .active_viewer
                        .as_ref()
                        .filter(|v| v.session_id == sid)
                        .map(|v| Arc::clone(&v.p2p));
                    viewer_p2p.map(|p| p.send_input_events(&evs))
                })
                .unwrap_or(false);
            if sent_p2p {
                HttpResponse::no_content()
            } else {
                proxy_pass(&state, "POST", "/api/v1/sessions/input", None, Some(req.body_str()))
            }
        }
        ("POST", "/local/session-p2p-start") => match json::parse(req.body_str()) {
            Ok(b) => {
                let sid = b.get_str("session_id").unwrap_or("").trim().to_owned();
                let tok = b.get_str("token").unwrap_or("").trim().to_owned();
                if sid.is_empty() || tok.is_empty() {
                    HttpResponse::error(400, "VALIDATION_ERROR", "session_id و token الزامی هستند.")
                } else {
                    let (server_url, insecure) = {
                        let st = state.lock().unwrap();
                        (st.server_url(), st.allow_insecure_tls())
                    };
                    let lan_ip = detect_lan_ip(&server_url);
                    let stop = Arc::new(AtomicBool::new(false));
                    match p2p::P2pSession::start(
                        server_url,
                        insecure,
                        sid.clone(),
                        tok,
                        true,
                        lan_ip,
                        Arc::clone(&stop),
                    ) {
                        Ok(ps) => {
                            let status = ps.status_json();
                            let mut st = state.lock().unwrap();
                            if let Some(prev) = st.active_viewer.take() {
                                prev.stop.store(true, Ordering::Relaxed);
                            }
                            st.active_viewer = Some(ActiveViewer {
                                session_id: sid,
                                stop,
                                p2p: ps,
                            });
                            HttpResponse::json(200, &status)
                        }
                        Err(e) => HttpResponse::error(500, "P2P_INIT_FAILED", &e),
                    }
                }
            }
            Err(_) => HttpResponse::error(400, "INVALID_JSON", "JSON نامعتبر است."),
        },
        ("GET", "/local/session-p2p-status") => {
            let sid = req.query_param("session_id").unwrap_or("");
            let p2p_opt = state
                .lock()
                .unwrap()
                .active_viewer
                .as_ref()
                .filter(|v| v.session_id == sid)
                .map(|v| Arc::clone(&v.p2p));
            match p2p_opt {
                Some(p) => HttpResponse::json(200, &p.status_json()),
                None => {
                    let mut o = Json::obj();
                    o.set("mode", Json::from("p2p_probing"));
                    o.set("connected", Json::from(false));
                    o.set("rtt_ms", Json::from(0u32));
                    HttpResponse::json(200, &o)
                }
            }
        }
        ("GET", "/local/session-p2p-frame") => {
            let sid = req.query_param("session_id").unwrap_or("");
            let after_seq: u64 = req
                .query_param("after_seq")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let p2p_opt = state
                .lock()
                .unwrap()
                .active_viewer
                .as_ref()
                .filter(|v| v.session_id == sid)
                .map(|v| Arc::clone(&v.p2p));
            if let Some(p) = p2p_opt {
                if let Some((seq, w, h, bytes)) = p.latest_frame_after(after_seq) {
                    let mut out = HttpResponse::new(200, "OK", "image/jpeg", bytes);
                    out.headers.push(("X-NR-Frame-Seq".to_owned(), seq.to_string()));
                    out.headers.push(("X-NR-Width".to_owned(), w.to_string()));
                    out.headers.push(("X-NR-Height".to_owned(), h.to_string()));
                    out.headers.push(("X-NR-Mode".to_owned(), p.mode_string()));
                    out.headers.push(("X-NR-RTT".to_owned(), p.rtt_ms().to_string()));
                    out.headers.push(("Cache-Control".to_owned(), "no-store".to_owned()));
                    out
                } else {
                    let mut out = HttpResponse::no_content();
                    out.headers.push(("X-NR-Connected".to_owned(), if p.is_direct_connected() { "1" } else { "0" }.to_owned()));
                    out.headers.push(("X-NR-Mode".to_owned(), p.mode_string()));
                    out
                }
            } else {
                HttpResponse::no_content()
            }
        }
        ("POST", "/local/rdp-tunnel-start") => match json::parse(req.body_str()) {
            Ok(b) => {
                let sid = b.get_str("session_id").unwrap_or("").trim().to_owned();
                let tok = b.get_str("token").unwrap_or("").trim().to_owned();
                let port: u16 = b
                    .get_str("port")
                    .and_then(|s| s.parse().ok())
                    .or_else(|| b.get_u32("port").map(|v| v as u16))
                    .unwrap_or(3390);
                let launch = b.get_bool("launch").unwrap_or(true);
                let (server_url, insecure) = {
                    let st = state.lock().unwrap();
                    (st.server_url(), st.allow_insecure_tls())
                };
                let p2p_opt = state
                    .lock()
                    .unwrap()
                    .active_viewer
                    .as_ref()
                    .filter(|v| v.session_id == sid)
                    .map(|v| Arc::clone(&v.p2p));
                let p2p_session = match p2p_opt {
                    Some(p) => Ok(p),
                    None => {
                        let lan_ip = detect_lan_ip(&server_url);
                        let stop = Arc::new(AtomicBool::new(false));
                        p2p::P2pSession::start(
                            server_url.clone(),
                            insecure,
                            sid.clone(),
                            tok.clone(),
                            true,
                            lan_ip,
                            Arc::clone(&stop),
                        )
                        .map(|ps| {
                            let mut st = state.lock().unwrap();
                            st.active_viewer = Some(ActiveViewer {
                                session_id: sid.clone(),
                                stop,
                                p2p: Arc::clone(&ps),
                            });
                            ps
                        })
                    }
                };
                match p2p_session.and_then(|ps| {
                    ps.start_rdp_viewer(server_url, insecure, sid, tok, port)
                }) {
                    Ok(actual_port) => {
                        let target = format!("127.0.0.1:{actual_port}");
                        let mut launched = false;
                        #[cfg(windows)]
                        if launch {
                            launched = Command::new("mstsc.exe")
                                .arg(format!("/v:{target}"))
                                .spawn()
                                .is_ok();
                        }
                        #[cfg(not(windows))]
                        let _ = launch;
                        let mut o = Json::obj();
                        o.set("port", Json::from(actual_port as u32));
                        o.set("target", Json::from(target));
                        o.set("launched", Json::from(launched));
                        HttpResponse::json(200, &o)
                    }
                    Err(e) => HttpResponse::error(500, "RDP_TUNNEL_FAILED", &e),
                }
            }
            Err(_) => HttpResponse::error(400, "INVALID_JSON", "JSON نامعتبر است."),
        },
        ("POST", "/local/session-end") => {
            if let Ok(b) = json::parse(req.body_str()) {
                let sid = b.get_str("session_id").unwrap_or("");
                let mut st = state.lock().unwrap();
                if st
                    .active_viewer
                    .as_ref()
                    .map(|v| v.session_id == sid)
                    .unwrap_or(false)
                {
                    if let Some(prev) = st.active_viewer.take() {
                        prev.stop.store(true, Ordering::Relaxed);
                    }
                }
            }
            proxy_pass(&state, "POST", "/api/v1/sessions/end", None, Some(req.body_str()))
        }
        ("POST", "/local/rdp-launch") => match json::parse(req.body_str()) {
            Ok(b) => {
                let host = b.get_str("host").unwrap_or("").trim();
                let port = b.get_str("port").unwrap_or("3389").trim();
                let safe_host = !host.is_empty()
                    && host.len() <= 128
                    && host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
                let safe_port = !port.is_empty() && port.chars().all(|c| c.is_ascii_digit());
                if !safe_host || !safe_port {
                    HttpResponse::error(400, "INVALID_RDP_TARGET", "آدرس IP یا پورت RDP نامعتبر است.")
                } else {
                    let target = if host.contains(':') {
                        host.to_owned()
                    } else {
                        format!("{host}:{port}")
                    };
                    #[cfg(windows)]
                    {
                        match Command::new("mstsc.exe").arg(format!("/v:{target}")).spawn() {
                            Ok(_) => {
                                let mut o = Json::obj();
                                o.set("launched", Json::from(true));
                                o.set("target", Json::from(target));
                                HttpResponse::json(200, &o)
                            }
                            Err(e) => HttpResponse::error(500, "RDP_LAUNCH_FAILED", &format!("اجرای mstsc.exe ناموفق بود: {e}")),
                        }
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = target;
                        HttpResponse::error(400, "WINDOWS_ONLY", "اجرای مستقیم mstsc.exe فقط روی ویندوز پشتیبانی می‌شود.")
                    }
                }
            }
            Err(_) => HttpResponse::error(400, "INVALID_JSON", "JSON نامعتبر است."),
        },
        ("GET", "/local/users") => {
            proxy_pass(&state, "GET", "/api/v1/users", bearer.as_deref(), None)
        }
        ("GET", "/local/check-update") => {
            let api_path = format!(
                "/api/v1/updates/check?target=client&platform=windows-x64&channel=stable&current_version={}",
                env!("CARGO_PKG_VERSION")
            );
            proxy_pass(&state, "GET", &api_path, None, None)
        }
        _ => HttpResponse::error(404, "NOT_FOUND", "یافت نشد"),
    };
    let _ = resp.write_to(&mut stream);
}

fn open_app_window(url: &str) {
    #[cfg(windows)]
    {
        let edge_candidates = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        ];
        for edge in edge_candidates {
            if std::path::Path::new(edge).exists() {
                let _ = Command::new(edge)
                    .arg(format!("--app={url}"))
                    .arg("--window-size=1040,660")
                    .spawn();
                return;
            }
        }
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

