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
    None => "https://172.18.102.9",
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
}

impl ClientState {
    fn save(&self) {
        let tmp = self.config_path.with_extension("json.tmp");
        if fs::write(&tmp, self.cfg.to_pretty_string()).is_ok() {
            let _ = fs::remove_file(&self.config_path);
            let _ = fs::rename(&tmp, &self.config_path);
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

fn config_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("config.json")
}

fn load_or_init_config(path: &PathBuf) -> Json {
    let mut cfg = fs::read_to_string(path)
        .ok()
        .and_then(|raw| json::parse(&raw).ok())
        .unwrap_or_else(Json::obj);
    let mut changed = false;

    if cfg.get_str("mode").unwrap_or("").is_empty() {
        cfg.set("mode", Json::from("user"));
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
    if t.starts_with("http://") || t.starts_with("https://") {
        t.to_owned()
    } else {
        format!("https://{t}")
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
    let (server_url, insecure, device_uid, device_token) = {
        let st = state.lock().unwrap();
        (
            st.server_url(),
            st.allow_insecure_tls(),
            st.device_uid(),
            st.device_token(),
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
    let (server_url, insecure, device_uid, device_token, auth_token) = {
        let st = state.lock().unwrap();
        (
            st.server_url(),
            st.allow_insecure_tls(),
            st.device_uid(),
            st.device_token(),
            st.auth_token.clone(),
        )
    };
    let lan_ip = detect_lan_ip(&server_url);

    // If logged in as a user/admin account, send authenticated user-heartbeat so the logged-in
    // account's 12-digit ID stays ONLINE (Live) and receives incoming remote connections!
    if let Some(tok) = auth_token {
        let mut payload = Json::obj();
        payload.set("device_uid", Json::from(device_uid));
        payload.set("hostname", Json::from(hostname_str()));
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
                let mut st = state.lock().unwrap();
                st.presence = "live".to_owned();
                st.last_error.clear();
                st.pending_sessions = pending;
                if let Some(p) = pub_id {
                    st.auth_public_id = Some(p);
                }
            }
            Ok((401, _)) => {
                let mut st = state.lock().unwrap();
                st.auth_token = None;
                st.auth_public_id = None;
                st.auth_email = None;
                st.auth_role = None;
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
            let mut st = state.lock().unwrap();
            st.presence = "live".to_owned();
            st.last_error.clear();
            st.pending_sessions = pending;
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
            // Drain direct P2P input immediately (zero server latency!)
            if let Some(ref p) = in_p2p {
                for ev in p.pop_input_events() {
                    desktop::inject_input_event(&ev);
                }
            }
            let direct = in_p2p
                .as_ref()
                .map(|p| p.is_direct_connected())
                .unwrap_or(false);
            let poll_interval = if direct {
                Duration::from_millis(750)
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
    desktop::init_dpi_awareness();
    let args: Vec<String> = std::env::args().collect();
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

    let state = Arc::new(Mutex::new(ClientState {
        config_path: cfg_path,
        cfg,
        presence: "connecting".to_owned(),
        last_error: String::new(),
        pending_sessions: Vec::new(),
        active_share: None,
        active_viewer: None,
        share_status: String::new(),
        auth_token: None,
        auth_public_id: None,
        auth_email: None,
        auth_role: None,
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
    o.set("version", Json::from(env!("CARGO_PKG_VERSION")));
    o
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
            HttpResponse::html(&build_ui_html(&mode, &server_url))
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
            let (server_url, dev_uid) = {
                let st = state.lock().unwrap();
                (st.server_url(), st.device_uid())
            };
            body.set("device_uid", Json::from(dev_uid));
            body.set("hostname", Json::from(hostname_str()));
            let lan_ip = detect_lan_ip(&server_url);
            if !lan_ip.is_empty() {
                body.set("lan_ip", Json::from(lan_ip));
            }
            let resp = proxy_pass(&state, "POST", "/api/v1/auth/login", None, Some(&body.to_json_string()));
            if resp.status == 200 {
                if let Ok(d) = json::parse(&String::from_utf8_lossy(&resp.body)) {
                    let mut st = state.lock().unwrap();
                    st.auth_token = d.get_str("access_token").map(|s| s.to_owned());
                    st.auth_public_id = d
                        .get_str("public_id")
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_owned());
                    st.auth_email = d
                        .get("account")
                        .and_then(|a| a.get_str("email"))
                        .map(|s| s.to_owned());
                    st.auth_role = d
                        .get("account")
                        .and_then(|a| a.get_str("role"))
                        .map(|s| s.to_owned());
                    st.presence = "live".to_owned();
                    st.last_error.clear();
                    st.pending_sessions.clear();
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
            if bearer.is_some() {
                proxy_pass(
                    &state,
                    "POST",
                    "/api/v1/sessions/request",
                    bearer.as_deref(),
                    Some(req.body_str()),
                )
            } else {
                let mut body = json::parse(req.body_str()).unwrap_or_else(|_| Json::obj());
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
            }
        }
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
            proxy_pass(&state, "POST", "/api/v1/sessions/quality", None, Some(req.body_str()))
        }
        ("POST", "/local/session-protocol") => {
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
                let _ = Command::new(edge).arg(format!("--app={url}")).spawn();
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

fn build_ui_html(mode: &str, server_url: &str) -> String {
    let title = if mode == "admin" {
        "NR Admin Client — نرم‌افزار مدیر"
    } else {
        "NR User Client — نرم‌افزار کاربر"
    };
    let admin_hidden = if mode == "admin" { "" } else { " hidden" };
    let admin_block = format!(
        r#"<div id="adminPanel" class="card{admin_hidden}">
  <div class="row" style="justify-content:space-between">
    <div>
      <h3 style="margin:0">کاربران من (اتصال با یک کلیک)</h3>
      <div class="muted">لیست کاربران مربوط به همین مدیر با به‌روزرسانی خودکار</div>
    </div>
    <div class="row">
      <span id="adminUsersBadge" class="warn">آنلاین: 0 / کل: 0</span>
      <button class="sec" onclick="setAdminFilter('all')">همه</button>
      <button class="sec" onclick="setAdminFilter('live')">فقط آنلاین</button>
      <button class="sec" onclick="loadUsers()">تازه‌سازی</button>
    </div>
  </div>
  <div id="adminUsers" style="margin-top:12px" class="muted">برای مشاهده لیست کاربران، با حساب مدیر وارد شوید.</div>
</div>"#
    );
    format!(
        r##"<!doctype html>
<html lang="fa" dir="rtl">
<head><meta charset="UTF-8"><title>{title} v{ver}</title>
<style>
  body {{ margin:0; font-family:system-ui,Tahoma,sans-serif; background:#0b1220; color:#e6edf7; padding:24px; }}
  .wrap {{ max-width:960px; margin:0 auto; }}
  .card {{ background:#131d31; border:1px solid #24334d; border-radius:14px; padding:18px; margin-bottom:14px; }}
  .row {{ display:flex; gap:10px; flex-wrap:wrap; align-items:center; }}
  .muted {{ color:#93a4be; font-size:13px; }}
  input, select, button {{ font-family:inherit; padding:9px 12px; border-radius:8px; border:1px solid #24334d; background:#0e1729; color:#e6edf7; }}
  button {{ background:#38bdf8; color:#062033; font-weight:700; border:none; cursor:pointer; }}
  button.sec {{ background:#1e2d47; color:#e6edf7; border:1px solid #24334d; }}
  button.ok {{ background:#22c55e; color:#052e16; }}
  button.danger {{ background:#ef4444; color:#fff; }}
  .idbox {{ font-size:30px; font-weight:800; letter-spacing:3px; direction:ltr; color:#38bdf8; }}
  .ok {{ color:#86efac; }} .err {{ color:#fca5a5; }} .warn {{ color:#fcd34d; }}
  .hidden {{ display:none !important; }}
  code {{ direction:ltr; display:inline-block; background:#0b1220; padding:2px 6px; border-radius:6px; }}
  #viewerModal {{ position:fixed; inset:0; background:#060a14; z-index:999; display:flex; flex-direction:column; }}
  #viewerBar {{ background:#131d31; border-bottom:1px solid #24334d; padding:10px 16px; display:flex; justify-content:space-between; align-items:center; gap:10px; }}
  #viewerStage {{ flex:1; overflow:auto; display:flex; align-items:center; justify-content:center; padding:8px; outline:none; }}
  #remoteScreen {{ max-width:100%; max-height:100%; background:#000; border:1px solid #24334d; user-select:none; cursor:crosshair; }}
</style></head>
<body><div class="wrap">
  <div class="row" style="justify-content:space-between;margin-bottom:12px">
    <div><h1 style="margin:0">{title}</h1><div class="muted" id="headerMeta">نسخه {ver} • سرور: {server_url}</div></div>
    <div class="row">
      <button class="sec" onclick="refreshId()">دریافت / بررسی شناسه</button>
      <button class="sec" onclick="checkUpdate()">بررسی آپدیت</button>
    </div>
  </div>

  <div id="incomingBox" class="card hidden" style="border-color:#22c55e;background:#0d2118">
    <div class="row" style="justify-content:space-between">
      <div><strong class="ok">درخواست اتصال ریموت دریافت شد!</strong><div id="incomingText" class="muted"></div></div>
      <div class="row">
        <button class="ok" onclick="respondIncoming(true)">قبول و اشتراک صفحه</button>
        <button class="danger" onclick="respondIncoming(false)">رد درخواست</button>
      </div>
    </div>
  </div>

  <div id="sharingBox" class="card hidden" style="border-color:#38bdf8;background:#0c1e33">
    <div class="row" style="justify-content:space-between">
      <div><strong style="color:#38bdf8">صفحه شما در حال اشتراک است</strong><div id="sharingText" class="muted"></div></div>
      <button class="danger" onclick="stopSharing()">قطع اشتراک</button>
    </div>
  </div>

  <div class="card">
    <h3>شناسه ثابت ۱۲ رقمی (بدون نیاز به ورود یا ادمین)</h3>
    <div class="row" style="justify-content:space-between">
      <div>
        <div class="muted">شناسه اختصاصی این سیستم</div>
        <div class="idbox" id="myId">--- --- --- ---</div>
      </div>
      <div><span id="liveBadge" class="warn">وضعیت: در حال اتصال...</span></div>
    </div>
    <div id="idErr" class="err" style="margin-top:8px;font-size:13px"></div>
    <hr style="border-color:#24334d;margin:14px 0">
    <div class="row">
      <input id="cfgServer" style="min-width:260px;direction:ltr" placeholder="https://172.18.102.9" />
      <label class="muted" style="display:flex;gap:6px;align-items:center;cursor:pointer">
        <input id="cfgInsecure" type="checkbox" /> اجازه گواهی TLS خودامضا / IP محلی
      </label>
      <button class="sec" onclick="saveConfig()">ذخیره و اتصال</button>
      <span id="cfgOut" class="muted" style="font-size:12px"></span>
    </div>
  </div>

  <div class="card">
    <h3>اتصال به دستگاه مقصد</h3>
    <div class="row">
      <input id="peerId" placeholder="شناسه ۱۲ رقمی مقصد" maxlength="12" style="direction:ltr" />
      <select id="protocol" title="پروتکل انتقال تصویر">
        <option value="video_stream">استریم ویدیویی (MJPEG Live)</option>
        <option value="vnc_frame">فریمی (VNC Snapshot)</option>
        <option value="rdp">RDP (دسکتاپ ریموت ویندوز)</option>
      </select>
      <select id="quality">
        <option value="balanced">متعادل (Balanced)</option>
        <option value="speed_priority">اولویت سرعت (۱ مگابیت)</option>
        <option value="quality_priority">اولویت کیفیت</option>
      </select>
      <select id="zoom" onchange="applyZoom()"><option>Fit</option><option>25%</option><option>50%</option><option>75%</option><option>100%</option><option>125%</option><option>150%</option><option>200%</option></select>
      <button onclick="connectPeer()">شروع نشست ریموت</button>
    </div>
    <div id="connOut" class="muted" style="margin-top:10px"></div>
  </div>

  <div class="card">
    <h3>ورود یا ثبت‌نام اختیاری (مبنا: ایمیل یکتا)</h3>
    <div class="row">
      <input id="email" type="email" placeholder="ایمیل" style="direction:ltr" />
      <input id="pass" type="password" placeholder="رمز عبور (حداقل ۱۰ کاراکتر برای ثبت‌نام)" />
      <button onclick="login()">ورود</button>
      <button id="btnLogout" class="sec hidden" onclick="logoutClient()">خروج</button>
    </div>
    <div class="row" style="margin-top:8px">
      <input id="regName" placeholder="نام کامل (برای ثبت‌نام)" />
      <input id="regAdminCode" placeholder="کد امنیتی مدیر (اختیاری)" />
      <button class="sec" onclick="registerAcc()">ثبت‌نام بدون نیاز به ادمین</button>
    </div>
    <div id="verifyEmailBox" class="row" style="margin-top:10px;padding-top:10px;border-top:1px solid #24334d">
      <input id="verifyCode" placeholder="کد تأیید ۶ رقمی ایمیل" maxlength="6" style="direction:ltr" />
      <button class="sec" onclick="verifyEmailClient()">تأیید ایمیل</button>
    </div>
    <div id="authOut" class="muted" style="margin-top:8px"></div>
  </div>

  {admin_block}
</div>

<div id="viewerModal" class="hidden">
  <div id="viewerBar">
    <div class="row">
      <strong id="viewerTitle">نشست ریموت</strong>
      <span id="viewerStatus" class="warn">در انتظار تأیید دستگاه مقصد...</span>
      <span id="viewerP2pBadge" class="warn" style="font-size:12px;border:1px solid #334155;padding:3px 8px;border-radius:999px">در حال مذاکره P2P...</span>
      <span id="viewerStats" class="muted" style="direction:ltr;font-size:12px"></span>
    </div>
    <div class="row">
      <select id="viewerProtocol" onchange="changeViewerProtocol(this.value)">
        <option value="video_stream">استریم ویدیویی</option>
        <option value="vnc_frame">فریمی (VNC)</option>
        <option value="rdp">RDP (mstsc.exe)</option>
      </select>
      <select id="viewerQuality" onchange="changeViewerQuality(this.value)">
        <option value="speed_priority">اولویت سرعت (۱ مگابیت)</option>
        <option value="balanced">متعادل (Balanced)</option>
        <option value="quality_priority">اولویت کیفیت</option>
      </select>
      <select id="viewerZoom" onchange="document.getElementById('zoom').value=this.value;applyZoom()">
        <option>Fit</option><option>25%</option><option>50%</option><option>75%</option><option>100%</option><option>125%</option><option>150%</option><option>200%</option>
      </select>
      <button class="danger" onclick="closeViewer()">قطع نشست</button>
    </div>
  </div>
  <div id="viewerStage" tabindex="0">
    <img id="remoteScreen" class="hidden" draggable="false" alt="Remote Screen" />
    <div id="rdpPanel" class="card hidden" style="max-width:520px;text-align:center">
      <h3 style="margin-top:0">اتصال از طریق پروتکل RDP (تونل رمزنگاری‌شده NAT/P2P)</h3>
      <p class="muted">نیازی به IP ولید اختصاصی یا Port Forwarding نیست! این برنامه یک تونل رمزنگاری‌شده (ChaCha20-Poly1305) روی پورت لوکال می‌سازد و <code>mstsc.exe</code> را مستقیم به Remote Desktop مقصد (پورت 3389 لوکال طرف مقابل) وصل می‌کند.</p>
      <div class="row" style="justify-content:center;margin:12px 0">
        <label class="muted">پورت لوکال پروکسی:</label>
        <input id="rdpTunnelPort" value="3390" style="direction:ltr;width:90px" />
        <button class="ok" onclick="startRdpTunnel()">شروع تونل RDP و اجرای mstsc.exe</button>
      </div>
      <div id="rdpOut" class="muted" style="margin-top:10px;font-size:13px"></div>
      <details style="margin-top:14px;text-align:right">
        <summary class="muted" style="cursor:pointer">اتصال مستقیم دستی با IP (فقط شبکه داخلی/پیشرفته)</summary>
        <div class="row" style="justify-content:center;margin-top:8px">
          <input id="rdpHost" placeholder="IP مستقیم مقصد" style="direction:ltr;min-width:190px" />
          <input id="rdpPort" value="3389" style="direction:ltr;width:80px" />
          <button class="sec" onclick="launchRdp()">اجرای مستقیم</button>
        </div>
      </details>
      <div class="row" style="justify-content:center;margin-top:12px">
        <button class="sec" onclick="changeViewerProtocol('video_stream')">بازگشت به استریم ویدیویی</button>
      </div>
    </div>
    <div id="viewerWait" class="muted" style="font-size:18px">در انتظار تأیید طرف مقابل برای اشتراک صفحه...</div>
  </div>
</div>

<script>
let TOKEN = '';
let CFG_INITIALIZED = false;
let CURRENT_PENDING = null;
let VIEW_SESSION = null;
let VIEW_TIMER = null;
let FRAME_SEQ = 0;
let LAST_MOVE = 0;
let INPUT_BUF = [];
let LAST_OBJ_URL = null;

const esc = (v) => String(v ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
function fmtId(id) {{
  return id ? String(id).replace(/(\d{{3}})(?=\d)/g, '$1 ') : '--- --- --- ---';
}}
function renderStatus(s, forceConfig) {{
  // Never overwrite server URL or TLS checkbox while the user is editing them!
  if (!CFG_INITIALIZED || forceConfig) {{
    document.getElementById('cfgServer').value = s.server_url || '';
    document.getElementById('cfgInsecure').checked = !!s.allow_insecure_tls;
    CFG_INITIALIZED = true;
  }}
  document.getElementById('headerMeta').textContent = 'نسخه ' + (s.version||'') + ' • سرور: ' + (s.server_url||'');
  if (s.public_id) document.getElementById('myId').textContent = fmtId(s.public_id);
  const badge = document.getElementById('liveBadge');
  if (s.presence === 'live') {{ badge.className = 'ok'; badge.textContent = 'وضعیت: Live (متصل به سرور)'; }}
  else if (s.presence === 'connecting') {{ badge.className = 'warn'; badge.textContent = 'وضعیت: در حال اتصال...'; }}
  else {{ badge.className = 'err'; badge.textContent = 'وضعیت: آفلاین'; }}
  document.getElementById('idErr').textContent = s.last_error || '';

  const pending = s.pending_sessions || [];
  if (pending.length > 0 && !s.sharing) {{
    CURRENT_PENDING = pending[0];
    document.getElementById('incomingText').textContent = 'از طرف: ' + (CURRENT_PENDING.from_label || 'ناشناس') + ' | Session: ' + (CURRENT_PENDING.session_id||'').slice(0,10);
    document.getElementById('incomingBox').classList.remove('hidden');
  }} else {{
    CURRENT_PENDING = null;
    document.getElementById('incomingBox').classList.add('hidden');
  }}

  if (s.sharing) {{
    document.getElementById('sharingBox').classList.remove('hidden');
    document.getElementById('sharingText').textContent = s.share_status || 'در حال اشتراک زنده';
  }} else {{
    document.getElementById('sharingBox').classList.add('hidden');
  }}
}}
async function loadStatus() {{
  try {{
    const r = await fetch('/local/status', {{cache:'no-store'}});
    renderStatus(await r.json(), false);
  }} catch {{}}
}}
async function refreshId() {{
  document.getElementById('liveBadge').textContent = 'وضعیت: در حال دریافت شناسه...';
  try {{
    const r = await fetch('/local/claim-id', {{method:'POST'}});
    const d = await r.json();
    if (!r.ok) {{
      document.getElementById('idErr').textContent = (d.error && d.error.message) || 'خطا در دریافت شناسه';
      document.getElementById('liveBadge').className = 'err';
      document.getElementById('liveBadge').textContent = 'وضعیت: آفلاین';
      return;
    }}
    renderStatus(d, false);
  }} catch (e) {{
    document.getElementById('idErr').textContent = e.message;
  }}
}}
async function saveConfig() {{
  const out = document.getElementById('cfgOut');
  out.className = 'warn'; out.textContent = 'در حال ذخیره...';
  try {{
    const r = await fetch('/local/save-config', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      server_url: document.getElementById('cfgServer').value,
      allow_insecure_tls: document.getElementById('cfgInsecure').checked
    }})}});
    const d = await r.json();
    renderStatus(d, true);
    out.className = d.presence === 'live' ? 'ok' : 'err';
    out.textContent = d.presence === 'live' ? 'ذخیره شد و متصل است.' : 'ذخیره شد (اتصال ناموفق)';
  }} catch (e) {{ out.className = 'err'; out.textContent = e.message; }}
}}
async function respondIncoming(accept) {{
  if (!CURRENT_PENDING) return;
  const p = CURRENT_PENDING;
  document.getElementById('incomingBox').classList.add('hidden');
  try {{
    await fetch('/local/session-respond', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      session_id: p.session_id, supportee_token: p.supportee_token, accept
    }})}});
    loadStatus();
  }} catch {{}}
}}
async function stopSharing() {{
  await fetch('/local/share-stop', {{method:'POST'}}).catch(()=>{{}});
  loadStatus();
}}
function applyZoom() {{
  const z = document.getElementById('zoom').value;
  document.getElementById('viewerZoom').value = z;
  const img = document.getElementById('remoteScreen');
  if (z === 'Fit') {{ img.style.maxWidth = '100%'; img.style.maxHeight = '100%'; img.style.width = 'auto'; }}
  else {{ img.style.maxWidth = 'none'; img.style.maxHeight = 'none'; img.style.width = z; }}
}}
async function connectPeer() {{
  const headers = {{'Content-Type':'application/json'}};
  if (TOKEN) headers['Authorization'] = 'Bearer ' + TOKEN;
  const proto = document.getElementById('protocol').value;
  connOut.className = 'muted'; connOut.textContent = 'در حال برقراری درخواست نشست...';
  try {{
    const r = await fetch('/local/session-request', {{method:'POST', headers, body:JSON.stringify({{
      target_public_id: peerId.value.trim(),
      quality: quality.value,
      protocol: proto
    }})}});
    const d = await r.json();
    if (!r.ok) {{ connOut.className = 'err'; connOut.textContent = (d.error && d.error.message) || 'خطا'; return; }}
    connOut.className = 'ok';
    connOut.textContent = 'تیکت امن نشست صادر شد | Session: ' + d.session_id.slice(0,12) + ' | پروتکل: ' + (d.protocol || proto);
    openViewer(d.session_id, d.supporter_token, d.target_public_id, d.protocol || proto);
  }} catch (e) {{
    connOut.className = 'err'; connOut.textContent = e.message;
  }}
}}
function connectUserDirect(pid) {{
  if (!pid) return;
  document.getElementById('peerId').value = pid;
  connectPeer();
}}
let STREAM_ACTIVE = false;
let STATUS_TIMER = null;
let P2P_TIMER = null;
let P2P_DIRECT = false;
let P2P_FRAME_SEQ = 0;
function renderP2pBadge(d) {{
  const b = document.getElementById('viewerP2pBadge');
  if (!b) return;
  const mode = d.mode || 'p2p_probing';
  const rtt = d.rtt_ms || 0;
  P2P_DIRECT = !!d.connected;
  if (mode === 'direct_lan') {{
    b.className = 'ok';
    b.textContent = '🟢 P2P مستقیم (LAN)' + (rtt ? ' • ' + rtt + 'ms' : '');
  }} else if (mode === 'direct_udp') {{
    b.className = 'ok';
    b.textContent = '🟢 P2P مستقیم (NAT)' + (rtt ? ' • ' + rtt + 'ms' : '');
  }} else if (mode === 'relay_fallback') {{
    b.className = 'warn';
    b.textContent = '🟡 رله امن (NAT متقارن / Fallback)';
  }} else {{
    b.className = 'warn';
    b.textContent = 'در حال مذاکره P2P...';
  }}
  if (VIEW_SESSION && VIEW_SESSION.proto === 'rdp' && d.rdp_local_port > 0) {{
    const kbTx = Math.round((d.rdp_bytes_tx || 0) / 1024);
    const kbRx = Math.round((d.rdp_bytes_rx || 0) / 1024);
    const out = document.getElementById('rdpOut');
    if (out) {{
      out.className = 'ok';
      out.textContent = (d.rdp_status || ('تونل روی 127.0.0.1:' + d.rdp_local_port)) + ' • ↑' + kbTx + 'KB ↓' + kbRx + 'KB';
    }}
  }}
}}
async function pollP2pStatus() {{
  if (!VIEW_SESSION) return;
  try {{
    const r = await fetch('/local/session-p2p-status?session_id=' + encodeURIComponent(VIEW_SESSION.sid), {{cache:'no-store'}});
    if (r.ok) renderP2pBadge(await r.json());
  }} catch {{}}
}}
function openViewer(sid, tok, targetPid, proto) {{
  VIEW_SESSION = {{ sid, tok, targetPid, proto: proto || 'video_stream' }};
  FRAME_SEQ = 0;
  P2P_FRAME_SEQ = 0;
  P2P_DIRECT = false;
  INPUT_BUF = [];
  window.__fpsCount = 0;
  window.__fpsTs = Date.now();
  window.__lastFps = 0;
  document.getElementById('viewerQuality').value = document.getElementById('quality').value;
  document.getElementById('viewerProtocol').value = VIEW_SESSION.proto;
  document.getElementById('viewerTitle').textContent = 'اتصال به ' + fmtId(targetPid);
  document.getElementById('viewerStatus').className = 'warn';
  document.getElementById('viewerStatus').textContent = 'در انتظار تأیید دستگاه مقصد...';
  document.getElementById('viewerP2pBadge').className = 'warn';
  document.getElementById('viewerP2pBadge').textContent = 'در حال مذاکره P2P...';
  document.getElementById('viewerStats').textContent = VIEW_SESSION.proto === 'video_stream' ? 'video_stream' : VIEW_SESSION.proto;
  document.getElementById('remoteScreen').classList.add('hidden');
  document.getElementById('viewerWait').classList.remove('hidden');
  document.getElementById('viewerWait').textContent = 'در انتظار تأیید طرف مقابل برای اشتراک صفحه...';
  document.getElementById('viewerModal').classList.remove('hidden');
  applyZoom();
  fetch('/local/session-p2p-start', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{session_id: sid, token: tok}})}}).catch(()=>{{}});
  if (P2P_TIMER) clearInterval(P2P_TIMER);
  P2P_TIMER = setInterval(pollP2pStatus, 1000);
  activateViewerTransport();
}}
function activateViewerTransport() {{
  if (VIEW_TIMER) {{ clearTimeout(VIEW_TIMER); VIEW_TIMER = null; }}
  if (STATUS_TIMER) {{ clearInterval(STATUS_TIMER); STATUS_TIMER = null; }}
  STREAM_ACTIVE = false;
  document.getElementById('rdpPanel').classList.add('hidden');
  if (!VIEW_SESSION) return;
  if (VIEW_SESSION.proto === 'rdp') {{
    document.getElementById('remoteScreen').classList.add('hidden');
    document.getElementById('viewerWait').classList.add('hidden');
    document.getElementById('rdpPanel').classList.remove('hidden');
    document.getElementById('viewerStatus').className = 'ok';
    document.getElementById('viewerStatus').textContent = 'حالت RDP (تونل NAT/P2P) آماده';
    document.getElementById('rdpOut').className = 'muted';
    document.getElementById('rdpOut').textContent = 'روی دکمه «شروع تونل RDP و اجرای mstsc.exe» کلیک کنید تا بدون نیاز به IP ولید متصل شوید.';
  }} else if (VIEW_SESSION.proto === 'video_stream') {{
    pollStreamStatus();
    STATUS_TIMER = setInterval(pollStreamStatus, 1000);
    pollP2pFrameLoop();
  }} else {{
    pollFrameLoop();
  }}
}}
async function startRdpTunnel() {{
  const out = document.getElementById('rdpOut');
  if (!VIEW_SESSION) return;
  const port = parseInt(document.getElementById('rdpTunnelPort').value.trim() || '3390', 10) || 3390;
  out.className = 'warn'; out.textContent = 'در حال ایجاد تونل رمزنگاری‌شده RDP...';
  try {{
    const r = await fetch('/local/rdp-tunnel-start', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      session_id: VIEW_SESSION.sid, token: VIEW_SESSION.tok, port, launch: true
    }})}});
    const d = await r.json();
    if (!r.ok) {{ out.className = 'err'; out.textContent = (d.error && d.error.message) || 'خطا در ایجاد تونل'; return; }}
    document.getElementById('rdpTunnelPort').value = String(d.port);
    out.className = 'ok';
    out.textContent = 'تونل رمزنگاری‌شده روی ' + d.target + ' آماده شد' + (d.launched ? ' و mstsc.exe اجرا شد.' : ' — آدرس ' + d.target + ' را در Remote Desktop وارد کنید.');
  }} catch (e) {{ out.className = 'err'; out.textContent = e.message; }}
}}
async function pollP2pFrameLoop() {{
  if (!VIEW_SESSION || VIEW_SESSION.proto !== 'video_stream') return;
  const activeSid = VIEW_SESSION.sid;
  try {{
    if (P2P_DIRECT) {{
      const r = await fetch('/local/session-p2p-frame?session_id=' + encodeURIComponent(activeSid) + '&after_seq=' + P2P_FRAME_SEQ, {{cache:'no-store'}});
      if (r.status === 200) {{
        const seq = parseInt(r.headers.get('x-nr-frame-seq') || '0', 10);
        const fw = r.headers.get('x-nr-width') || '?';
        const fh = r.headers.get('x-nr-height') || '?';
        const rtt = r.headers.get('x-nr-rtt') || '0';
        if (seq > P2P_FRAME_SEQ) P2P_FRAME_SEQ = seq;
        const blob = await r.blob();
        const objUrl = URL.createObjectURL(blob);
        const img = document.getElementById('remoteScreen');
        if (STREAM_ACTIVE) {{ STREAM_ACTIVE = false; }}
        img.onload = () => {{ if (LAST_OBJ_URL) URL.revokeObjectURL(LAST_OBJ_URL); LAST_OBJ_URL = objUrl; }};
        img.src = objUrl;
        img.classList.remove('hidden');
        document.getElementById('viewerWait').classList.add('hidden');
        document.getElementById('viewerStatus').className = 'ok';
        document.getElementById('viewerStatus').textContent = 'متصل (P2P مستقیم زنده)';
        document.getElementById('viewerStats').textContent = fw + 'x' + fh + ' | ' + Math.round(blob.size/1024) + 'KB | ' + rtt + 'ms | P2P';
      }}
    }}
  }} catch {{}}
  if (VIEW_SESSION && VIEW_SESSION.sid === activeSid && VIEW_SESSION.proto === 'video_stream') {{
    VIEW_TIMER = setTimeout(pollP2pFrameLoop, P2P_DIRECT ? 16 : 250);
  }}
}}
async function launchRdp() {{
  const out = document.getElementById('rdpOut');
  const host = document.getElementById('rdpHost').value.trim();
  const port = document.getElementById('rdpPort').value.trim() || '3389';
  if (!host) {{ out.className = 'err'; out.textContent = 'آدرس IP مقصد را وارد کنید.'; return; }}
  try {{
    const r = await fetch('/local/rdp-launch', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{host, port}})}});
    const d = await r.json();
    out.className = r.ok ? 'ok' : 'err';
    out.textContent = r.ok ? ('mstsc.exe برای ' + d.target + ' اجرا شد.') : ((d.error && d.error.message) || 'خطا');
  }} catch (e) {{ out.className = 'err'; out.textContent = e.message; }}
}}
async function pollStreamStatus() {{
  if (!VIEW_SESSION) return;
  try {{
    const url = '/local/session-status?session_id=' + encodeURIComponent(VIEW_SESSION.sid) + '&token=' + encodeURIComponent(VIEW_SESSION.tok);
    const r = await fetch(url, {{cache:'no-store'}});
    if (r.status === 404) {{
      document.getElementById('viewerStatus').className = 'err';
      document.getElementById('viewerStatus').textContent = 'نشست پایان یافت.';
      if (STATUS_TIMER) {{ clearInterval(STATUS_TIMER); STATUS_TIMER = null; }}
      return;
    }}
    const d = await r.json();
    const vs = document.getElementById('viewerStatus');
    if (d.state === 'ended' || d.state === 'rejected') {{
      vs.className = 'err';
      vs.textContent = d.state === 'rejected' ? 'درخواست رد شد.' : 'نشست پایان یافت.';
      document.getElementById('viewerWait').textContent = vs.textContent;
      if (STATUS_TIMER) {{ clearInterval(STATUS_TIMER); STATUS_TIMER = null; }}
      return;
    }}
    if (d.state === 'active') {{
      if (P2P_DIRECT) {{
        vs.className = 'ok'; vs.textContent = 'متصل (P2P مستقیم زنده)';
        return;
      }}
      vs.className = 'ok'; vs.textContent = 'متصل (استریم رله امن)';
      if (!STREAM_ACTIVE) {{
        STREAM_ACTIVE = true;
        const img = document.getElementById('remoteScreen');
        img.src = '/local/session-stream?session_id=' + encodeURIComponent(VIEW_SESSION.sid) + '&token=' + encodeURIComponent(VIEW_SESSION.tok) + '&_=' + Date.now();
        img.classList.remove('hidden');
        document.getElementById('viewerWait').classList.add('hidden');
      }}
      if (d.frame_width && d.frame_height) {{
        document.getElementById('viewerStats').textContent = d.frame_width + 'x' + d.frame_height + ' | frame #' + (d.frame_seq||0) + ' | video_stream';
      }}
    }}
  }} catch {{}}
}}
async function changeViewerProtocol(p) {{
  document.getElementById('protocol').value = p;
  if (!VIEW_SESSION) return;
  VIEW_SESSION.proto = p;
  document.getElementById('remoteScreen').src = '';
  try {{
    await fetch('/local/session-protocol', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      session_id: VIEW_SESSION.sid, token: VIEW_SESSION.tok, protocol: p
    }})}});
  }} catch {{}}
  activateViewerTransport();
}}
async function changeViewerQuality(q) {{
  document.getElementById('quality').value = q;
  if (!VIEW_SESSION) return;
  try {{
    await fetch('/local/session-quality', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      session_id: VIEW_SESSION.sid, token: VIEW_SESSION.tok, quality: q
    }})}});
  }} catch {{}}
}}
async function pollFrameLoop() {{
  if (!VIEW_SESSION) return;
  const activeSid = VIEW_SESSION.sid;
  let nextDelay = 10;
  try {{
    const useP2p = P2P_DIRECT;
    const url = useP2p
      ? '/local/session-p2p-frame?session_id=' + encodeURIComponent(VIEW_SESSION.sid) + '&after_seq=' + P2P_FRAME_SEQ
      : '/local/session-frame?session_id=' + encodeURIComponent(VIEW_SESSION.sid) + '&token=' + encodeURIComponent(VIEW_SESSION.tok) + '&after_seq=' + FRAME_SEQ;
    const r = await fetch(url, {{cache:'no-store'}});
    if (!VIEW_SESSION || VIEW_SESSION.sid !== activeSid) return;
    if (useP2p) {{
      if (r.status === 200) {{
        const seq = parseInt(r.headers.get('x-nr-frame-seq') || '0', 10);
        const fw = r.headers.get('x-nr-width') || '?';
        const fh = r.headers.get('x-nr-height') || '?';
        const rtt = r.headers.get('x-nr-rtt') || '0';
        if (seq > P2P_FRAME_SEQ) P2P_FRAME_SEQ = seq;
        const blob = await r.blob();
        document.getElementById('viewerStatus').className = 'ok';
        document.getElementById('viewerStatus').textContent = 'متصل (P2P مستقیم VNC)';
        document.getElementById('viewerStats').textContent = fw + 'x' + fh + ' | ' + Math.round(blob.size/1024) + 'KB | ' + rtt + 'ms | P2P';
        const objUrl = URL.createObjectURL(blob);
        const img = document.getElementById('remoteScreen');
        img.onload = () => {{ if (LAST_OBJ_URL) URL.revokeObjectURL(LAST_OBJ_URL); LAST_OBJ_URL = objUrl; }};
        img.src = objUrl;
        img.classList.remove('hidden');
        document.getElementById('viewerWait').classList.add('hidden');
      }} else {{
        nextDelay = 25;
      }}
      if (VIEW_SESSION && VIEW_SESSION.sid === activeSid) {{
        VIEW_TIMER = setTimeout(pollFrameLoop, nextDelay);
      }}
      return;
    }}
    const st = r.headers.get('x-nr-state') || '';
    const vs = document.getElementById('viewerStatus');
    if (r.status === 404 || st === 'ended') {{
      vs.className = 'err'; vs.textContent = 'نشست پایان یافت.';
      document.getElementById('viewerWait').textContent = 'نشست توسط طرف مقابل قطع شد.';
      return;
    }}
    if (st === 'rejected') {{
      vs.className = 'err'; vs.textContent = 'درخواست توسط طرف مقابل رد شد.';
      document.getElementById('viewerWait').textContent = 'طرف مقابل درخواست اشتراک صفحه را رد کرد.';
      return;
    }}
    if (st === 'active') {{
      vs.className = 'ok'; vs.textContent = 'متصل (زنده)';
    }}
    if (r.status === 200) {{
      const seq = parseInt(r.headers.get('x-nr-frame-seq') || '0', 10);
      const fw = r.headers.get('x-nr-width') || '?';
      const fh = r.headers.get('x-nr-height') || '?';
      const fq = r.headers.get('x-nr-quality') || '';
      if (seq > FRAME_SEQ) FRAME_SEQ = seq;
      const blob = await r.blob();
      window.__fpsCount = (window.__fpsCount || 0) + 1;
      const now = Date.now();
      if (now - (window.__fpsTs || now) >= 1000) {{
        window.__lastFps = window.__fpsCount;
        window.__fpsCount = 0;
        window.__fpsTs = now;
      }}
      const kb = Math.round(blob.size / 1024);
      document.getElementById('viewerStats').textContent = fw + 'x' + fh + ' | ' + kb + 'KB | ' + (window.__lastFps||1) + ' FPS' + (fq ? ' | ' + fq : '');
      const objUrl = URL.createObjectURL(blob);
      const img = document.getElementById('remoteScreen');
      img.onload = () => {{ if (LAST_OBJ_URL) URL.revokeObjectURL(LAST_OBJ_URL); LAST_OBJ_URL = objUrl; }};
      img.src = objUrl;
      img.classList.remove('hidden');
      document.getElementById('viewerWait').classList.add('hidden');
    }} else if (st !== 'active') {{
      nextDelay = 300;
    }}
  }} catch {{ nextDelay = 250; }}
  if (VIEW_SESSION && VIEW_SESSION.sid === activeSid) {{
    VIEW_TIMER = setTimeout(pollFrameLoop, nextDelay);
  }}
}}
async function closeViewer() {{
  if (VIEW_TIMER) {{ clearTimeout(VIEW_TIMER); VIEW_TIMER = null; }}
  if (STATUS_TIMER) {{ clearInterval(STATUS_TIMER); STATUS_TIMER = null; }}
  if (P2P_TIMER) {{ clearInterval(P2P_TIMER); P2P_TIMER = null; }}
  P2P_DIRECT = false;
  STREAM_ACTIVE = false;
  document.getElementById('remoteScreen').src = '';
  if (VIEW_SESSION) {{
    await fetch('/local/session-end', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      session_id: VIEW_SESSION.sid, token: VIEW_SESSION.tok
    }})}}).catch(()=>{{}});
    VIEW_SESSION = null;
  }}
  document.getElementById('viewerModal').classList.add('hidden');
}}
function queueInput(ev) {{
  if (!VIEW_SESSION) return;
  INPUT_BUF.push(ev);
  flushInput();
}}
let FLUSHING_INPUT = false;
async function flushInput() {{
  if (!VIEW_SESSION || FLUSHING_INPUT || INPUT_BUF.length === 0) return;
  FLUSHING_INPUT = true;
  const events = INPUT_BUF.splice(0, 30);
  try {{
    await fetch('/local/session-input', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      session_id: VIEW_SESSION.sid, token: VIEW_SESSION.tok, events
    }})}});
  }} catch {{}}
  finally {{ FLUSHING_INPUT = false; if (INPUT_BUF.length > 0) setTimeout(flushInput, 40); }}
}}
function imgNormXY(e) {{
  const rect = document.getElementById('remoteScreen').getBoundingClientRect();
  return {{
    x: Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width))),
    y: Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)))
  }};
}}
const rImg = document.getElementById('remoteScreen');
rImg.addEventListener('mousemove', e => {{
  const now = Date.now();
  if (now - LAST_MOVE < 25) return;
  LAST_MOVE = now;
  const p = imgNormXY(e);
  queueInput({{type:'move', x:p.x, y:p.y}});
}});
rImg.addEventListener('mousedown', e => {{
  e.preventDefault();
  document.getElementById('viewerStage').focus();
  const p = imgNormXY(e);
  queueInput({{type:'down', x:p.x, y:p.y, button:e.button}});
}});
rImg.addEventListener('mouseup', e => {{
  const p = imgNormXY(e);
  queueInput({{type:'up', x:p.x, y:p.y, button:e.button}});
}});
rImg.addEventListener('contextmenu', e => e.preventDefault());
rImg.addEventListener('wheel', e => {{
  e.preventDefault();
  queueInput({{type:'wheel', delta: e.deltaY < 0 ? 120 : -120}});
}}, {{passive:false}});
const vStage = document.getElementById('viewerStage');
vStage.addEventListener('keydown', e => {{
  if (!VIEW_SESSION) return;
  e.preventDefault();
  queueInput({{type:'key', vk: e.keyCode || 0, down:true}});
}});
vStage.addEventListener('keyup', e => {{
  if (!VIEW_SESSION) return;
  queueInput({{type:'key', vk: e.keyCode || 0, down:false}});
}});

let ADMIN_USERS_CACHE = [];
let ADMIN_FILTER = 'all';
let ADMIN_TIMER = null;
function setAdminFilter(f) {{ ADMIN_FILTER = f; renderAdminUsers(); }}
function renderAdminUsers() {{
  const box = document.getElementById('adminUsers');
  const badge = document.getElementById('adminUsersBadge');
  if (!box) return;
  const all = ADMIN_USERS_CACHE || [];
  const liveCount = all.filter(u => u.presence === 'live').length;
  if (badge) {{
    badge.className = liveCount > 0 ? 'ok' : 'warn';
    badge.textContent = 'آنلاین: ' + liveCount + ' / کل: ' + all.length;
  }}
  const shown = ADMIN_FILTER === 'live' ? all.filter(u => u.presence === 'live') : all;
  if (shown.length === 0) {{
    box.innerHTML = '<div class="muted">' + (ADMIN_FILTER === 'live' ? 'کاربر آنلاینی یافت نشد.' : 'کاربری یافت نشد.') + '</div>';
    return;
  }}
  box.innerHTML = '<table style="width:100%;border-collapse:collapse;font-size:13px"><thead><tr><th style="text-align:right;padding:6px;border-bottom:1px solid #24334d">نام</th><th style="text-align:right;padding:6px;border-bottom:1px solid #24334d">ایمیل</th><th style="text-align:right;padding:6px;border-bottom:1px solid #24334d">شناسه ۱۲ رقمی</th><th style="text-align:right;padding:6px;border-bottom:1px solid #24334d">وضعیت</th><th style="text-align:right;padding:6px;border-bottom:1px solid #24334d">عملیات</th></tr></thead><tbody>' +
    shown.map(u => '<tr>' +
      '<td style="padding:6px;border-bottom:1px solid #24334d">' + esc(u.full_name||'—') + '</td>' +
      '<td style="padding:6px;border-bottom:1px solid #24334d;direction:ltr;text-align:right">' + esc(u.email||'—') + '</td>' +
      '<td style="padding:6px;border-bottom:1px solid #24334d"><code>' + esc(fmtId(u.public_id)) + '</code></td>' +
      '<td style="padding:6px;border-bottom:1px solid #24334d"><span class="' + (u.presence==='live'?'ok':'muted') + '">' + (u.presence==='live'?'آنلاین':'آفلاین') + '</span></td>' +
      '<td style="padding:6px;border-bottom:1px solid #24334d"><button class="' + (u.presence==='live'?'ok':'sec') + '" onclick="connectUserDirect(\'' + esc(u.public_id) + '\')">اتصال</button></td>' +
    '</tr>').join('') + '</tbody></table>';
}}
async function login() {{
  authOut.className = 'muted'; authOut.textContent = 'در حال ورود...';
  try {{
    const r = await fetch('/local/login', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      identifier: email.value, password: pass.value, device_fingerprint: 'nr-desktop'
    }})}});
    const d = await r.json();
    if (!r.ok) {{ authOut.className = 'err'; authOut.textContent = (d.error && d.error.message) || 'خطا در ورود'; return; }}
    TOKEN = d.access_token;
    const role = (d.account && d.account.role) || '';
    if (d.public_id) myId.textContent = fmtId(d.public_id);
    document.getElementById('btnLogout').classList.remove('hidden');
    authOut.className = 'ok'; authOut.textContent = 'ورود موفق بود: ' + ((d.account && d.account.email) || email.value) + (d.public_id ? (' | شناسه ثابت: ' + fmtId(d.public_id)) : '');
    if (['admin','reseller','root_admin'].includes(role)) {{
      document.getElementById('adminPanel').classList.remove('hidden');
      loadUsers();
      if (ADMIN_TIMER) clearInterval(ADMIN_TIMER);
      ADMIN_TIMER = setInterval(loadUsers, 4000);
    }}
    loadStatus();
  }} catch (e) {{ authOut.className = 'err'; authOut.textContent = e.message; }}
}}
async function logoutClient() {{
  TOKEN = '';
  if (ADMIN_TIMER) {{ clearInterval(ADMIN_TIMER); ADMIN_TIMER = null; }}
  document.getElementById('btnLogout').classList.add('hidden');
  authOut.className = 'muted'; authOut.textContent = 'از حساب خارج شدید (حالت مهمان فعال شد).';
  const r = await fetch('/local/logout', {{method:'POST'}});
  renderStatus(await r.json(), false);
}}
async function registerAcc() {{
  authOut.className = 'muted'; authOut.textContent = 'در حال ثبت‌نام...';
  try {{
    const r = await fetch('/local/register', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      full_name: regName.value, email: email.value, password: pass.value, admin_security_code: regAdminCode.value
    }})}});
    const d = await r.json();
    if (!r.ok) {{ authOut.className = 'err'; authOut.textContent = (d.error && d.error.message) || 'خطا در ثبت‌نام'; return; }}
    authOut.className = 'ok';
    authOut.textContent = (d.message || 'ثبت‌نام انجام شد.') + ' کد ۶ رقمی را در کادر «کد تأیید ۶ رقمی ایمیل» بالا وارد کنید.' + (d.dev_otp ? (' (کد تست: ' + d.dev_otp + ')') : '');
  }} catch (e) {{ authOut.className = 'err'; authOut.textContent = e.message; }}
}}
async function verifyEmailClient() {{
  authOut.className = 'muted'; authOut.textContent = 'در حال تأیید ایمیل...';
  try {{
    const r = await fetch('/local/verify-email', {{method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{
      email: email.value, code: verifyCode.value
    }})}});
    const d = await r.json();
    if (!r.ok) {{ authOut.className = 'err'; authOut.textContent = (d.error && d.error.message) || 'کد تأیید نامعتبر است'; return; }}
    if (d.public_id) myId.textContent = fmtId(d.public_id);
    authOut.className = 'ok';
    authOut.textContent = (d.message || 'ایمیل تأیید شد.') + (d.public_id ? (' | شناسه ۱۲ رقمی: ' + d.public_id) : '');
  }} catch (e) {{ authOut.className = 'err'; authOut.textContent = e.message; }}
}}
async function loadUsers() {{
  if (!TOKEN) {{ document.getElementById('adminUsers').textContent = 'ابتدا با حساب مدیر وارد شوید.'; return; }}
  try {{
    const r = await fetch('/local/users', {{cache:'no-store', headers:{{'Authorization':'Bearer '+TOKEN}}}});
    const d = await r.json();
    if (!r.ok) return;
    ADMIN_USERS_CACHE = d.items || [];
    renderAdminUsers();
  }} catch {{}}
}}
async function checkUpdate() {{
  const r = await fetch('/local/check-update');
  const d = await r.json();
  if (!r.ok) {{ alert((d.error && d.error.message) || 'خطا در بررسی آپدیت'); return; }}
  alert(d.update_available ? ('نسخه جدید موجود است: ' + d.latest.version) : 'شما روی آخرین نسخه هستید.');
}}
loadStatus();
setInterval(loadStatus, 2500);
</script></body></html>"##,
        ver = env!("CARGO_PKG_VERSION"),
    )
}
