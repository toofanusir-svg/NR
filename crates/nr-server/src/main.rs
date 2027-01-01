//! NR Central Server binary (REST API, RFC 6455 WebSocket Signaling, Embedded Panel, Updates).

mod api;
mod store;
mod ui;

use crate::store::Store;
use nr_core::http::{http_request, read_request, HttpResponse};
use nr_core::ws::{read_frame, send_handshake_response, write_text_frame};
use nr_proto::json::{self, Json};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut bind = std::env::var("NR_SERVER_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_owned());
    let mut data_dir = PathBuf::from(
        std::env::var("NR_DATA_DIR").unwrap_or_else(|_| "./nr-data".to_owned()),
    );
    let mut ticket_secret = std::env::var("NR_TICKET_SECRET").ok();
    let mut check_update_url: Option<String> = None;
    let mut list_bans = false;
    let mut unban_target: Option<String> = None;
    let mut root_info = false;
    let mut reset_root_password: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                println!("nr-server {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--bind" if i + 1 < args.len() => {
                bind = args[i + 1].clone();
                i += 1;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 1;
            }
            "--ticket-secret" if i + 1 < args.len() => {
                ticket_secret = Some(args[i + 1].clone());
                i += 1;
            }
            "--check-update" if i + 1 < args.len() => {
                check_update_url = Some(args[i + 1].clone());
                i += 1;
            }
            "--list-bans" => {
                list_bans = true;
            }
            "--unban" if i + 1 < args.len() => {
                unban_target = Some(args[i + 1].clone());
                i += 1;
            }
            "--root-info" => {
                root_info = true;
            }
            "--reset-root-password" if i + 1 < args.len() => {
                reset_root_password = Some(args[i + 1].clone());
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    if root_info || reset_root_password.is_some() {
        let mut store = Store::load_or_init(&data_dir, ticket_secret).unwrap_or_else(|e| {
            eprintln!("[nr-server] failed to open store: {e}");
            std::process::exit(1);
        });
        if let Some(new_pass) = reset_root_password {
            if new_pass.len() < 10 {
                eprintln!("[nr-server] ERROR: root password must be at least 10 characters.");
                std::process::exit(1);
            }
            let hash = nr_crypto::password::hash_secret(&new_pass).unwrap_or_else(|e| {
                eprintln!("[nr-server] hash failed: {e}");
                std::process::exit(1);
            });
            let mut updated_email = String::new();
            for acc in store.array_mut("accounts") {
                if acc.get_str("role") == Some("root_admin") {
                    acc.set("password_hash", Json::from(hash.clone()));
                    acc.set("status", Json::from("active"));
                    acc.set("lockout_strikes", Json::from(0u32));
                    updated_email = acc.get_str("email").unwrap_or("root@nr.local").to_owned();
                    break;
                }
            }
            store.unban_target(&updated_email);
            store.audit(None, "cli", "root.password_reset", &updated_email, "cli", Json::obj());
            if let Err(e) = store.save() {
                eprintln!("[nr-server] failed to save store: {e}");
                std::process::exit(1);
            }
            println!("[nr-server] Root Admin password reset for {updated_email} (restart nr-server to reload in-memory store).");
            return;
        }
        for acc in store.array("accounts") {
            if acc.get_str("role") == Some("root_admin") {
                println!("Root Admin Email:  {}", acc.get_str("email").unwrap_or("-"));
                println!("Status:            {}", acc.get_str("status").unwrap_or("-"));
                break;
            }
        }
        if let Ok(env_raw) = std::fs::read_to_string("/etc/nr/nr.env") {
            for line in env_raw.lines() {
                if line.starts_with("NR_ROOT_PASSWORD=") {
                    println!("Initial Password (nr.env): {}", line.trim_start_matches("NR_ROOT_PASSWORD="));
                }
            }
        }
        println!("Note: store.json keeps only PBKDF2 hash; if changed via web panel, reset using --reset-root-password '<NewPass>'.");
        return;
    }

    if list_bans || unban_target.is_some() {
        let mut store = Store::load_or_init(&data_dir, ticket_secret).unwrap_or_else(|e| {
            eprintln!("[nr-server] failed to open store: {e}");
            std::process::exit(1);
        });
        if let Some(target) = unban_target {
            let count = store.unban_target(&target);
            store.audit(None, "cli", "security.unbanned", &target, "cli", Json::obj());
            if let Err(e) = store.save() {
                eprintln!("[nr-server] failed to save store: {e}");
                std::process::exit(1);
            }
            println!("[nr-server] Unbanned {count} entry/entries matching '{target}'.");
            return;
        }
        let now = nr_core::now_unix_secs();
        let bans = store.list_active_bans(now);
        if bans.is_empty() {
            println!("[nr-server] No active IP/account bans.");
            return;
        }
        println!("ID\tIP\tIDENTIFIER\tATTEMPTS\tSTATUS");
        for b in bans {
            let id = b.get_str("id").unwrap_or("-");
            let ip = b.get_str("ip").filter(|s| !s.is_empty()).unwrap_or("-");
            let ident = b.get_str("identifier").filter(|s| !s.is_empty()).unwrap_or("-");
            let att = b.get_u32("failed_attempts").unwrap_or(0);
            let status = if b.get_bool("is_permanent").unwrap_or(false) {
                "PERMANENT".to_owned()
            } else {
                let left = b.get_u64("locked_until").unwrap_or(0).saturating_sub(now);
                format!("LOCKED({left}s left)")
            };
            println!("{id}\t{ip}\t{ident}\t{att}\t{status}");
        }
        return;
    }

    if let Some(url) = check_update_url {
        let full = format!(
            "{}/api/v1/updates/check?target=server&platform=linux-x64&current_version={}",
            url.trim_end_matches('/'),
            env!("CARGO_PKG_VERSION")
        );
        match http_request("GET", &full, None, None) {
            Ok((status, body)) => {
                println!("HTTP {status}: {}", String::from_utf8_lossy(&body));
            }
            Err(e) => {
                eprintln!("update check failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let store = Store::load_or_init(&data_dir, ticket_secret).unwrap_or_else(|e| {
        eprintln!("[nr-server] failed to initialize store: {e}");
        std::process::exit(1);
    });
    let shared = Arc::new(Mutex::new(store));

    let listener = TcpListener::bind(&bind).unwrap_or_else(|e| {
        eprintln!("[nr-server] failed to bind {bind}: {e}");
        std::process::exit(1);
    });
    println!(
        "[nr-server] v{} listening on http://{bind} (panel: http://{bind}/panel)",
        env!("CARGO_PKG_VERSION")
    );

    // Optional built-in RFC 5389 STUN UDP listener for P2P NAT discovery / hole punching
    let stun_bind = std::env::var("NR_STUN_BIND").unwrap_or_else(|_| "0.0.0.0:21116".to_owned());
    thread::spawn(move || run_stun_server(&stun_bind));

    for incoming in listener.incoming() {
        let Ok(stream) = incoming else { continue };
        let st = Arc::clone(&shared);
        thread::spawn(move || handle_connection(stream, st));
    }
}

fn run_stun_server(bind: &str) {
    let sock = match std::net::UdpSocket::bind(bind) {
        Ok(s) => {
            println!("[nr-server] STUN/P2P NAT discovery listening on udp://{bind}");
            s
        }
        Err(e) => {
            eprintln!("[nr-server] STUN bind {bind} skipped: {e}");
            return;
        }
    };
    let mut buf = [0u8; 512];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Some(tx_id) = nr_core::stun::parse_binding_request(&buf[..n]) {
                    let resp = nr_core::stun::build_binding_response(&tx_id, src);
                    let _ = sock.send_to(&resp, src);
                }
            }
            Err(_) => {
                thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }
}

fn handle_connection(mut stream: TcpStream, store: Arc<Mutex<Store>>) {
    let req = match read_request(&mut stream, 16 * 1024 * 1024) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(_) => {
            let _ = HttpResponse::error(413, "PAYLOAD_TOO_LARGE", "درخواست بیش از حد مجاز است.")
                .write_to(&mut stream);
            return;
        }
    };

    // RFC 6455 WebSocket upgrade for Rendezvous & Signaling
    if req.path == "/ws/v1/signal"
        && req
            .header("upgrade")
            .map(|u| u.eq_ignore_ascii_case("websocket"))
            .unwrap_or(false)
    {
        if let Some(key) = req.header("sec-websocket-key") {
            if send_handshake_response(&mut stream, key).is_ok() {
                handle_ws_session(stream, store);
            }
            return;
        }
    }

    // Continuous MJPEG video stream endpoint (real-time push, zero Nginx buffering)
    if req.method == "GET" && req.path == "/api/v1/sessions/stream" {
        handle_mjpeg_stream(&mut stream, store, &req);
        return;
    }

    let resp = api::handle_request(&store, &req);
    let _ = resp.write_to(&mut stream);
}

fn handle_mjpeg_stream(
    stream: &mut TcpStream,
    store: Arc<Mutex<Store>>,
    req: &nr_core::http::HttpRequest,
) {
    use std::io::Write;
    use std::time::Duration;

    let sid = req.query_param("session_id").unwrap_or("").to_owned();
    let token = req.query_param("token").unwrap_or("").to_owned();
    let hub = Arc::clone(&store.lock().unwrap().hub);

    // Validate session & supporter token first
    {
        let h = hub.lock().unwrap();
        let Some(sess) = h.sessions.get(&sid) else {
            let _ = HttpResponse::error(404, "SESSION_NOT_FOUND", "نشست یافت نشد.").write_to(stream);
            return;
        };
        if !nr_crypto::constant_time_eq(sess.supporter_token.as_bytes(), token.as_bytes()) {
            let _ = HttpResponse::error(403, "INVALID_SESSION_TOKEN", "توکن نشست نامعتبر است.").write_to(stream);
            return;
        }
    }

    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let hdr = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: multipart/x-mixed-replace; boundary=nrframe\r\n",
        "Cache-Control: no-store, no-cache, must-revalidate\r\n",
        "Pragma: no-cache\r\n",
        "X-Accel-Buffering: no\r\n",
        "Access-Control-Allow-Origin: *\r\n",
        "Connection: close\r\n\r\n"
    );
    if stream.write_all(hdr.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let mut last_seq: u64 = 0;
    loop {
        let now = nr_core::now_unix_secs();
        let frame_opt = {
            let mut h = hub.lock().unwrap();
            let Some(sess) = h.sessions.get_mut(&sid) else {
                break;
            };
            if sess.state == "ended" || sess.state == "rejected" {
                break;
            }
            sess.updated_at = now;
            if !sess.frame_bytes.is_empty() && sess.frame_seq > last_seq {
                last_seq = sess.frame_seq;
                Some((sess.frame_content_type.clone(), sess.frame_bytes.clone(), sess.frame_seq))
            } else {
                None
            }
        };

        if let Some((ctype, bytes, seq)) = frame_opt {
            let part_hdr = format!(
                "--nrframe\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nX-NR-Frame-Seq: {seq}\r\n\r\n",
                bytes.len()
            );
            if stream.write_all(part_hdr.as_bytes()).is_err()
                || stream.write_all(&bytes).is_err()
                || stream.write_all(b"\r\n").is_err()
                || stream.flush().is_err()
            {
                break;
            }
        } else {
            thread::sleep(Duration::from_millis(16));
        }
    }
}

fn handle_ws_session(mut stream: TcpStream, store: Arc<Mutex<Store>>) {
    let mut authed_account: Option<String> = None;
    let mut device_uid: Option<String> = None;

    while let Ok(Some((opcode, payload))) = read_frame(&mut stream) {
        if opcode == 0x08 {
            break; // close
        }
        if opcode != 0x01 {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&payload) else { continue };
        let Ok(msg) = json::parse(text) else { continue };
        let mtype = msg.get_str("type").unwrap_or("");

        match mtype {
            "auth" => {
                let tok = msg.get_str("access_token").unwrap_or("");
                device_uid = msg.get_str("device_uid").map(|s| s.to_owned());
                let s = store.lock().unwrap();
                if let Some((aid, _role)) = s.verify_access_token(tok) {
                    authed_account = Some(aid.clone());
                    let pid = s
                        .array("users")
                        .iter()
                        .find(|u| u.get_str("account_id") == Some(&aid))
                        .and_then(|u| u.get_str("public_id"))
                        .unwrap_or("")
                        .to_owned();
                    let min_ver = s
                        .data
                        .get("settings")
                        .and_then(|st| st.get_str("min_supported_version_windows"))
                        .unwrap_or("0.1.0")
                        .to_owned();
                    drop(s);
                    let mut reply = Json::obj();
                    reply.set("type", Json::from("auth.ok"));
                    reply.set("public_id", Json::from(pid));
                    reply.set("min_supported_version", Json::from(min_ver));
                    let _ = write_text_frame(&mut stream, &reply.to_json_string());
                } else {
                    let mut reply = Json::obj();
                    reply.set("type", Json::from("auth.error"));
                    let _ = write_text_frame(&mut stream, &reply.to_json_string());
                    break;
                }
            }
            "heartbeat" if authed_account.is_some() => {
                let now = nr_core::now_unix_secs();
                if let Some(duid) = &device_uid {
                    let mut s = store.lock().unwrap();
                    for d in s.array_mut("devices") {
                        if d.get_str("device_uid") == Some(duid) {
                            d.set("last_seen_at", Json::from(now));
                        }
                    }
                }
                let mut reply = Json::obj();
                reply.set("type", Json::from("heartbeat.ack"));
                reply.set("server_time", Json::from(now));
                let _ = write_text_frame(&mut stream, &reply.to_json_string());
            }
            _ => {}
        }
    }
}
