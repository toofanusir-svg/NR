//! NR Zero-Knowledge Relay Server.
//!
//! Validates central-server-signed SessionTickets, pairs `supporter` <-> `supportee`
//! by `session_id`, and blindly forwards encrypted frames without inspecting content.

use nr_core::http::http_request;
use nr_core::now_unix_secs;
use nr_crypto::encoding::hex_encode;
use nr_crypto::hmac::hmac_sha256;
use nr_proto::json::{self, Json};
use nr_proto::{frame_flags, verify_ticket, RelayFrameHeader, RELAY_HEADER_LEN};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

type WaitingMap = Arc<Mutex<HashMap<String, TcpStream>>>;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut bind = std::env::var("NR_RELAY_BIND").unwrap_or_else(|_| "0.0.0.0:21117".to_owned());
    let mut node_code = std::env::var("NR_RELAY_CODE").unwrap_or_else(|_| "local-relay-01".to_owned());
    let mut region = std::env::var("NR_RELAY_REGION").unwrap_or_else(|_| "default".to_owned());
    let mut server_url = std::env::var("NR_SERVER_URL").ok();
    let mut ticket_secret = std::env::var("NR_TICKET_SECRET").unwrap_or_default();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                println!("nr-relay {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--bind" if i + 1 < args.len() => {
                bind = args[i + 1].clone();
                i += 1;
            }
            "--node-code" if i + 1 < args.len() => {
                node_code = args[i + 1].clone();
                i += 1;
            }
            "--region" if i + 1 < args.len() => {
                region = args[i + 1].clone();
                i += 1;
            }
            "--server-url" if i + 1 < args.len() => {
                server_url = Some(args[i + 1].clone());
                i += 1;
            }
            "--ticket-secret" if i + 1 < args.len() => {
                ticket_secret = args[i + 1].clone();
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    if ticket_secret.is_empty() {
        eprintln!("[nr-relay] ERROR: NR_TICKET_SECRET or --ticket-secret is required");
        std::process::exit(1);
    }

    let listener = TcpListener::bind(&bind).unwrap_or_else(|e| {
        eprintln!("[nr-relay] bind {bind} failed: {e}");
        std::process::exit(1);
    });
    println!(
        "[nr-relay] v{} ({node_code} / {region}) listening on {bind}",
        env!("CARGO_PKG_VERSION")
    );

    let waiting: WaitingMap = Arc::new(Mutex::new(HashMap::new()));
    let active_sessions = Arc::new(AtomicU64::new(0));
    let bytes_forwarded = Arc::new(AtomicU64::new(0));

    // Optional signed heartbeat reporter to central server
    if let Some(url) = server_url {
        let secret = ticket_secret.as_bytes().to_vec();
        let nc = node_code.clone();
        let rg = region.clone();
        let act = Arc::clone(&active_sessions);
        let byt = Arc::clone(&bytes_forwarded);
        thread::spawn(move || loop {
            let mut body = Json::obj();
            body.set("node_code", Json::from(nc.as_str()));
            body.set("region", Json::from(rg.as_str()));
            body.set("active_sessions", Json::from(act.load(Ordering::Relaxed)));
            body.set("bytes_forwarded", Json::from(byt.load(Ordering::Relaxed)));
            let payload = body.to_json_string();
            let sig = hex_encode(&hmac_sha256(&secret, payload.as_bytes()));
            let endpoint = format!("{}/api/v1/infra/relays/heartbeat", url.trim_end_matches('/'));
            let _ = send_signed_heartbeat(&endpoint, &payload, &sig);
            thread::sleep(Duration::from_secs(15));
        });
    }

    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        let wait = Arc::clone(&waiting);
        let secret = ticket_secret.as_bytes().to_vec();
        let nc = node_code.clone();
        let act = Arc::clone(&active_sessions);
        let byt = Arc::clone(&bytes_forwarded);
        thread::spawn(move || {
            handle_peer(stream, wait, &secret, &nc, act, byt);
        });
    }
}

fn handle_peer(
    mut stream: TcpStream,
    waiting: WaitingMap,
    secret: &[u8],
    node_code: &str,
    active_sessions: Arc<AtomicU64>,
    bytes_forwarded: Arc<AtomicU64>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut hdr_buf = [0u8; RELAY_HEADER_LEN];
    if stream.read_exact(&mut hdr_buf).is_err() {
        return;
    }
    let Ok(hdr) = RelayFrameHeader::decode(&hdr_buf) else {
        return;
    };
    if hdr.flags != frame_flags::RELAY_REGISTER_TICKET || hdr.payload_len > 8192 {
        return;
    }
    let mut payload = vec![0u8; hdr.payload_len as usize];
    if stream.read_exact(&mut payload).is_err() {
        return;
    }
    let Ok(text) = std::str::from_utf8(&payload) else { return };
    let Ok(ticket) = json::parse(text) else { return };

    let session_hex = hdr.session_hex();
    let role = ticket.get_str("role").unwrap_or("");
    let relay_id = ticket.get_str("relay_id").unwrap_or("");
    let expires_at = ticket.get_u64("expires_at").unwrap_or(0);
    let max_bps = ticket.get_u64("max_bps").unwrap_or(10_485_760);
    let sig = ticket.get_str("signature").unwrap_or("");

    if relay_id != node_code
        || !verify_ticket(secret, &session_hex, role, relay_id, expires_at, max_bps, sig, now_unix_secs())
    {
        let _ = stream.write_all(b"ERR");
        return;
    }

    // Attempt to pair with waiting peer of the same session_id
    let paired = {
        let mut map = waiting.lock().unwrap();
        if let Some(peer) = map.remove(&session_hex) {
            Some(peer)
        } else {
            map.insert(session_hex.clone(), stream.try_clone().unwrap());
            None
        }
    };

    if let Some(mut peer) = paired {
        let _ = stream.write_all(b"OK!");
        let _ = peer.write_all(b"OK!");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
        let _ = peer.set_read_timeout(Some(Duration::from_secs(120)));

        active_sessions.fetch_add(1, Ordering::Relaxed);
        let mut s_read = stream.try_clone().unwrap();
        let mut p_write = peer.try_clone().unwrap();
        let byt_a = Arc::clone(&bytes_forwarded);
        let t1 = thread::spawn(move || pump(&mut s_read, &mut p_write, byt_a));
        pump(&mut peer, &mut stream, bytes_forwarded);
        let _ = t1.join();
        active_sessions.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Blindly copies opaque E2EE bytes without ever parsing or decrypting content.
fn pump(from: &mut TcpStream, to: &mut TcpStream, counter: Arc<AtomicU64>) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
                counter.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }
}

fn send_signed_heartbeat(url: &str, json_body: &str, sig_hex: &str) -> Result<(), String> {
    if !url.starts_with("http://") {
        let _ = http_request("POST", url, None, Some(json_body.as_bytes()));
        return Ok(());
    }
    let stripped = url.strip_prefix("http://").unwrap();
    let (hp, path) = stripped.split_once('/').unwrap_or((stripped, ""));
    let addr = if hp.contains(':') { hp.to_owned() } else { format!("{hp}:80") };
    let mut s = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    write!(
        s,
        "POST /{path} HTTP/1.1\r\nHost: {hp}\r\nContent-Type: application/json\r\nX-NR-Relay-Sig: {sig_hex}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    )
    .map_err(|e| e.to_string())?;
    let _ = s.flush();
    Ok(())
}
