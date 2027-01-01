//! Client-side P2P NAT Traversal (STUN + UDP Hole Punching) & E2EE RDP Tunnel.
//!
//! Solves shared NAT / CGNAT where multiple clients share a single public IP:
//! - Discovers reflexive `ip:port` via RFC 5389 STUN on the *exact* UDP socket used for punching.
//! - Exchanges candidates + per-session ChaCha20-Poly1305 key via central server HTTPS signaling.
//! - Punches direct LAN or public UDP holes with live RTT measurement.
//! - Falls back transparently to encrypted server relay if symmetric NAT blocks direct UDP.
//! - Provides a zero-config E2EE loopback TCP tunnel for native Windows RDP (`mstsc.exe`).

use nr_core::p2p::{
    decode_frame_chunk, encode_frame_chunks, make_nonce, msg_type, open_packet, seal_packet,
    FrameReassembler,
};
use nr_core::stun::{discover_mapped_addr, is_private_ip};
use nr_crypto::chacha20_poly1305;
use nr_crypto::encoding::{base64_decode, base64_encode, hex_decode};
use nr_proto::json::{self, Json};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn parse_key_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex_decode(hex.trim()).ok()?;
    bytes.try_into().ok()
}

fn server_host_only(server_url: &str) -> String {
    server_url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_owned()
}

fn random_tx_id() -> [u8; 12] {
    let mut tx = [0u8; 12];
    if let Ok(b) = nr_crypto::rand::random_bytes(12) {
        tx.copy_from_slice(&b);
    } else {
        let t = now_ms().to_be_bytes();
        tx[0..8].copy_from_slice(&t);
    }
    tx
}

pub struct P2pSession {
    pub session_id: String,
    dir_tag: u32,
    socket: UdpSocket,
    key: Mutex<Option<[u8; 32]>>,
    peer_addr: Mutex<Option<SocketAddr>>,
    mode: Mutex<String>,
    rtt_ms: AtomicU32,
    last_rx_ms: AtomicU64,
    send_counter: AtomicU64,
    frame_seq_tx: AtomicU32,
    latest_frame: Mutex<Option<(u64, u16, u16, Vec<u8>)>>,
    incoming_input: Mutex<VecDeque<Json>>,
    incoming_control: Mutex<VecDeque<Json>>,
    local_candidates: Mutex<Vec<String>>,
    peer_candidates: Mutex<Vec<SocketAddr>>,
    stop: Arc<AtomicBool>,
    // Tunnel state (for RDP proxy)
    pub rdp_local_port: AtomicU32,
    pub rdp_active_conns: AtomicU32,
    pub rdp_bytes_tx: AtomicU64,
    pub rdp_bytes_rx: AtomicU64,
    pub rdp_status: Mutex<String>,
    tunnel_started: AtomicBool,
    tunnel_out: Mutex<VecDeque<Json>>,
    tunnel_tx_counter: AtomicU64,
}

impl P2pSession {
    pub fn start(
        server_url: String,
        insecure: bool,
        session_id: String,
        token: String,
        is_supporter: bool,
        lan_ip: String,
        stop: Arc<AtomicBool>,
    ) -> Result<Arc<Self>, String> {
        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("UDP bind failed: {e}"))?;
        let local_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
        let _ = socket.set_read_timeout(Some(Duration::from_millis(80)));

        let mut initial_cands = Vec::new();
        if !lan_ip.is_empty() && local_port > 0 {
            initial_cands.push(format!("{lan_ip}:{local_port}"));
        }

        let me = Arc::new(Self {
            session_id: session_id.clone(),
            dir_tag: if is_supporter { 1 } else { 2 },
            socket,
            key: Mutex::new(None),
            peer_addr: Mutex::new(None),
            mode: Mutex::new("p2p_probing".to_owned()),
            rtt_ms: AtomicU32::new(0),
            last_rx_ms: AtomicU64::new(0),
            send_counter: AtomicU64::new(1),
            frame_seq_tx: AtomicU32::new(1),
            latest_frame: Mutex::new(None),
            incoming_input: Mutex::new(VecDeque::new()),
            incoming_control: Mutex::new(VecDeque::new()),
            local_candidates: Mutex::new(initial_cands),
            peer_candidates: Mutex::new(Vec::new()),
            stop: Arc::clone(&stop),
            rdp_local_port: AtomicU32::new(0),
            rdp_active_conns: AtomicU32::new(0),
            rdp_bytes_tx: AtomicU64::new(0),
            rdp_bytes_rx: AtomicU64::new(0),
            rdp_status: Mutex::new(String::new()),
            tunnel_started: AtomicBool::new(false),
            tunnel_out: Mutex::new(VecDeque::new()),
            tunnel_tx_counter: AtomicU64::new(1),
        });

        // Initial STUN discovery + Signaling + Hole-punching orchestrator thread
        let sig_me = Arc::clone(&me);
        let sig_url = server_url.clone();
        let sig_sid = session_id.clone();
        let sig_tok = token.clone();
        thread::spawn(move || {
            let stun_port = 21116u16;
            let host = server_host_only(&sig_url);
            // 1) Try NR central server built-in STUN first (best for LAN / self-hosted)
            let mut found_reflexive = false;
            if !host.is_empty() {
                if let Ok(mut addrs) = (host.as_str(), stun_port).to_socket_addrs() {
                    if let Some(sa) = addrs.next() {
                        let tx = random_tx_id();
                        if let Some(mapped) = discover_mapped_addr(
                            &sig_me.socket,
                            sa,
                            &tx,
                            Duration::from_millis(650),
                        ) {
                            sig_me.add_local_candidate(mapped.to_string());
                            found_reflexive = true;
                        }
                    }
                }
            }
            // 2) Fallback STUN (for clients behind public Internet CGNAT when server UDP isn't forwarded)
            if !found_reflexive {
                for stun_host in ["stun.cloudflare.com:3478", "stun.l.google.com:19302"] {
                    if let Ok(mut addrs) = stun_host.to_socket_addrs() {
                        if let Some(sa) = addrs.next() {
                            let tx = random_tx_id();
                            if let Some(mapped) = discover_mapped_addr(
                                &sig_me.socket,
                                sa,
                                &tx,
                                Duration::from_millis(750),
                            ) {
                                sig_me.add_local_candidate(mapped.to_string());
                                break;
                            }
                        }
                    }
                }
            }

            let start_at = Instant::now();
            while !sig_me.stop.load(Ordering::Relaxed) {
                let cands = sig_me.local_candidates.lock().unwrap().clone();
                let cur_mode = sig_me.mode.lock().unwrap().clone();
                let cur_rtt = sig_me.rtt_ms.load(Ordering::Relaxed);
                let mut body = Json::obj();
                body.set("session_id", Json::from(sig_sid.as_str()));
                body.set("token", Json::from(sig_tok.as_str()));
                body.set(
                    "candidates",
                    Json::Array(cands.into_iter().map(Json::from).collect()),
                );
                body.set("mode", Json::from(cur_mode.as_str()));
                body.set("rtt_ms", Json::from(cur_rtt));

                let url = format!("{sig_url}/api/v1/sessions/p2p/signal");
                if let Ok((200, resp)) = crate::curl_request(
                    "POST",
                    &url,
                    None,
                    Some(&body.to_json_string()),
                    insecure,
                ) {
                    if let Ok(j) = json::parse(&String::from_utf8_lossy(&resp)) {
                        if let Some(khex) = j.get_str("p2p_key") {
                            if let Some(k) = parse_key_hex(khex) {
                                let mut kl = sig_me.key.lock().unwrap();
                                if kl.is_none() {
                                    *kl = Some(k);
                                }
                            }
                        }
                        if let Some(arr) = j.get("peer_candidates").and_then(Json::as_array) {
                            let mut parsed = Vec::new();
                            for item in arr {
                                if let Some(s) = item.as_str() {
                                    if let Ok(sa) = s.trim().parse::<SocketAddr>() {
                                        if !parsed.contains(&sa) {
                                            parsed.push(sa);
                                        }
                                    }
                                }
                            }
                            if !parsed.is_empty() {
                                *sig_me.peer_candidates.lock().unwrap() = parsed;
                            }
                        }
                        let st = j.get_str("state").unwrap_or("active");
                        if st == "ended" || st == "rejected" {
                            sig_me.stop.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }

                // Mark relay fallback gracefully after 4.5s if hole punching hasn't succeeded yet
                if !sig_me.is_direct_connected() && start_at.elapsed() >= Duration::from_millis(4500) {
                    let mut m = sig_me.mode.lock().unwrap();
                    if *m == "p2p_probing" {
                        *m = "relay_fallback".to_owned();
                    }
                }

                let sleep_ms = if sig_me.is_direct_connected() { 3500 } else { 1100 };
                thread::sleep(Duration::from_millis(sleep_ms));
            }
        });

        // Hole-punching & keepalive ping sender thread
        let ping_me = Arc::clone(&me);
        thread::spawn(move || {
            while !ping_me.stop.load(Ordering::Relaxed) {
                let key_opt = *ping_me.key.lock().unwrap();
                if let Some(key) = key_opt {
                    let now = now_ms();
                    let connected = ping_me.is_direct_connected();
                    if connected {
                        let last = ping_me.last_rx_ms.load(Ordering::Relaxed);
                        if now.saturating_sub(last) > 6500 {
                            *ping_me.peer_addr.lock().unwrap() = None;
                            *ping_me.mode.lock().unwrap() = "relay_fallback".to_owned();
                            ping_me.rtt_ms.store(0, Ordering::Relaxed);
                        } else if let Some(addr) = *ping_me.peer_addr.lock().unwrap() {
                            let ts_bytes = now.to_be_bytes();
                            let nonce = make_nonce(
                                ping_me.dir_tag,
                                ping_me.send_counter.fetch_add(1, Ordering::Relaxed),
                            );
                            let pkt = seal_packet(&key, msg_type::PUNCH_PING, &nonce, &ts_bytes);
                            let _ = ping_me.socket.send_to(&pkt, addr);
                        }
                    } else {
                        let cands = ping_me.peer_candidates.lock().unwrap().clone();
                        for addr in cands {
                            let ts_bytes = now.to_be_bytes();
                            let nonce = make_nonce(
                                ping_me.dir_tag,
                                ping_me.send_counter.fetch_add(1, Ordering::Relaxed),
                            );
                            let pkt = seal_packet(&key, msg_type::PUNCH_PING, &nonce, &ts_bytes);
                            let _ = ping_me.socket.send_to(&pkt, addr);
                        }
                    }
                }
                let sleep_ms = if ping_me.is_direct_connected() {
                    1500
                } else {
                    let cur = ping_me.mode.lock().unwrap().clone();
                    if cur == "relay_fallback" { 1500 } else { 180 }
                };
                thread::sleep(Duration::from_millis(sleep_ms));
            }
        });

        // Encrypted UDP receive loop
        let rx_me = Arc::clone(&me);
        thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut reasm = FrameReassembler::default();
            while !rx_me.stop.load(Ordering::Relaxed) {
                match rx_me.socket.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        let key_opt = *rx_me.key.lock().unwrap();
                        let Some(key) = key_opt else { continue };
                        let Some((kind, payload)) = open_packet(&key, &buf[..n]) else {
                            continue;
                        };
                        let now = now_ms();
                        rx_me.last_rx_ms.store(now, Ordering::Relaxed);
                        rx_me.mark_peer_connected(src);

                        match kind {
                            msg_type::PUNCH_PING => {
                                if payload.len() >= 8 {
                                    let nonce = make_nonce(
                                        rx_me.dir_tag,
                                        rx_me.send_counter.fetch_add(1, Ordering::Relaxed),
                                    );
                                    let pong =
                                        seal_packet(&key, msg_type::PUNCH_PONG, &nonce, &payload[..8]);
                                    let _ = rx_me.socket.send_to(&pong, src);
                                }
                            }
                            msg_type::PUNCH_PONG => {
                                if payload.len() >= 8 {
                                    let sent = u64::from_be_bytes(payload[..8].try_into().unwrap());
                                    let rtt = now.saturating_sub(sent).min(60_000) as u32;
                                    rx_me.rtt_ms.store(rtt, Ordering::Relaxed);
                                }
                            }
                            msg_type::FRAME_CHUNK => {
                                if let Some(chunk) = decode_frame_chunk(&payload) {
                                    if let Some((seq, w, h, full_jpeg)) = reasm.push(chunk) {
                                        *rx_me.latest_frame.lock().unwrap() =
                                            Some((seq as u64, w, h, full_jpeg));
                                    }
                                }
                            }
                            msg_type::INPUT_JSON => {
                                if let Ok(txt) = std::str::from_utf8(&payload) {
                                    if let Ok(j) = json::parse(txt) {
                                        if let Some(arr) = j.as_array() {
                                            let mut q = rx_me.incoming_input.lock().unwrap();
                                            for ev in arr {
                                                if q.len() >= 200 {
                                                    q.pop_front();
                                                }
                                                q.push_back(ev.clone());
                                            }
                                        }
                                    }
                                }
                            }
                            msg_type::CONTROL_JSON => {
                                if let Ok(txt) = std::str::from_utf8(&payload) {
                                    if let Ok(j) = json::parse(txt) {
                                        let mut q = rx_me.incoming_control.lock().unwrap();
                                        if q.len() >= 64 {
                                            q.pop_front();
                                        }
                                        q.push_back(j);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => {
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        });

        // If host (supportee), automatically start E2EE RDP loopback bridge to 127.0.0.1:3389
        if !is_supporter {
            me.start_tunnel_pump(server_url, insecure, session_id, token, false, 0);
        }

        Ok(me)
    }

    fn add_local_candidate(&self, cand: String) {
        let mut cands = self.local_candidates.lock().unwrap();
        if !cands.contains(&cand) && cands.len() < 16 {
            cands.push(cand);
        }
    }

    fn mark_peer_connected(&self, src: SocketAddr) {
        let mut pa = self.peer_addr.lock().unwrap();
        if *pa != Some(src) {
            *pa = Some(src);
        }
        drop(pa);
        let mut m = self.mode.lock().unwrap();
        *m = if is_private_ip(src.ip()) {
            "direct_lan".to_owned()
        } else {
            "direct_udp".to_owned()
        };
    }

    pub fn is_direct_connected(&self) -> bool {
        let last = self.last_rx_ms.load(Ordering::Relaxed);
        last > 0
            && now_ms().saturating_sub(last) <= 6500
            && self.peer_addr.lock().unwrap().is_some()
    }

    pub fn mode_string(&self) -> String {
        self.mode.lock().unwrap().clone()
    }

    pub fn rtt_ms(&self) -> u32 {
        self.rtt_ms.load(Ordering::Relaxed)
    }

    pub fn status_json(&self) -> Json {
        let mode = self.mode_string();
        let connected = self.is_direct_connected();
        let peer_str = self
            .peer_addr
            .lock()
            .unwrap()
            .map(|a| a.to_string())
            .unwrap_or_default();
        let mut o = Json::obj();
        o.set("session_id", Json::from(self.session_id.clone()));
        o.set("mode", Json::from(mode));
        o.set("connected", Json::from(connected));
        o.set("rtt_ms", Json::from(self.rtt_ms()));
        o.set("peer_endpoint", Json::from(peer_str));
        o.set("rdp_local_port", Json::from(self.rdp_local_port.load(Ordering::Relaxed)));
        o.set("rdp_active_conns", Json::from(self.rdp_active_conns.load(Ordering::Relaxed)));
        o.set("rdp_bytes_tx", Json::from(self.rdp_bytes_tx.load(Ordering::Relaxed)));
        o.set("rdp_bytes_rx", Json::from(self.rdp_bytes_rx.load(Ordering::Relaxed)));
        o.set("rdp_status", Json::from(self.rdp_status.lock().unwrap().clone()));
        o
    }

    pub fn send_frame_jpeg(&self, w: u32, h: u32, jpeg: &[u8]) -> bool {
        if !self.is_direct_connected() {
            return false;
        }
        let (Some(key), Some(addr)) = (*self.key.lock().unwrap(), *self.peer_addr.lock().unwrap())
        else {
            return false;
        };
        let seq = self.frame_seq_tx.fetch_add(1, Ordering::Relaxed);
        let chunks = encode_frame_chunks(seq, w.min(u16::MAX as u32) as u16, h.min(u16::MAX as u32) as u16, jpeg);
        if chunks.is_empty() {
            return false;
        }
        for (i, payload) in chunks.iter().enumerate() {
            let nonce = make_nonce(self.dir_tag, self.send_counter.fetch_add(1, Ordering::Relaxed));
            let pkt = seal_packet(&key, msg_type::FRAME_CHUNK, &nonce, payload);
            if self.socket.send_to(&pkt, addr).is_err() {
                return false;
            }
            // Tiny pacing every 10 datagrams prevents Windows/NAT UDP queue drops on large frames
            if i % 10 == 9 {
                thread::sleep(Duration::from_micros(350));
            }
        }
        true
    }

    pub fn send_input_events(&self, events_array_json: &str) -> bool {
        if !self.is_direct_connected() {
            return false;
        }
        let (Some(key), Some(addr)) = (*self.key.lock().unwrap(), *self.peer_addr.lock().unwrap())
        else {
            return false;
        };
        let bytes = events_array_json.as_bytes();
        if bytes.is_empty() || bytes.len() > 1400 {
            return false;
        }
        let nonce = make_nonce(self.dir_tag, self.send_counter.fetch_add(1, Ordering::Relaxed));
        let pkt = seal_packet(&key, msg_type::INPUT_JSON, &nonce, bytes);
        self.socket.send_to(&pkt, addr).is_ok()
    }

    pub fn latest_frame_after(&self, after_seq: u64) -> Option<(u64, u16, u16, Vec<u8>)> {
        let guard = self.latest_frame.lock().unwrap();
        if let Some((seq, w, h, ref bytes)) = *guard {
            if seq > after_seq && !bytes.is_empty() {
                return Some((seq, w, h, bytes.clone()));
            }
        }
        None
    }

    pub fn send_control_json(&self, json_str: &str) -> bool {
        if !self.is_direct_connected() {
            return false;
        }
        let (Some(key), Some(addr)) = (*self.key.lock().unwrap(), *self.peer_addr.lock().unwrap())
        else {
            return false;
        };
        let bytes = json_str.as_bytes();
        if bytes.is_empty() || bytes.len() > 1400 {
            return false;
        }
        let nonce = make_nonce(self.dir_tag, self.send_counter.fetch_add(1, Ordering::Relaxed));
        let pkt = seal_packet(&key, msg_type::CONTROL_JSON, &nonce, bytes);
        self.socket.send_to(&pkt, addr).is_ok()
    }

    pub fn pop_input_events(&self) -> Vec<Json> {
        self.incoming_input.lock().unwrap().drain(..).collect()
    }

    pub fn pop_control_events(&self) -> Vec<Json> {
        self.incoming_control.lock().unwrap().drain(..).collect()
    }

    fn encrypt_tunnel_b64(&self, plain: &[u8]) -> Option<(String, String)> {
        let key = (*self.key.lock().unwrap())?;
        let ctr = self.tunnel_tx_counter.fetch_add(1, Ordering::Relaxed);
        let nonce = make_nonce(self.dir_tag + 10, ctr);
        let ct = chacha20_poly1305::encrypt(&key, &nonce, b"NR-RDP-TUN", plain);
        Some((base64_encode(&nonce), base64_encode(&ct)))
    }

    fn decrypt_tunnel_b64(&self, nonce_b64: &str, data_b64: &str) -> Option<Vec<u8>> {
        let key = (*self.key.lock().unwrap())?;
        let nb = base64_decode(nonce_b64).ok()?;
        let nonce: [u8; 12] = nb.try_into().ok()?;
        let ct = base64_decode(data_b64).ok()?;
        chacha20_poly1305::decrypt(&key, &nonce, b"NR-RDP-TUN", &ct).ok()
    }

    fn enqueue_tunnel(&self, conn_id: u32, op: &str, data: Option<&[u8]>) {
        let mut pkt = Json::obj();
        pkt.set("conn_id", Json::from(conn_id));
        pkt.set("op", Json::from(op));
        if let Some(bytes) = data {
            if let Some((n_b64, d_b64)) = self.encrypt_tunnel_b64(bytes) {
                pkt.set("n", Json::from(n_b64));
                pkt.set("d", Json::from(d_b64));
                self.rdp_bytes_tx.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            } else {
                return;
            }
        }
        let mut q = self.tunnel_out.lock().unwrap();
        if q.len() >= 2048 {
            q.pop_front();
        }
        q.push_back(pkt);
    }

    /// Starts the zero-config E2EE loopback TCP tunnel for RDP.
    /// - Viewer (`is_viewer = true`): binds `127.0.0.1:preferred_port` (default 3390 or free port).
    /// - Host (`is_viewer = false`): bridges incoming `open` requests to local `127.0.0.1:3389`.
    pub fn start_rdp_viewer(
        self: &Arc<Self>,
        server_url: String,
        insecure: bool,
        session_id: String,
        token: String,
        preferred_port: u16,
    ) -> Result<u16, String> {
        if self.tunnel_started.load(Ordering::Relaxed) {
            let p = self.rdp_local_port.load(Ordering::Relaxed) as u16;
            if p > 0 {
                return Ok(p);
            }
        }
        let bind_port = if preferred_port == 0 { 3390 } else { preferred_port };
        let listener = TcpListener::bind(("127.0.0.1", bind_port))
            .or_else(|_| TcpListener::bind("127.0.0.1:0"))
            .map_err(|e| format!("باز کردن پورت لوکال پروکسی RDP ناموفق بود: {e}"))?;
        let actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        self.rdp_local_port.store(actual_port as u32, Ordering::Relaxed);
        *self.rdp_status.lock().unwrap() = format!("تونل رمزنگاری‌شده روی 127.0.0.1:{actual_port} آماده است");

        self.start_tunnel_pump(server_url, insecure, session_id, token, true, actual_port);

        let me = Arc::clone(self);
        thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let next_id = AtomicU32::new(1);
            while !me.stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_nonblocking(false);
                        let cid = next_id.fetch_add(1, Ordering::Relaxed);
                        me.rdp_active_conns.fetch_add(1, Ordering::Relaxed);
                        *me.rdp_status.lock().unwrap() =
                            format!("mstsc.exe متصل شد (تونل رمزنگاری‌شده #{cid})");
                        me.enqueue_tunnel(cid, "open", None);
                        // Register writer + spawn reader for this accepted mstsc socket
                        if let Ok(writer) = stream.try_clone() {
                            me.register_and_pump_tcp(cid, stream, writer);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(40));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(actual_port)
    }

    fn register_and_pump_tcp(self: &Arc<Self>, cid: u32, mut reader: TcpStream, writer: TcpStream) {
        let map_slot = TUNNEL_CONNS
            .get_or_init(|| Mutex::new(HashMap::new()));
        map_slot
            .lock()
            .unwrap()
            .insert(format!("{}:{cid}", self.session_id), writer);

        let me = Arc::clone(self);
        thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            loop {
                if me.stop.load(Ordering::Relaxed) {
                    break;
                }
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        me.enqueue_tunnel(cid, "data", Some(&buf[..n]));
                    }
                }
            }
            me.enqueue_tunnel(cid, "close", None);
            map_slot
                .lock()
                .unwrap()
                .remove(&format!("{}:{cid}", me.session_id));
            me.rdp_active_conns.fetch_sub(1, Ordering::Relaxed);
        });
    }

    fn start_tunnel_pump(
        self: &Arc<Self>,
        server_url: String,
        insecure: bool,
        session_id: String,
        token: String,
        is_viewer: bool,
        _port: u16,
    ) {
        if self.tunnel_started.swap(true, Ordering::Relaxed) {
            return;
        }

        // Outbound batch uploader
        let tx_me = Arc::clone(self);
        let tx_url = server_url.clone();
        let tx_sid = session_id.clone();
        let tx_tok = token.clone();
        thread::spawn(move || {
            while !tx_me.stop.load(Ordering::Relaxed) {
                let batch: Vec<Json> = {
                    let mut q = tx_me.tunnel_out.lock().unwrap();
                    let mut v = Vec::new();
                    while v.len() < 24 {
                        if let Some(p) = q.pop_front() {
                            v.push(p);
                        } else {
                            break;
                        }
                    }
                    v
                };
                if !batch.is_empty() {
                    let mut body = Json::obj();
                    body.set("session_id", Json::from(tx_sid.as_str()));
                    body.set("token", Json::from(tx_tok.as_str()));
                    body.set("packets", Json::Array(batch));
                    let url = format!("{tx_url}/api/v1/sessions/tunnel");
                    let _ = crate::curl_request(
                        "POST",
                        &url,
                        None,
                        Some(&body.to_json_string()),
                        insecure,
                    );
                } else {
                    thread::sleep(Duration::from_millis(12));
                }
            }
        });

        // Inbound long-poller
        let rx_me = Arc::clone(self);
        thread::spawn(move || {
            let map_slot = TUNNEL_CONNS.get_or_init(|| Mutex::new(HashMap::new()));
            while !rx_me.stop.load(Ordering::Relaxed) {
                let wait = if rx_me.rdp_active_conns.load(Ordering::Relaxed) > 0 { 180 } else { 400 };
                let url = format!(
                    "{server_url}/api/v1/sessions/tunnel?session_id={session_id}&token={token}&wait_ms={wait}"
                );
                if let Ok((200, body)) = crate::curl_request("GET", &url, None, None, insecure) {
                    if let Ok(j) = json::parse(&String::from_utf8_lossy(&body)) {
                        let st = j.get_str("state").unwrap_or("active");
                        if st == "ended" || st == "rejected" {
                            break;
                        }
                        if let Some(pkts) = j.get("packets").and_then(Json::as_array) {
                            for p in pkts {
                                let cid = p.get_u32("conn_id").unwrap_or(0);
                                let op = p.get_str("op").unwrap_or("");
                                let key = format!("{}:{cid}", rx_me.session_id);
                                match op {
                                    "open" if !is_viewer => {
                                        match TcpStream::connect("127.0.0.1:3389") {
                                            Ok(sock) => {
                                                let _ = sock.set_nodelay(true);
                                                if let Ok(writer) = sock.try_clone() {
                                                    rx_me.rdp_active_conns.fetch_add(1, Ordering::Relaxed);
                                                    *rx_me.rdp_status.lock().unwrap() =
                                                        format!("اتصال RDP ورودی رمزنگاری‌شده (#{cid})");
                                                    rx_me.register_and_pump_tcp(cid, sock, writer);
                                                }
                                            }
                                            Err(e) => {
                                                *rx_me.rdp_status.lock().unwrap() =
                                                    format!("پورت 3389 لوکال باز نیست (Remote Desktop را فعال کنید): {e}");
                                                rx_me.enqueue_tunnel(cid, "close", None);
                                            }
                                        }
                                    }
                                    "data" => {
                                        let nb = p.get_str("n").unwrap_or("");
                                        let db = p.get_str("d").unwrap_or("");
                                        if let Some(plain) = rx_me.decrypt_tunnel_b64(nb, db) {
                                            rx_me.rdp_bytes_rx.fetch_add(plain.len() as u64, Ordering::Relaxed);
                                            let mut write_ok = false;
                                            if let Some(mut s) = map_slot.lock().unwrap().get(&key).and_then(|s| s.try_clone().ok()) {
                                                write_ok = s.write_all(&plain).is_ok() && s.flush().is_ok();
                                            }
                                            if !write_ok {
                                                map_slot.lock().unwrap().remove(&key);
                                            }
                                        }
                                    }
                                    "close" => {
                                        if let Some(s) = map_slot.lock().unwrap().remove(&key) {
                                            let _ = s.shutdown(std::net::Shutdown::Both);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                } else {
                    thread::sleep(Duration::from_millis(200));
                }
            }
            // Cleanup any leftover sockets for this session
            let prefix = format!("{}:", rx_me.session_id);
            map_slot.lock().unwrap().retain(|k, _| !k.starts_with(&prefix));
        });
    }
}

static TUNNEL_CONNS: std::sync::OnceLock<Mutex<HashMap<String, TcpStream>>> =
    std::sync::OnceLock::new();
