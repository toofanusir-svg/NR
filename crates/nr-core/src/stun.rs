//! Minimal pure-Rust RFC 5389 STUN Binding client & responder.
//!
//! Enables peers behind shared NAT / CGNAT to discover their reflexive
//! public `ip:port` endpoint directly from the UDP socket used for P2P hole punching.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Build a 20-byte RFC 5389 STUN Binding Request.
pub fn build_binding_request(tx_id: &[u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(tx_id);
    pkt
}

/// Parse an RFC 5389 STUN Binding Request and return its 12-byte transaction ID.
pub fn parse_binding_request(buf: &[u8]) -> Option<[u8; 12]> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if msg_type != STUN_BINDING_REQUEST || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&buf[8..20]);
    Some(tx_id)
}

/// Build a STUN Binding Success Response with `XOR-MAPPED-ADDRESS`.
pub fn build_binding_response(tx_id: &[u8; 12], mapped: SocketAddr) -> Vec<u8> {
    let mut attr = Vec::with_capacity(24);
    attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    let xport = mapped.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);

    match mapped.ip() {
        IpAddr::V4(ip) => {
            attr.extend_from_slice(&8u16.to_be_bytes());
            attr.push(0);
            attr.push(0x01); // IPv4
            attr.extend_from_slice(&xport.to_be_bytes());
            let xip = u32::from_be_bytes(ip.octets()) ^ STUN_MAGIC_COOKIE;
            attr.extend_from_slice(&xip.to_be_bytes());
        }
        IpAddr::V6(ip) => {
            attr.extend_from_slice(&20u16.to_be_bytes());
            attr.push(0);
            attr.push(0x02); // IPv6
            attr.extend_from_slice(&xport.to_be_bytes());
            let octets = ip.octets();
            let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&cookie_bytes);
            mask[4..16].copy_from_slice(tx_id);
            for i in 0..16 {
                attr.push(octets[i] ^ mask[i]);
            }
        }
    }

    let mut resp = Vec::with_capacity(20 + attr.len());
    resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    resp.extend_from_slice(tx_id);
    resp.extend_from_slice(&attr);
    resp
}

/// Parse an RFC 5389 STUN Binding Response and extract the mapped `SocketAddr`.
pub fn parse_binding_response(buf: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if msg_type != STUN_BINDING_RESPONSE || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    if &buf[8..20] != expected_tx_id {
        return None;
    }
    let end = (20 + msg_len).min(buf.len());
    let mut off = 20;
    let mut fallback: Option<SocketAddr> = None;

    while off + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let attr_len = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        off += 4;
        if off + attr_len > end {
            break;
        }
        let val = &buf[off..off + attr_len];
        if attr_type == ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 {
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            if family == 0x01 && val.len() >= 8 {
                let raw_ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
                let ip = Ipv4Addr::from(raw_ip ^ STUN_MAGIC_COOKIE);
                return Some(SocketAddr::new(IpAddr::V4(ip), port));
            } else if family == 0x02 && val.len() >= 20 {
                let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&cookie_bytes);
                mask[4..16].copy_from_slice(expected_tx_id);
                let mut out = [0u8; 16];
                for i in 0..16 {
                    out[i] = val[4 + i] ^ mask[i];
                }
                return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(out)), port));
            }
        } else if attr_type == ATTR_MAPPED_ADDRESS && val.len() >= 8 && fallback.is_none() {
            let family = val[1];
            let port = u16::from_be_bytes([val[2], val[3]]);
            if family == 0x01 {
                let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                fallback = Some(SocketAddr::new(IpAddr::V4(ip), port));
            }
        }
        let padded = (attr_len + 3) & !3;
        off += padded;
    }
    fallback
}

/// Send a STUN Binding Request from `socket` (preserving its NAT mapping!) and await the reply.
pub fn discover_mapped_addr(
    socket: &UdpSocket,
    stun_addr: SocketAddr,
    tx_id: &[u8; 12],
    timeout: Duration,
) -> Option<SocketAddr> {
    let req = build_binding_request(tx_id);
    let _ = socket.send_to(&req, stun_addr);
    let prev_timeout = socket.read_timeout().ok().flatten();
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 512];
    let mut found = None;
    let mut resent = false;

    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        if !resent && rem <= timeout / 2 {
            let _ = socket.send_to(&req, stun_addr);
            resent = true;
        }
        let _ = socket.set_read_timeout(Some(rem.min(Duration::from_millis(120))));
        if let Ok((n, _src)) = socket.recv_from(&mut buf) {
            if let Some(addr) = parse_binding_response(&buf[..n], tx_id) {
                found = Some(addr);
                break;
            }
        }
    }
    let _ = socket.set_read_timeout(prev_timeout);
    found
}

/// Returns `true` if `addr` is an RFC 1918 LAN / link-local / loopback address.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_request_response_v4_roundtrip() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_binding_request(&tx);
        assert_eq!(parse_binding_request(&req), Some(tx));
        let mapped: SocketAddr = "185.10.20.30:45123".parse().unwrap();
        let resp = build_binding_response(&tx, mapped);
        assert_eq!(parse_binding_response(&resp, &tx), Some(mapped));
        let wrong_tx = [9u8; 12];
        assert_eq!(parse_binding_response(&resp, &wrong_tx), None);
    }

    #[test]
    fn stun_request_response_v6_roundtrip() {
        let tx = [7u8; 12];
        let mapped: SocketAddr = "[2001:db8::42]:54321".parse().unwrap();
        let resp = build_binding_response(&tx, mapped);
        assert_eq!(parse_binding_response(&resp, &tx), Some(mapped));
    }
}
