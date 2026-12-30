//! Encrypted peer-to-peer UDP packet framing (`NRP2`) using ChaCha20-Poly1305.
//!
//! Used for direct LAN and NAT hole-punched sessions so screen frames and input
//! events bypass the central server completely whenever direct UDP succeeds.

use nr_crypto::chacha20_poly1305;

pub const P2P_MAGIC: [u8; 4] = *b"NRP2";
/// Header before ciphertext: magic(4) + msg_type(1) + nonce(12)
pub const P2P_HEADER_LEN: usize = 17;
/// Maximum plaintext bytes per JPEG chunk so UDP datagrams stay <= ~1200 bytes (no fragmentation).
pub const P2P_MAX_CHUNK_DATA: usize = 1080;

pub mod msg_type {
    pub const PUNCH_PING: u8 = 0x01;
    pub const PUNCH_PONG: u8 = 0x02;
    pub const FRAME_CHUNK: u8 = 0x10;
    pub const INPUT_JSON: u8 = 0x20;
    pub const CONTROL_JSON: u8 = 0x21;
}

/// Encrypt a P2P datagram using the per-session 32-byte key and unique 12-byte nonce.
pub fn seal_packet(key: &[u8; 32], kind: u8, nonce: &[u8; 12], payload: &[u8]) -> Vec<u8> {
    let mut aad = [0u8; 5];
    aad[0..4].copy_from_slice(&P2P_MAGIC);
    aad[4] = kind;
    let ct = chacha20_poly1305::encrypt(key, nonce, &aad, payload);
    let mut out = Vec::with_capacity(P2P_HEADER_LEN + ct.len());
    out.extend_from_slice(&P2P_MAGIC);
    out.push(kind);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    out
}

/// Verify and decrypt a received P2P datagram. Returns `(msg_type, plaintext)`.
pub fn open_packet(key: &[u8; 32], packet: &[u8]) -> Option<(u8, Vec<u8>)> {
    if packet.len() < P2P_HEADER_LEN + 16 || packet[0..4] != P2P_MAGIC {
        return None;
    }
    let kind = packet[4];
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&packet[5..17]);
    let mut aad = [0u8; 5];
    aad[0..4].copy_from_slice(&P2P_MAGIC);
    aad[4] = kind;
    let pt = chacha20_poly1305::decrypt(key, &nonce, &aad, &packet[17..]).ok()?;
    Some((kind, pt))
}

/// Build a monotonic unique 12-byte nonce (`dir_tag(4) + counter(8)`).
pub fn make_nonce(dir_tag: u32, counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(&dir_tag.to_be_bytes());
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    n
}

/// Split a JPEG frame into fixed-header `FRAME_CHUNK` payloads:
/// `seq(4) + idx(2) + total(2) + width(2) + height(2) + chunk_bytes`.
pub fn encode_frame_chunks(seq: u32, width: u16, height: u16, jpeg: &[u8]) -> Vec<Vec<u8>> {
    if jpeg.is_empty() {
        return Vec::new();
    }
    let total = ((jpeg.len() + P2P_MAX_CHUNK_DATA - 1) / P2P_MAX_CHUNK_DATA) as u16;
    if total == 0 || total > 4096 {
        return Vec::new();
    }
    let mut chunks = Vec::with_capacity(total as usize);
    for (idx, slice) in jpeg.chunks(P2P_MAX_CHUNK_DATA).enumerate() {
        let mut buf = Vec::with_capacity(12 + slice.len());
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&(idx as u16).to_be_bytes());
        buf.extend_from_slice(&total.to_be_bytes());
        buf.extend_from_slice(&width.to_be_bytes());
        buf.extend_from_slice(&height.to_be_bytes());
        buf.extend_from_slice(slice);
        chunks.push(buf);
    }
    chunks
}

pub struct FrameChunk<'a> {
    pub seq: u32,
    pub idx: u16,
    pub total: u16,
    pub width: u16,
    pub height: u16,
    pub data: &'a [u8],
}

pub fn decode_frame_chunk(payload: &[u8]) -> Option<FrameChunk<'_>> {
    if payload.len() < 12 {
        return None;
    }
    let seq = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let idx = u16::from_be_bytes([payload[4], payload[5]]);
    let total = u16::from_be_bytes([payload[6], payload[7]]);
    let width = u16::from_be_bytes([payload[8], payload[9]]);
    let height = u16::from_be_bytes([payload[10], payload[11]]);
    if total == 0 || idx >= total || total > 4096 {
        return None;
    }
    Some(FrameChunk {
        seq,
        idx,
        total,
        width,
        height,
        data: &payload[12..],
    })
}

/// Simple bounded reassembler for out-of-order JPEG frame chunks.
pub struct FrameReassembler {
    seq: u32,
    width: u16,
    height: u16,
    total: u16,
    received: u16,
    parts: Vec<Option<Vec<u8>>>,
}

impl Default for FrameReassembler {
    fn default() -> Self {
        Self {
            seq: 0,
            width: 0,
            height: 0,
            total: 0,
            received: 0,
            parts: Vec::new(),
        }
    }
}

impl FrameReassembler {
    /// Push a chunk; returns `Some((seq, width, height, full_jpeg))` when complete.
    pub fn push(&mut self, chunk: FrameChunk<'_>) -> Option<(u32, u16, u16, Vec<u8>)> {
        if chunk.seq < self.seq {
            return None;
        }
        if chunk.seq > self.seq || self.total != chunk.total {
            self.seq = chunk.seq;
            self.width = chunk.width;
            self.height = chunk.height;
            self.total = chunk.total;
            self.received = 0;
            self.parts = vec![None; chunk.total as usize];
        }
        let slot = &mut self.parts[chunk.idx as usize];
        if slot.is_none() {
            *slot = Some(chunk.data.to_vec());
            self.received += 1;
        }
        if self.received == self.total {
            let mut full = Vec::with_capacity(self.total as usize * P2P_MAX_CHUNK_DATA);
            for p in self.parts.drain(..) {
                if let Some(bytes) = p {
                    full.extend_from_slice(&bytes);
                } else {
                    return None;
                }
            }
            self.total = 0;
            self.received = 0;
            return Some((self.seq, self.width, self.height, full));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_and_tamper_reject() {
        let key = [0x42u8; 32];
        let nonce = make_nonce(1, 7);
        let pkt = seal_packet(&key, msg_type::PUNCH_PING, &nonce, b"hello-p2p");
        let (kind, pt) = open_packet(&key, &pkt).expect("decrypt ok");
        assert_eq!(kind, msg_type::PUNCH_PING);
        assert_eq!(pt, b"hello-p2p");

        let mut bad = pkt.clone();
        bad[4] = msg_type::PUNCH_PONG; // AAD mismatch
        assert!(open_packet(&key, &bad).is_none());
    }

    #[test]
    fn frame_chunk_reassembly_out_of_order() {
        let data: Vec<u8> = (0..3500).map(|i| (i % 251) as u8).collect();
        let chunks = encode_frame_chunks(9, 1280, 720, &data);
        assert!(chunks.len() >= 4);
        let mut reasm = FrameReassembler::default();
        assert!(reasm.push(decode_frame_chunk(&chunks[2]).unwrap()).is_none());
        assert!(reasm.push(decode_frame_chunk(&chunks[0]).unwrap()).is_none());
        assert!(reasm.push(decode_frame_chunk(&chunks[3]).unwrap()).is_none());
        let (seq, w, h, full) = reasm.push(decode_frame_chunk(&chunks[1]).unwrap()).unwrap();
        assert_eq!((seq, w, h), (9, 1280, 720));
        assert_eq!(full, data);
    }
}
