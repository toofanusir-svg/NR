//! Wire protocol types, identifiers, binary relay framing, and JSON helpers for NR.

pub mod json;

use nr_crypto::encoding::hex_encode;
use nr_crypto::hmac::{hmac_sha256, verify_hmac_sha256};
use std::fmt;

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Magic header prefix ("NR") for zero-knowledge relay frames.
pub const RELAY_FRAME_MAGIC: [u8; 2] = [0x4E, 0x52];

/// Binary relay frame header size: magic(2) + version(1) + flags(1) + session_id(16) + len(4)
pub const RELAY_HEADER_LEN: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    InvalidPublicId,
    InvalidFrame,
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicId => write!(f, "public ID must be 12 digits and not start with 0"),
            Self::InvalidFrame => write!(f, "invalid relay frame"),
        }
    }
}

impl std::error::Error for ProtoError {}

/// Permanent 12-digit user identifier used strictly for public addressing.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PublicId(String);

impl PublicId {
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 12 || bytes[0] == b'0' || !bytes.iter().all(|b| b.is_ascii_digit()) {
            return Err(ProtoError::InvalidPublicId);
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PublicId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Binary zero-knowledge relay frame header (Relay cannot read E2EE payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayFrameHeader {
    pub version: u8,
    pub flags: u8,
    pub session_id: [u8; 16],
    pub payload_len: u32,
}

impl RelayFrameHeader {
    pub fn encode(&self) -> [u8; RELAY_HEADER_LEN] {
        let mut out = [0u8; RELAY_HEADER_LEN];
        out[0..2].copy_from_slice(&RELAY_FRAME_MAGIC);
        out[2] = self.version;
        out[3] = self.flags;
        out[4..20].copy_from_slice(&self.session_id);
        out[20..24].copy_from_slice(&self.payload_len.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8; RELAY_HEADER_LEN]) -> Result<Self, ProtoError> {
        if bytes[0..2] != RELAY_FRAME_MAGIC {
            return Err(ProtoError::InvalidFrame);
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&bytes[4..20]);
        let payload_len = u32::from_be_bytes(bytes[20..24].try_into().unwrap());
        Ok(Self {
            version: bytes[2],
            flags: bytes[3],
            session_id,
            payload_len,
        })
    }

    pub fn session_hex(&self) -> String {
        hex_encode(&self.session_id)
    }
}

/// Relay frame flags.
pub mod frame_flags {
    /// Control handshake frame from peer to Relay containing signed SessionTicket JSON.
    pub const RELAY_REGISTER_TICKET: u8 = 0x01;
    /// Encrypted end-to-end data frame forwarded blindly to the paired peer.
    pub const E2EE_DATA: u8 = 0x02;
    /// Keepalive ping/pong.
    pub const KEEPALIVE: u8 = 0x04;
}

/// Sign a SessionTicket payload for Relay verification.
pub fn sign_ticket(secret: &[u8], session_id_hex: &str, role: &str, relay_id: &str, expires_at: u64, max_bps: u64) -> String {
    let body = format!("{session_id_hex}|{role}|{relay_id}|{expires_at}|{max_bps}");
    let mac = hmac_sha256(secret, body.as_bytes());
    hex_encode(&mac)
}

pub fn verify_ticket(
    secret: &[u8],
    session_id_hex: &str,
    role: &str,
    relay_id: &str,
    expires_at: u64,
    max_bps: u64,
    sig_hex: &str,
    now_unix: u64,
) -> bool {
    if now_unix > expires_at {
        return false;
    }
    let body = format!("{session_id_hex}|{role}|{relay_id}|{expires_at}|{max_bps}");
    match nr_crypto::encoding::hex_decode(sig_hex) {
        Ok(mac) => verify_hmac_sha256(secret, body.as_bytes(), &mac),
        Err(_) => false,
    }
}

/// Quality presets selectable by the supporter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QualityPreset {
    SpeedPriority,
    Balanced,
    QualityPriority,
}

impl QualityPreset {
    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "speed_priority" | "speed" => Self::SpeedPriority,
            "quality_priority" | "quality" => Self::QualityPriority,
            _ => Self::Balanced,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SpeedPriority => "speed_priority",
            Self::Balanced => "balanced",
            Self::QualityPriority => "quality_priority",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_12_digit_public_id() {
        assert!(PublicId::parse("123456789012").is_ok());
        assert!(PublicId::parse("012345678901").is_err());
        assert!(PublicId::parse("12345678901").is_err());
        assert!(PublicId::parse("12345678901a").is_err());
    }

    #[test]
    fn relay_header_roundtrip() {
        let h = RelayFrameHeader {
            version: 1,
            flags: frame_flags::E2EE_DATA,
            session_id: [0xab; 16],
            payload_len: 1400,
        };
        let enc = h.encode();
        let dec = RelayFrameHeader::decode(&enc).unwrap();
        assert_eq!(h, dec);
    }

    #[test]
    fn ticket_sign_and_verify() {
        let sig = sign_ticket(b"secret", "aabbcc", "supporter", "eu-01", 2000, 10_000_000);
        assert!(verify_ticket(b"secret", "aabbcc", "supporter", "eu-01", 2000, 10_000_000, &sig, 1500));
        assert!(!verify_ticket(b"secret", "aabbcc", "supporter", "eu-01", 2000, 10_000_000, &sig, 2500));
        assert!(!verify_ticket(b"wrong", "aabbcc", "supporter", "eu-01", 2000, 10_000_000, &sig, 1500));
    }
}
