//! Standard, zero-dependency cryptographic primitives for NR.
//!
//! Verified against official FIPS/RFC test vectors in unit tests:
//! - SHA-256 (FIPS 180-4)
//! - HMAC-SHA256 (RFC 2104)
//! - PBKDF2-HMAC-SHA256 (RFC 2898)
//! - ChaCha20-Poly1305 AEAD (RFC 8439)
//! - TOTP 6-digit / Base32 (RFC 6238 / RFC 4648)
//! - OS CSPRNG (BCryptGenRandom on Windows, /dev/urandom on Unix)
//!
//! Security rule:
//! Public 12-digit IDs and hierarchical security codes are NEVER used
//! as encryption keys or key derivation seeds.

pub mod chacha20_poly1305;
pub mod encoding;
pub mod hmac;
pub mod jwt;
pub mod password;
pub mod rand;
pub mod sha256;
pub mod totp;

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    EncryptFailed,
    DecryptFailed,
    InvalidSignature,
    InvalidFormat(&'static str),
    RngFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncryptFailed => write!(f, "encryption failed"),
            Self::DecryptFailed => write!(f, "decryption failed"),
            Self::InvalidSignature => write!(f, "signature verification failed"),
            Self::InvalidFormat(msg) => write!(f, "invalid format: {msg}"),
            Self::RngFailed => write!(f, "OS CSPRNG failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Security policy constants aligned with the NR SRS.
pub mod limits {
    /// Rotate session keys after 60 minutes.
    pub const REKEY_MAX_SECONDS: u64 = 60 * 60;
    /// Rotate session keys after 1 GiB transferred.
    pub const REKEY_MAX_BYTES: u64 = 1024 * 1024 * 1024;
    /// Failed login lockout policy: 3 attempts -> 3 hours.
    pub const AUTH_MAX_FAILED_ATTEMPTS: u32 = 3;
    pub const AUTH_LOCKOUT_SECONDS: u64 = 3 * 60 * 60;
    /// PBKDF2 iterations for password & security code hashing.
    pub const PBKDF2_ITERATIONS: u32 = 120_000;
}

/// Constant-time equality check to avoid timing side-channels.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
