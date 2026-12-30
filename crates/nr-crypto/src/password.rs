//! Salted PBKDF2-HMAC-SHA256 password & security code hashing with constant-time verification.
//! Stored format: `pbkdf2-sha256$<iterations>$<salt_b64>$<hash_b64>`

use crate::constant_time_eq;
use crate::encoding::{base64_decode, base64_encode};
use crate::hmac::pbkdf2_hmac_sha256;
use crate::limits::PBKDF2_ITERATIONS;
use crate::rand::random_bytes;
use crate::CryptoError;

pub fn hash_secret(secret: &str) -> Result<String, CryptoError> {
    let salt = random_bytes(16)?;
    let dk = pbkdf2_hmac_sha256(secret.as_bytes(), &salt, PBKDF2_ITERATIONS, 32);
    Ok(format!(
        "pbkdf2-sha256${PBKDF2_ITERATIONS}${}${}",
        base64_encode(&salt),
        base64_encode(&dk)
    ))
}

pub fn verify_secret(secret: &str, encoded: &str) -> bool {
    let mut parts = encoded.split('$');
    let algo = match parts.next() {
        Some("pbkdf2-sha256") => true,
        _ => false,
    };
    if !algo {
        return false;
    }
    let iterations: u32 = match parts.next().and_then(|s| s.parse().ok()) {
        Some(n) if n >= 1_000 && n <= 2_000_000 => n,
        _ => return false,
    };
    let salt = match parts.next().and_then(|s| base64_decode(s).ok()) {
        Some(s) if s.len() >= 8 => s,
        _ => return false,
    };
    let expected = match parts.next().and_then(|s| base64_decode(s).ok()) {
        Some(h) if !h.is_empty() => h,
        _ => return false,
    };
    if parts.next().is_some() {
        return false;
    }
    let actual = pbkdf2_hmac_sha256(secret.as_bytes(), &salt, iterations, expected.len());
    constant_time_eq(&actual, &expected)
}

/// Runs a dummy derivation to equalize login latency for nonexistent accounts.
pub fn dummy_verify() {
    let _ = pbkdf2_hmac_sha256(b"dummy-password", b"dummy-salt-01234", PBKDF2_ITERATIONS, 32);
}
