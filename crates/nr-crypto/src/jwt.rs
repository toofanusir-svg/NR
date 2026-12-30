//! Compact signed token (JWT-compatible HS256 format) for stateless access tokens.
//! Production deployments may also front-terminate with Ed25519 asymmetric signing keys.

use crate::constant_time_eq;
use crate::encoding::{base64_decode, base64_url_encode};
use crate::hmac::hmac_sha256;
use crate::CryptoError;

pub fn sign_token(secret: &[u8], payload_json: &str) -> String {
    let header = base64_url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = base64_url_encode(payload_json.as_bytes());
    let signing_input = format!("{header}.{payload}");
    let sig = hmac_sha256(secret, signing_input.as_bytes());
    let sig_b64 = base64_url_encode(&sig);
    format!("{signing_input}.{sig_b64}")
}

pub fn verify_token(secret: &[u8], token: &str) -> Result<String, CryptoError> {
    let mut parts = token.split('.');
    let h = parts.next().ok_or(CryptoError::InvalidSignature)?;
    let p = parts.next().ok_or(CryptoError::InvalidSignature)?;
    let s = parts.next().ok_or(CryptoError::InvalidSignature)?;
    if parts.next().is_some() {
        return Err(CryptoError::InvalidSignature);
    }
    let signing_input = format!("{h}.{p}");
    let expected = hmac_sha256(secret, signing_input.as_bytes());
    let actual = base64_decode(s)?;
    if !constant_time_eq(&expected, &actual) {
        return Err(CryptoError::InvalidSignature);
    }
    let payload_bytes = base64_decode(p)?;
    String::from_utf8(payload_bytes).map_err(|_| CryptoError::InvalidFormat("utf8 payload"))
}
