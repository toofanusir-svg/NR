//! Hex, Base64 (standard & URL-safe unpadded), and Base32 (RFC 4648).

use crate::CryptoError;

const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes = input.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(CryptoError::InvalidFormat("odd hex length"));
    }
    let val = |c: u8| -> Result<u8, CryptoError> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(CryptoError::InvalidFormat("non-hex character")),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Ok(out)
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64_enc(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(alphabet[((n >> 18) & 63) as usize] as char);
        out.push(alphabet[((n >> 12) & 63) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(alphabet[((n >> 6) & 63) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(alphabet[(n & 63) as usize] as char);
        } else if pad {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn b64_dec(input: &str) -> Result<Vec<u8>, CryptoError> {
    let map = |c: u8| -> Result<u8, CryptoError> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' | b'-' => Ok(62),
            b'/' | b'_' => Ok(63),
            _ => Err(CryptoError::InvalidFormat("invalid base64 char")),
        }
    };
    let clean: Vec<u8> = input
        .bytes()
        .filter(|&b| b != b'=' && b != b'\r' && b != b'\n' && b != b' ')
        .collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut i = 0;
    while i < clean.len() {
        let rem = clean.len() - i;
        if rem == 1 {
            return Err(CryptoError::InvalidFormat("truncated base64"));
        }
        let v0 = map(clean[i])? as u32;
        let v1 = map(clean[i + 1])? as u32;
        let v2 = if rem > 2 { map(clean[i + 2])? as u32 } else { 0 };
        let v3 = if rem > 3 { map(clean[i + 3])? as u32 } else { 0 };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xff) as u8);
        if rem > 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if rem > 3 {
            out.push((n & 0xff) as u8);
        }
        i += 4;
    }
    Ok(out)
}

pub fn base64_encode(bytes: &[u8]) -> String {
    b64_enc(bytes, B64_STD, true)
}

pub fn base64_url_encode(bytes: &[u8]) -> String {
    b64_enc(bytes, B64_URL, false)
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    b64_dec(input)
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits_left = 0;
    for &b in bytes {
        buffer = (buffer << 8) | b as u32;
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            out.push(B32[((buffer >> bits_left) & 31) as usize] as char);
        }
    }
    if bits_left > 0 {
        out.push(B32[((buffer << (5 - bits_left)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>, CryptoError> {
    let mut buffer: u32 = 0;
    let mut bits_left = 0;
    let mut out = Vec::new();
    for ch in input.bytes() {
        if ch == b'=' || ch == b' ' || ch == b'-' {
            continue;
        }
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return Err(CryptoError::InvalidFormat("invalid base32 char")),
        };
        buffer = (buffer << 5) | val as u32;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    Ok(out)
}
