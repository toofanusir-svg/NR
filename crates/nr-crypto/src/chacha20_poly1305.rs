//! RFC 8439 ChaCha20-Poly1305 AEAD implementation for E2EE session frames and secrets at rest.

use crate::{constant_time_eq, CryptoError};

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..(i + 1) * 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..(i + 1) * 4].try_into().unwrap());
    }

    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = working[i].wrapping_add(state[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], initial_counter: u32, data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let stream = chacha20_block(key, counter, nonce);
        for (b, k) in chunk.iter_mut().zip(stream.iter()) {
            *b ^= *k;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Poly1305 authenticator using 5 x 26-bit limbs (portable constant-style arithmetic).
fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let t0 = u32::from_le_bytes(key[0..4].try_into().unwrap());
    let t1 = u32::from_le_bytes(key[4..8].try_into().unwrap());
    let t2 = u32::from_le_bytes(key[8..12].try_into().unwrap());
    let t3 = u32::from_le_bytes(key[12..16].try_into().unwrap());

    let r0 = t0 & 0x03ff_ffff;
    let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03;
    let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff;
    let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff;
    let r4 = (t3 >> 8) & 0x000f_ffff;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u32, 0u32, 0u32, 0u32, 0u32);

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;

        let n0 = u32::from_le_bytes(block[0..4].try_into().unwrap());
        let n1 = u32::from_le_bytes(block[4..8].try_into().unwrap());
        let n2 = u32::from_le_bytes(block[8..12].try_into().unwrap());
        let n3 = u32::from_le_bytes(block[12..16].try_into().unwrap());

        h0 += n0 & 0x03ff_ffff;
        h1 += ((n0 >> 26) | (n1 << 6)) & 0x03ff_ffff;
        h2 += ((n1 >> 20) | (n2 << 12)) & 0x03ff_ffff;
        h3 += ((n2 >> 14) | (n3 << 18)) & 0x03ff_ffff;
        h4 += (n3 >> 8) | ((block[16] as u32) << 24);

        let d0 = h0 as u64 * r0 as u64
            + h1 as u64 * s4 as u64
            + h2 as u64 * s3 as u64
            + h3 as u64 * s2 as u64
            + h4 as u64 * s1 as u64;
        let d1 = h0 as u64 * r1 as u64
            + h1 as u64 * r0 as u64
            + h2 as u64 * s4 as u64
            + h3 as u64 * s3 as u64
            + h4 as u64 * s2 as u64;
        let d2 = h0 as u64 * r2 as u64
            + h1 as u64 * r1 as u64
            + h2 as u64 * r0 as u64
            + h3 as u64 * s4 as u64
            + h4 as u64 * s3 as u64;
        let d3 = h0 as u64 * r3 as u64
            + h1 as u64 * r2 as u64
            + h2 as u64 * r1 as u64
            + h3 as u64 * r0 as u64
            + h4 as u64 * s4 as u64;
        let d4 = h0 as u64 * r4 as u64
            + h1 as u64 * r3 as u64
            + h2 as u64 * r2 as u64
            + h3 as u64 * r1 as u64
            + h4 as u64 * r0 as u64;

        let mut c = d0 >> 26;
        h0 = d0 as u32 & 0x03ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        h1 = d1 as u32 & 0x03ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        h2 = d2 as u32 & 0x03ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        h3 = d3 as u32 & 0x03ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        h4 = d4 as u32 & 0x03ff_ffff;
        h0 += (c as u32) * 5;
        let c0 = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c0;
    }

    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 31).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    let g4 = g4 & mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4;

    let mut w0 = h0 | (h1 << 26);
    let mut w1 = (h1 >> 6) | (h2 << 20);
    let mut w2 = (h2 >> 12) | (h3 << 14);
    let mut w3 = (h3 >> 18) | (h4 << 8);

    let p0 = u32::from_le_bytes(key[16..20].try_into().unwrap());
    let p1 = u32::from_le_bytes(key[20..24].try_into().unwrap());
    let p2 = u32::from_le_bytes(key[24..28].try_into().unwrap());
    let p3 = u32::from_le_bytes(key[28..32].try_into().unwrap());

    let mut f = w0 as u64 + p0 as u64;
    w0 = f as u32;
    f = w1 as u64 + p1 as u64 + (f >> 32);
    w1 = f as u32;
    f = w2 as u64 + p2 as u64 + (f >> 32);
    w2 = f as u32;
    f = w3 as u64 + p3 as u64 + (f >> 32);
    w3 = f as u32;

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&w0.to_le_bytes());
    tag[4..8].copy_from_slice(&w1.to_le_bytes());
    tag[8..12].copy_from_slice(&w2.to_le_bytes());
    tag[12..16].copy_from_slice(&w3.to_le_bytes());
    tag
}

fn poly1305_aead_input(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(aad.len() + ciphertext.len() + 48);
    buf.extend_from_slice(aad);
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    buf.resize(buf.len() + aad_pad, 0);
    buf.extend_from_slice(ciphertext);
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    buf.resize(buf.len() + ct_pad, 0);
    buf.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    buf.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    buf
}

pub fn encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let poly_key_block = chacha20_block(key, 0, nonce);
    let poly_key: [u8; 32] = poly_key_block[0..32].try_into().unwrap();
    let mut ct = plaintext.to_vec();
    chacha20_xor(key, nonce, 1, &mut ct);
    let mac_input = poly1305_aead_input(aad, &ct);
    let tag = poly1305_mac(&poly_key, &mac_input);
    ct.extend_from_slice(&tag);
    ct
}

pub fn decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext_and_tag.len() < 16 {
        return Err(CryptoError::DecryptFailed);
    }
    let split = ciphertext_and_tag.len() - 16;
    let ct = &ciphertext_and_tag[..split];
    let tag = &ciphertext_and_tag[split..];

    let poly_key_block = chacha20_block(key, 0, nonce);
    let poly_key: [u8; 32] = poly_key_block[0..32].try_into().unwrap();
    let mac_input = poly1305_aead_input(aad, ct);
    let expected = poly1305_mac(&poly_key, &mac_input);
    if !constant_time_eq(&expected, tag) {
        return Err(CryptoError::DecryptFailed);
    }
    let mut pt = ct.to_vec();
    chacha20_xor(key, nonce, 1, &mut pt);
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{hex_decode, hex_encode};

    #[test]
    fn rfc_8439_section_2_8_2_vector() {
        let key: [u8; 32] = hex_decode(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let nonce: [u8; 12] = hex_decode("070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let out = encrypt(&key, &nonce, &aad, pt);
        let tag = &out[out.len() - 16..];
        assert_eq!(hex_encode(tag), "1ae10b594f09e26a7e902ecbd0600691");
        assert_eq!(decrypt(&key, &nonce, &aad, &out).unwrap(), pt);
        let mut tampered = out.clone();
        tampered[0] ^= 0x01;
        assert!(decrypt(&key, &nonce, &aad, &tampered).is_err());
    }
}
