//! Pure-Rust FIPS 180-4 SHA-256 and information-theoretic utilities (zero external crates).

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Pure-Rust RFC 2104 HMAC-SHA256 bytes
pub fn hmac_sha256_bytes(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let h = sha256_bytes(key);
        key_block[..32].copy_from_slice(&h);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

/// Computes RFC 2104 HMAC-SHA256 hex digest without external crates.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    let digest = hmac_sha256_bytes(key, message);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Constant-time byte slice comparison to prevent timing side-channel attacks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Computes a binary SHA-256 Merkle root over a list of leaf payloads.
pub fn merkle_root_hex(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return sha256_hex(b"");
    }
    let mut layer: Vec<String> = leaves
        .iter()
        .map(|s| sha256_hex(format!("leaf:{s}").as_bytes()))
        .collect();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            next.push(sha256_hex(format!("node:{}:{}", pair[0], right).as_bytes()));
        }
        layer = next;
    }
    layer.into_iter().next().unwrap_or_else(|| sha256_hex(b""))
}

/// Deterministically derives an RFC 4122 version-4-formatted UUID from SHA-256(seed).
pub fn uuid_v4_from_seed(seed: &str) -> String {
    let mut bytes = sha256_bytes(seed.as_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant RFC 4122
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11],
        bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHA[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHA[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { B64_ALPHA[((triple >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64_ALPHA[(triple & 0x3f) as usize] as char } else { '=' });
    }
    out
}

pub fn base64url_encode(input: &[u8]) -> String {
    base64_encode(input)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

pub fn base64_decode_bytes(input: &str) -> Result<Vec<u8>, String> {
    let normalized = input.replace('-', "+").replace('_', "/");
    let padded_len = (normalized.len() + 3) / 4 * 4;
    let mut chars: Vec<u8> = normalized.bytes().collect();
    while chars.len() < padded_len {
        chars.push(b'=');
    }
    let decode_val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((chars.len() / 4) * 3);
    for chunk in chars.chunks_exact(4) {
        let a = decode_val(chunk[0]).ok_or_else(|| "invalid base64 char".to_string())?;
        let b = decode_val(chunk[1]).ok_or_else(|| "invalid base64 char".to_string())?;
        let c_opt = if chunk[2] == b'=' { None } else { Some(decode_val(chunk[2]).ok_or_else(|| "invalid base64 char".to_string())?) };
        let d_opt = if chunk[3] == b'=' { None } else { Some(decode_val(chunk[3]).ok_or_else(|| "invalid base64 char".to_string())?) };
        let triple = (a << 18) | (b << 12) | (c_opt.unwrap_or(0) << 6) | d_opt.unwrap_or(0);
        out.push(((triple >> 16) & 0xff) as u8);
        if c_opt.is_some() {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if d_opt.is_some() {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

/// RFC 5869 HKDF-SHA256 extract + 32-byte expand for frequent ephemeral session key derivation.
pub fn hkdf_sha256_hex(salt: &[u8], ikm: &[u8], info: &[u8]) -> String {
    let prk = hmac_sha256_bytes(salt, ikm);
    let mut msg = Vec::with_capacity(info.len() + 1);
    msg.extend_from_slice(info);
    msg.push(0x01);
    let okm = hmac_sha256_bytes(&prk, &msg);
    let mut s = String::with_capacity(64);
    for b in okm {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Classifies whether a cryptographic algorithm resists Harvest-Now-Decrypt-Later quantum attacks.
pub fn is_quantum_safe_alg(alg: &str) -> bool {
    let a = alg.to_ascii_uppercase();
    matches!(
        a.as_str(),
        "ML-KEM"
            | "ML-KEM-768"
            | "ML-KEM-1024"
            | "KYBER"
            | "ML-DSA"
            | "ML-DSA-65"
            | "DILITHIUM"
            | "SLH-DSA"
            | "SPHINCS+"
            | "XMSS"
            | "LMS"
            | "WOTS-SHA256"
            | "LAMPORT-SHA256"
            | "AES-256-GCM"
            | "CHACHA20-POLY1305"
            | "SHA-256"
            | "SHA-384"
            | "SHA-512"
            | "SHA3-256"
    )
}

fn wots_chain(start: &[u8; 32], steps: u8) -> [u8; 32] {
    let mut cur = *start;
    for _ in 0..steps {
        cur = sha256_bytes(&cur);
    }
    cur
}

fn wots_nibbles_with_checksum(msg: &[u8]) -> [u8; 67] {
    let digest = sha256_bytes(msg);
    let mut out = [0u8; 67];
    let mut csum: u16 = 0;
    for i in 0..32 {
        let hi = (digest[i] >> 4) & 0x0f;
        let lo = digest[i] & 0x0f;
        out[i * 2] = hi;
        out[i * 2 + 1] = lo;
        csum += (15 - hi as u16) + (15 - lo as u16);
    }
    out[64] = ((csum >> 8) & 0x0f) as u8;
    out[65] = ((csum >> 4) & 0x0f) as u8;
    out[66] = (csum & 0x0f) as u8;
    out
}

fn encode_hashes_hex(hashes: &[[u8; 32]]) -> String {
    let mut s = String::with_capacity(hashes.len() * 64);
    for h in hashes {
        for b in h {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
        }
    }
    s
}

fn decode_hashes_hex(hex: &str, expected_count: usize) -> Option<Vec<[u8; 32]>> {
    if hex.len() != expected_count * 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(expected_count);
    for i in 0..expected_count {
        let mut h = [0u8; 32];
        for j in 0..32 {
            let idx = (i * 32 + j) * 2;
            let hi = (bytes[idx] as char).to_digit(16)? as u8;
            let lo = (bytes[idx + 1] as char).to_digit(16)? as u8;
            h[j] = (hi << 4) | lo;
        }
        out.push(h);
    }
    Some(out)
}

/// Derives a Post-Quantum Winternitz One-Time Signature (WOTS-SHA256) public key from `seed`.
pub fn pq_pubkey_hex(seed: &[u8]) -> String {
    let mut pk = Vec::with_capacity(67);
    for i in 0..67u8 {
        let mut input = Vec::with_capacity(seed.len() + 8);
        input.extend_from_slice(b"wots:");
        input.extend_from_slice(seed);
        input.push(b':');
        input.push(i);
        let sk = sha256_bytes(&input);
        pk.push(wots_chain(&sk, 15));
    }
    encode_hashes_hex(&pk)
}

/// Signs `msg` using a Post-Quantum WOTS-SHA256 key derived from `seed`.
pub fn pq_sign_hex(seed: &[u8], msg: &[u8]) -> String {
    let nibs = wots_nibbles_with_checksum(msg);
    let mut sig = Vec::with_capacity(67);
    for (i, &d) in nibs.iter().enumerate() {
        let mut input = Vec::with_capacity(seed.len() + 8);
        input.extend_from_slice(b"wots:");
        input.extend_from_slice(seed);
        input.push(b':');
        input.push(i as u8);
        let sk = sha256_bytes(&input);
        sig.push(wots_chain(&sk, d));
    }
    encode_hashes_hex(&sig)
}

/// Verifies a Post-Quantum WOTS-SHA256 signature against `pubkey_hex` and `msg`.
pub fn pq_verify_hex(pubkey_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let Some(pk) = decode_hashes_hex(pubkey_hex, 67) else {
        return false;
    };
    let Some(sig) = decode_hashes_hex(sig_hex, 67) else {
        return false;
    };
    let nibs = wots_nibbles_with_checksum(msg);
    let mut diff = 0u8;
    for i in 0..67 {
        let rem = 15 - nibs[i];
        let recovered = wots_chain(&sig[i], rem);
        for j in 0..32 {
            diff |= recovered[j] ^ pk[i][j];
        }
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn entropy_distinguishes_low_and_high_randomness() {
        assert!(shannon_entropy("aaaaaaaaaaaa") < 0.1);
        assert!(shannon_entropy("9fK#2xQ!7vL@8zP$4mN&1bR") > 4.0);
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vector() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn constant_time_eq_handles_match_mismatch_and_lengths() {
        assert!(constant_time_eq(b"korus-token-123", b"korus-token-123"));
        assert!(!constant_time_eq(b"korus-token-123", b"korus-token-124"));
        assert!(!constant_time_eq(b"short", b"much-longer"));
    }

    #[test]
    fn merkle_root_and_uuid_are_deterministic_and_tamper_sensitive() {
        let r1 = merkle_root_hex(&["a".into(), "b".into(), "c".into()]);
        let r2 = merkle_root_hex(&["a".into(), "b".into(), "c".into()]);
        let r3 = merkle_root_hex(&["a".into(), "b".into(), "tampered".into()]);
        assert_eq!(r1, r2);
        assert_ne!(r1, r3);
        assert_eq!(r1.len(), 64);

        let u1 = uuid_v4_from_seed("agent-session-42");
        let u2 = uuid_v4_from_seed("agent-session-42");
        assert_eq!(u1, u2);
        assert_eq!(u1.len(), 36);
        assert_eq!(&u1[14..15], "4");
    }

    #[test]
    fn base64_and_url_roundtrip() {
        let raw = b"korus-hs256-payload+/?=";
        let enc = base64_encode(raw);
        let url_enc = base64url_encode(raw);
        assert!(!url_enc.contains('+'));
        assert!(!url_enc.contains('/'));
        assert!(!url_enc.contains('='));
        assert_eq!(base64_decode_bytes(&enc).unwrap(), raw);
        assert_eq!(base64_decode_bytes(&url_enc).unwrap(), raw);
    }

    #[test]
    fn post_quantum_wots_signs_verifies_and_rejects_forgery() {
        let pk = pq_pubkey_hex(b"pq-seed-alpha");
        let sig = pq_sign_hex(b"pq-seed-alpha", b"transfer 100 credits");
        assert!(pq_verify_hex(&pk, b"transfer 100 credits", &sig));
        assert!(!pq_verify_hex(&pk, b"transfer 999 credits", &sig));
        let pk_other = pq_pubkey_hex(b"pq-seed-beta");
        assert!(!pq_verify_hex(&pk_other, b"transfer 100 credits", &sig));

        assert!(is_quantum_safe_alg("ML-KEM-768"));
        assert!(is_quantum_safe_alg("WOTS-SHA256"));
        assert!(!is_quantum_safe_alg("RSA-2048"));
        assert!(!is_quantum_safe_alg("ECDSA-P256"));

        let k1 = hkdf_sha256_hex(b"salt", b"ikm", b"session-1");
        let k2 = hkdf_sha256_hex(b"salt", b"ikm", b"session-2");
        assert_ne!(k1, k2);
        assert_eq!(k1.len(), 64);
    }

    #[test]
    fn aead_totp_hex_and_luhn_work_end_to_end() {
        let hexed = hex_encode(b"Korus");
        assert_eq!(hexed, "4b6f727573");
        assert_eq!(hex_decode(&hexed).unwrap(), b"Korus");

        let box_ct = aead_encrypt_hex(b"master-key-256", b"nonce-1", b"confidential agent payload");
        let pt = aead_decrypt_hex(b"master-key-256", b"nonce-1", &box_ct).unwrap();
        assert_eq!(pt, b"confidential agent payload");
        assert!(aead_decrypt_hex(b"wrong-key", b"nonce-1", &box_ct).is_err());

        let code1 = totp_generate_step(b"otp-seed", 1000);
        let code2 = totp_generate_step(b"otp-seed", 1000);
        let code3 = totp_generate_step(b"otp-seed", 1001);
        assert_eq!(code1.len(), 6);
        assert_eq!(code1, code2);
        assert_ne!(code1, code3);

        assert!(luhn_valid("4111111111111111"));
        assert!(!luhn_valid("4111111111111112"));
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or_else(|| "invalid hex".to_string())? as u8;
        let lo = (pair[1] as char).to_digit(16).ok_or_else(|| "invalid hex".to_string())? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Pure-Rust Encrypt-then-MAC AEAD using SHA-256 CTR keystream + HMAC-SHA256 authentication tag.
pub fn aead_encrypt_hex(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> String {
    let enc_key = hmac_sha256_bytes(key, b"aead-enc");
    let mac_key = hmac_sha256_bytes(key, b"aead-mac");
    let mut ct = Vec::with_capacity(plaintext.len());
    for (i, &b) in plaintext.iter().enumerate() {
        let block_idx = (i / 32) as u32;
        if i % 32 == 0 {
            // generate 32-byte keystream block below
        }
        let mut ctr_in = Vec::with_capacity(enc_key.len() + nonce.len() + 4);
        ctr_in.extend_from_slice(&enc_key);
        ctr_in.extend_from_slice(nonce);
        ctr_in.extend_from_slice(&block_idx.to_be_bytes());
        let ks = sha256_bytes(&ctr_in);
        ct.push(b ^ ks[i % 32]);
    }
    let mut mac_in = Vec::with_capacity(nonce.len() + ct.len());
    mac_in.extend_from_slice(nonce);
    mac_in.extend_from_slice(&ct);
    let tag = hmac_sha256_bytes(&mac_key, &mac_in);
    format!("{}.{}", hex_encode(&ct), hex_encode(&tag))
}

pub fn aead_decrypt_hex(key: &[u8], nonce: &[u8], sealed: &str) -> Result<Vec<u8>, String> {
    let Some((ct_hex, tag_hex)) = sealed.split_once('.') else {
        return Err("invalid AEAD format".into());
    };
    let ct = hex_decode(ct_hex)?;
    let mac_key = hmac_sha256_bytes(key, b"aead-mac");
    let mut mac_in = Vec::with_capacity(nonce.len() + ct.len());
    mac_in.extend_from_slice(nonce);
    mac_in.extend_from_slice(&ct);
    let expected_tag = hex_encode(&hmac_sha256_bytes(&mac_key, &mac_in));
    if !constant_time_eq(expected_tag.as_bytes(), tag_hex.as_bytes()) {
        return Err("AEAD authentication failed".into());
    }
    let enc_key = hmac_sha256_bytes(key, b"aead-enc");
    let mut pt = Vec::with_capacity(ct.len());
    for (i, &b) in ct.iter().enumerate() {
        let block_idx = (i / 32) as u32;
        let mut ctr_in = Vec::with_capacity(enc_key.len() + nonce.len() + 4);
        ctr_in.extend_from_slice(&enc_key);
        ctr_in.extend_from_slice(nonce);
        ctr_in.extend_from_slice(&block_idx.to_be_bytes());
        let ks = sha256_bytes(&ctr_in);
        pt.push(b ^ ks[i % 32]);
    }
    Ok(pt)
}

/// Pure-Rust HMAC-SHA256 6-digit TOTP generator (RFC 4226 / 6238 dynamic truncation).
pub fn totp_generate_step(secret: &[u8], step: u64) -> String {
    let digest = hmac_sha256_bytes(secret, &step.to_be_bytes());
    let offset = (digest[31] & 0x0f) as usize;
    let bin = (((digest[offset] & 0x7f) as u32) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    format!("{:06}", bin % 1_000_000)
}

pub fn luhn_valid(digits: &str) -> bool {
    let clean: Vec<u32> = digits
        .chars()
        .filter(|c| c.is_ascii_digit())
        .filter_map(|c| c.to_digit(10))
        .collect();
    if clean.len() < 12 {
        return false;
    }
    let mut sum = 0u32;
    for (idx, &d) in clean.iter().rev().enumerate() {
        if idx % 2 == 1 {
            let dbl = d * 2;
            sum += if dbl > 9 { dbl - 9 } else { dbl };
        } else {
            sum += d;
        }
    }
    sum % 10 == 0
}
