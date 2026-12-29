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

    #[test]
    fn xmss_merkle_and_ring_lwe_kem_work_and_reject_tamper() {
        // 1. XMSS Merkle multi-time signature under 1 compact 64-char root PK
        let root_pk = pq_merkle_pubkey_hex(b"xmss-master-seed");
        assert_eq!(root_pk.len(), 64);
        let sig0 = pq_merkle_sign_hex(b"xmss-master-seed", 0, b"epoch-0-msg").unwrap();
        let sig5 = pq_merkle_sign_hex(b"xmss-master-seed", 5, b"epoch-5-msg").unwrap();
        let sig15 = pq_merkle_sign_hex(b"xmss-master-seed", 15, b"epoch-15-msg").unwrap();
        assert!(pq_merkle_verify_hex(&root_pk, b"epoch-0-msg", &sig0));
        assert!(pq_merkle_verify_hex(&root_pk, b"epoch-5-msg", &sig5));
        assert!(pq_merkle_verify_hex(&root_pk, b"epoch-15-msg", &sig15));
        assert!(!pq_merkle_verify_hex(&root_pk, b"forged-msg", &sig5));
        assert!(pq_merkle_sign_hex(b"xmss-master-seed", 16, b"oom").is_err());

        // 2. Ring-LWE Lattice KEM key exchange over Z_3329[x]/(x^256+1)
        let alice_pk = pq_kem_keygen(b"alice-lattice-sk");
        let (ct, sender_secret) = pq_kem_encaps(&alice_pk, b"ephemeral-ent-1").unwrap();
        let receiver_secret = pq_kem_decaps(b"alice-lattice-sk", &ct).unwrap();
        assert_eq!(sender_secret, receiver_secret);
        assert_eq!(sender_secret.len(), 64);

        let wrong_secret = pq_kem_decaps(b"eve-wrong-sk", &ct).unwrap();
        assert_ne!(sender_secret, wrong_secret);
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

/// Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD encryption (key/nonce normalized via HKDF/SHA-256).
pub fn aead_encrypt_hex(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> String {
    let k32: [u8; 32] = hmac_sha256_bytes(key, b"korus-chacha20poly1305-key");
    let n_hash = hmac_sha256_bytes(nonce, b"korus-chacha20poly1305-nonce");
    let n12: [u8; 12] = n_hash[..12].try_into().unwrap();
    let (ct, tag) = crate::pqc_std::chacha20_poly1305_seal(&k32, &n12, b"", plaintext);
    format!("{}.{}", hex_encode(&ct), hex_encode(&tag))
}

/// Pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD decryption with constant-time Poly1305 tag verification.
pub fn aead_decrypt_hex(key: &[u8], nonce: &[u8], sealed: &str) -> Result<Vec<u8>, String> {
    let Some((ct_hex, tag_hex)) = sealed.split_once('.') else {
        return Err("invalid AEAD format".into());
    };
    let ct = hex_decode(ct_hex)?;
    let tag_vec = hex_decode(tag_hex)?;
    let tag: [u8; 16] = tag_vec
        .try_into()
        .map_err(|_| "invalid Poly1305 tag length".to_string())?;
    let k32: [u8; 32] = hmac_sha256_bytes(key, b"korus-chacha20poly1305-key");
    let n_hash = hmac_sha256_bytes(nonce, b"korus-chacha20poly1305-nonce");
    let n12: [u8; 12] = n_hash[..12].try_into().unwrap();
    crate::pqc_std::chacha20_poly1305_open(&k32, &n12, b"", &ct, &tag)
}

pub fn sha3_256_hex(input: &[u8]) -> String {
    hex_encode(&crate::pqc_std::sha3_256_bytes(input))
}

pub fn mlkem768_keygen_ek_b64(seed: &[u8]) -> String {
    let d = crate::pqc_std::sha3_256_bytes(&[b"mlkem-d:", seed].concat());
    let z = crate::pqc_std::sha3_256_bytes(&[b"mlkem-z:", seed].concat());
    let (ek, _) = crate::pqc_std::mlkem768_keygen_internal(&d, &z);
    base64url_encode(&ek)
}

pub fn mlkem768_keygen_dk_b64(seed: &[u8]) -> String {
    let d = crate::pqc_std::sha3_256_bytes(&[b"mlkem-d:", seed].concat());
    let z = crate::pqc_std::sha3_256_bytes(&[b"mlkem-z:", seed].concat());
    let (_, dk) = crate::pqc_std::mlkem768_keygen_internal(&d, &z);
    base64url_encode(&dk)
}

pub fn mlkem768_encaps_b64(ek_b64: &str, entropy: &[u8]) -> Result<(String, String), String> {
    let ek_vec = base64_decode_bytes(ek_b64)?;
    let ek: [u8; crate::pqc_std::MLKEM768_PK_BYTES] = ek_vec
        .try_into()
        .map_err(|_| "invalid ML-KEM-768 public key length (expected 1184B)".to_string())?;
    if !crate::pqc_std::mlkem768_check_ek(&ek) {
        return Err("invalid ML-KEM-768 encapsulation key failed FIPS 203 §7.2 check".to_string());
    }
    let m = crate::pqc_std::sha3_256_bytes(&[b"mlkem-m:", entropy].concat());
    let (ss, ct) = crate::pqc_std::mlkem768_encaps_internal(&ek, &m);
    Ok((base64url_encode(&ct), hex_encode(&ss)))
}

pub fn mlkem768_decaps_b64(dk_b64: &str, ct_b64: &str) -> Result<String, String> {
    let dk_vec = base64_decode_bytes(dk_b64)?;
    let dk: [u8; crate::pqc_std::MLKEM768_SK_BYTES] = dk_vec
        .try_into()
        .map_err(|_| "invalid ML-KEM-768 secret key length (expected 2400B)".to_string())?;
    if !crate::pqc_std::mlkem768_check_dk(&dk) {
        return Err("invalid ML-KEM-768 decapsulation key failed FIPS 203 §7.3 check".to_string());
    }
    let ct_vec = base64_decode_bytes(ct_b64)?;
    let ct: [u8; crate::pqc_std::MLKEM768_CT_BYTES] = ct_vec
        .try_into()
        .map_err(|_| "invalid ML-KEM-768 ciphertext length (expected 1088B)".to_string())?;
    let ss = crate::pqc_std::mlkem768_decaps_internal(&dk, &ct);
    Ok(hex_encode(&ss))
}

pub fn mldsa65_keygen_pk_b64(seed: &[u8]) -> String {
    let xi = crate::pqc_std::sha3_256_bytes(&[b"mldsa65-xi:", seed].concat());
    let (pk, _) = crate::mldsa65::mldsa65_keygen_internal(&xi);
    base64url_encode(&pk)
}

pub fn mldsa65_keygen_sk_b64(seed: &[u8]) -> String {
    let xi = crate::pqc_std::sha3_256_bytes(&[b"mldsa65-xi:", seed].concat());
    let (_, sk) = crate::mldsa65::mldsa65_keygen_internal(&xi);
    base64url_encode(&sk)
}

pub fn mldsa65_sign_b64(sk_b64: &str, msg: &[u8], rnd_seed: &[u8]) -> Result<String, String> {
    let sk_vec = base64_decode_bytes(sk_b64)?;
    let sk: [u8; crate::mldsa65::MLDSA65_SK_BYTES] = sk_vec
        .try_into()
        .map_err(|_| "invalid ML-DSA-65 secret key length (expected 4032B)".to_string())?;
    let rnd = crate::pqc_std::sha3_256_bytes(&[b"mldsa65-rnd:", rnd_seed].concat());
    let sig = crate::mldsa65::mldsa65_sign_internal(&sk, msg, &rnd);
    Ok(base64url_encode(&sig))
}

pub fn mldsa65_verify_b64(pk_b64: &str, msg: &[u8], sig_b64: &str) -> bool {
    let Ok(pk_vec) = base64_decode_bytes(pk_b64) else {
        return false;
    };
    let Ok(pk): Result<[u8; crate::mldsa65::MLDSA65_PK_BYTES], _> = pk_vec.try_into() else {
        return false;
    };
    let Ok(sig_vec) = base64_decode_bytes(sig_b64) else {
        return false;
    };
    let Ok(sig): Result<[u8; crate::mldsa65::MLDSA65_SIG_BYTES], _> = sig_vec.try_into() else {
        return false;
    };
    crate::mldsa65::mldsa65_verify_internal(&pk, msg, &sig)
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

// ============================================================================
// Post-Quantum XMSS Stateful Merkle Tree Signatures (16 OTS leaves -> 1 root PK)
// ============================================================================

pub const PQ_MERKLE_LEAVES: usize = 16;

fn xmss_leaf_seed(seed: &[u8], idx: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(seed.len() + 12);
    out.extend_from_slice(b"xmss:");
    out.extend_from_slice(seed);
    out.push(b':');
    out.push(idx as u8);
    out
}

fn xmss_leaf_hash(idx: usize, pk_hex: &str) -> [u8; 32] {
    sha256_bytes(format!("xmss-leaf:{idx}:{pk_hex}").as_bytes())
}

fn xmss_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(10 + 64);
    buf.extend_from_slice(b"xmss-node:");
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    sha256_bytes(&buf)
}

fn build_xmss_layers(seed: &[u8]) -> Vec<Vec<[u8; 32]>> {
    let mut layer0 = Vec::with_capacity(PQ_MERKLE_LEAVES);
    for i in 0..PQ_MERKLE_LEAVES {
        let lseed = xmss_leaf_seed(seed, i);
        let pk_hex = pq_pubkey_hex(&lseed);
        layer0.push(xmss_leaf_hash(i, &pk_hex));
    }
    let mut layers = vec![layer0];
    while layers.last().unwrap().len() > 1 {
        let prev = layers.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            next.push(xmss_node_hash(&pair[0], &pair[1]));
        }
        layers.push(next);
    }
    layers
}

/// Returns the single compact 64-hex-char XMSS Merkle root public key for up to 16 signatures.
pub fn pq_merkle_pubkey_hex(seed: &[u8]) -> String {
    let layers = build_xmss_layers(seed);
    hex_encode(&layers.last().unwrap()[0])
}

/// Signs `msg` using leaf `leaf_idx` (0..16) in the XMSS Merkle tree. Callers MUST never reuse a leaf index.
pub fn pq_merkle_sign_hex(seed: &[u8], leaf_idx: usize, msg: &[u8]) -> Result<String, String> {
    if leaf_idx >= PQ_MERKLE_LEAVES {
        return Err(format!("XMSS leaf index {leaf_idx} >= max {PQ_MERKLE_LEAVES}"));
    }
    let layers = build_xmss_layers(seed);
    let lseed = xmss_leaf_seed(seed, leaf_idx);
    let wots_sig = pq_sign_hex(&lseed, msg);

    let mut auth_nodes = Vec::with_capacity(layers.len() - 1);
    let mut cur_idx = leaf_idx;
    for lvl in 0..(layers.len() - 1) {
        let sib = cur_idx ^ 1;
        auth_nodes.push(hex_encode(&layers[lvl][sib]));
        cur_idx /= 2;
    }
    Ok(format!("{leaf_idx}|{wots_sig}|{}", auth_nodes.join(",")))
}

/// Recovers the WOTS public key from `msg` + signature, walks the 4-level SHA-256 Merkle auth path,
/// and verifies membership under the single 64-char `root_pk_hex`.
pub fn pq_merkle_verify_hex(root_pk_hex: &str, msg: &[u8], sig_str: &str) -> bool {
    let mut parts = sig_str.splitn(3, '|');
    let Some(idx_s) = parts.next() else { return false };
    let Some(wots_sig_hex) = parts.next() else { return false };
    let Some(path_s) = parts.next() else { return false };
    let Ok(leaf_idx) = idx_s.parse::<usize>() else { return false };
    if leaf_idx >= PQ_MERKLE_LEAVES {
        return false;
    }
    let Some(sig_hashes) = decode_hashes_hex(wots_sig_hex, 67) else {
        return false;
    };
    let sib_hexes: Vec<&str> = path_s.split(',').collect();
    if sib_hexes.len() != 4 {
        return false;
    }

    // Recover leaf WOTS public key directly from signature + message digest nibbles
    let nibs = wots_nibbles_with_checksum(msg);
    let mut recovered_pk = Vec::with_capacity(67);
    for i in 0..67 {
        recovered_pk.push(wots_chain(&sig_hashes[i], 15 - nibs[i]));
    }
    let recovered_pk_hex = encode_hashes_hex(&recovered_pk);
    let mut cur = xmss_leaf_hash(leaf_idx, &recovered_pk_hex);

    let mut cur_idx = leaf_idx;
    for sib_hex in sib_hexes {
        let Ok(sib_bytes) = hex_decode(sib_hex) else { return false };
        if sib_bytes.len() != 32 {
            return false;
        }
        let mut sib = [0u8; 32];
        sib.copy_from_slice(&sib_bytes);
        cur = if cur_idx % 2 == 0 {
            xmss_node_hash(&cur, &sib)
        } else {
            xmss_node_hash(&sib, &cur)
        };
        cur_idx /= 2;
    }

    let computed_root = hex_encode(&cur);
    constant_time_eq(computed_root.as_bytes(), root_pk_hex.as_bytes())
}

// ============================================================================
// Post-Quantum Ring-LWE Lattice KEM (`PqKem`) over Z_3329[x]/(x^256 + 1)
// ============================================================================

const KEM_N: usize = 256;
const KEM_Q: i32 = 3329;

fn kem_sample_uniform(seed: &[u8; 32]) -> [i32; KEM_N] {
    let mut a = [0i32; KEM_N];
    let mut filled = 0usize;
    let mut ctr = 0u32;
    while filled < KEM_N {
        let mut inp = Vec::with_capacity(36);
        inp.extend_from_slice(seed);
        inp.extend_from_slice(&ctr.to_le_bytes());
        let blk = sha256_bytes(&inp);
        for chunk in blk.chunks_exact(2) {
            if filled >= KEM_N {
                break;
            }
            let val = u16::from_le_bytes([chunk[0], chunk[1]]) & 0x0fff;
            if (val as i32) < KEM_Q {
                a[filled] = val as i32;
                filled += 1;
            }
        }
        ctr += 1;
    }
    a
}

fn kem_sample_sparse_ternary(seed: &[u8], tag: &[u8]) -> [i32; KEM_N] {
    let mut p = [0i32; KEM_N];
    let mut count = 0usize;
    let mut ctr = 0u32;
    while count < 32 {
        let mut inp = Vec::with_capacity(seed.len() + tag.len() + 5);
        inp.extend_from_slice(seed);
        inp.push(b':');
        inp.extend_from_slice(tag);
        inp.extend_from_slice(&ctr.to_le_bytes());
        let h = sha256_bytes(&inp);
        for i in 0..16 {
            if count >= 32 {
                break;
            }
            let idx = h[i * 2] as usize;
            if p[idx] == 0 {
                p[idx] = if (h[i * 2 + 1] & 1) == 0 { 1 } else { -1 };
                count += 1;
            }
        }
        ctr += 1;
    }
    p
}

fn kem_sample_tiny_e2(seed: &[u8]) -> [i32; KEM_N] {
    let mut p = [0i32; KEM_N];
    for chunk_idx in 0..8usize {
        let h = sha256_bytes(format!("kem-e2:{}:{}", hex_encode(seed), chunk_idx).as_bytes());
        for i in 0..32 {
            let v = h[i] % 3;
            p[chunk_idx * 32 + i] = match v {
                0 => 0,
                1 => 1,
                _ => -1,
            };
        }
    }
    p
}

fn kem_poly_mul(a: &[i32; KEM_N], b: &[i32; KEM_N]) -> [i32; KEM_N] {
    let mut out = [0i32; KEM_N];
    for i in 0..KEM_N {
        if a[i] == 0 {
            continue;
        }
        for j in 0..KEM_N {
            if b[j] == 0 {
                continue;
            }
            let prod = a[i] * b[j];
            let k = i + j;
            if k < KEM_N {
                out[k] += prod;
            } else {
                out[k - KEM_N] -= prod;
            }
        }
    }
    for coeff in &mut out {
        *coeff = coeff.rem_euclid(KEM_Q);
    }
    out
}

fn kem_poly_add(a: &[i32; KEM_N], b: &[i32; KEM_N]) -> [i32; KEM_N] {
    let mut out = [0i32; KEM_N];
    for i in 0..KEM_N {
        out[i] = (a[i] + b[i]).rem_euclid(KEM_Q);
    }
    out
}

fn kem_pack_poly(p: &[i32; KEM_N], out: &mut Vec<u8>) {
    for &c in p {
        out.extend_from_slice(&(c.rem_euclid(KEM_Q) as u16).to_le_bytes());
    }
}

fn kem_unpack_poly(bytes: &[u8]) -> Option<[i32; KEM_N]> {
    if bytes.len() != KEM_N * 2 {
        return None;
    }
    let mut p = [0i32; KEM_N];
    for i in 0..KEM_N {
        let v = u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]) as i32;
        if v >= KEM_Q {
            return None;
        }
        p[i] = v;
    }
    Some(p)
}

/// Generates a Post-Quantum Ring-LWE KEM public key (`seed_a || t`) encoded in Base64URL.
pub fn pq_kem_keygen(sk_seed: &[u8]) -> String {
    let seed_a = sha256_bytes(&[b"kem-a:", sk_seed].concat());
    let a = kem_sample_uniform(&seed_a);
    let s = kem_sample_sparse_ternary(sk_seed, b"kem-s");
    let e = kem_sample_sparse_ternary(sk_seed, b"kem-e");
    let t = kem_poly_add(&kem_poly_mul(&a, &s), &e);
    let mut buf = Vec::with_capacity(32 + KEM_N * 2);
    buf.extend_from_slice(&seed_a);
    kem_pack_poly(&t, &mut buf);
    base64url_encode(&buf)
}

/// Encapsulates a fresh 256-bit shared secret to `pk_b64`, returning `(ct_b64, shared_secret_hex)`.
pub fn pq_kem_encaps(pk_b64: &str, entropy_seed: &[u8]) -> Result<(String, String), String> {
    let pk_bytes = base64_decode_bytes(pk_b64)?;
    if pk_bytes.len() != 32 + KEM_N * 2 {
        return Err("invalid PqKem public key length".into());
    }
    let mut seed_a = [0u8; 32];
    seed_a.copy_from_slice(&pk_bytes[..32]);
    let t = kem_unpack_poly(&pk_bytes[32..]).ok_or_else(|| "invalid PqKem poly".to_string())?;
    let a = kem_sample_uniform(&seed_a);

    let m = sha256_bytes(&[b"kem-m:", entropy_seed].concat());
    let r = kem_sample_sparse_ternary(entropy_seed, b"kem-r");
    let e1 = kem_sample_sparse_ternary(entropy_seed, b"kem-e1");
    let e2 = kem_sample_tiny_e2(entropy_seed);

    let u = kem_poly_add(&kem_poly_mul(&a, &r), &e1);
    let mut m_poly = [0i32; KEM_N];
    for i in 0..KEM_N {
        let bit = (m[i / 8] >> (i % 8)) & 1;
        m_poly[i] = if bit == 1 { 1665 } else { 0 };
    }
    let v = kem_poly_add(&kem_poly_add(&kem_poly_mul(&t, &r), &e2), &m_poly);

    let mut ct_bytes = Vec::with_capacity(KEM_N * 4);
    kem_pack_poly(&u, &mut ct_bytes);
    kem_pack_poly(&v, &mut ct_bytes);

    let ct_hash = sha256_bytes(&ct_bytes);
    let shared_secret = hmac_sha256_hex(&m, &ct_hash);
    Ok((base64url_encode(&ct_bytes), shared_secret))
}

/// Decapsulates `ct_b64` using `sk_seed`, recovering the identical 256-bit shared secret.
pub fn pq_kem_decaps(sk_seed: &[u8], ct_b64: &str) -> Result<String, String> {
    let ct_bytes = base64_decode_bytes(ct_b64)?;
    if ct_bytes.len() != KEM_N * 4 {
        return Err("invalid PqKem ciphertext length".into());
    }
    let u = kem_unpack_poly(&ct_bytes[..KEM_N * 2]).ok_or_else(|| "invalid ct u".to_string())?;
    let v = kem_unpack_poly(&ct_bytes[KEM_N * 2..]).ok_or_else(|| "invalid ct v".to_string())?;
    let s = kem_sample_sparse_ternary(sk_seed, b"kem-s");
    let us = kem_poly_mul(&u, &s);

    let mut m = [0u8; 32];
    for i in 0..KEM_N {
        let d = (v[i] - us[i]).rem_euclid(KEM_Q);
        let dist_zero = d.min(KEM_Q - d);
        let dist_half = (d - 1665).abs();
        if dist_half < dist_zero {
            m[i / 8] |= 1 << (i % 8);
        }
    }

    let ct_hash = sha256_bytes(&ct_bytes);
    Ok(hmac_sha256_hex(&m, &ct_hash))
}
