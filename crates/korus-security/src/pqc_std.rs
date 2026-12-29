//! Standards-Compliant Pure-Rust Cryptography:
//! - NIST FIPS 202: Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256
//! - IETF RFC 8439: ChaCha20-Poly1305 AEAD
//! - NIST FIPS 203: ML-KEM-768 (Module-LWE k=3, NTT, Fujisaki-Okamoto CCA2)
//!
//! Zero external crate dependencies (`std`-only).

use crate::crypto::constant_time_eq;

// ============================================================================
// 1. NIST FIPS 202 — Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15,
    16, 1, 11, 21, 6,
    7, 17, 2, 12, 22,
    23, 8, 18, 3, 13,
    14, 24, 9, 19, 4,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for i in 0..25 {
            st[i] ^= d[i % 5];
        }

        let mut b = [0u64; 25];
        for i in 0..25 {
            b[KECCAK_PI[i]] = st[i].rotate_left(KECCAK_RHO[i]);
        }

        for y in (0..25).step_by(5) {
            for x in 0..5 {
                let b0 = b[y + x];
                let b1 = b[y + (x + 1) % 5];
                let b2 = b[y + (x + 2) % 5];
                st[y + x] = b0 ^ ((!b1) & b2);
            }
        }
        st[0] ^= rc;
    }
}

fn keccak_sponge(rate: usize, ds_byte: u8, input: &[u8], out_len: usize) -> Vec<u8> {
    let mut st = [0u64; 25];
    let mut offset = 0usize;
    while offset + rate <= input.len() {
        for i in 0..(rate / 8) {
            let off = offset + i * 8;
            let lane = u64::from_le_bytes(input[off..off + 8].try_into().unwrap());
            st[i] ^= lane;
        }
        keccak_f1600(&mut st);
        offset += rate;
    }

    let mut block = vec![0u8; rate];
    let rem = &input[offset..];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= ds_byte;
    block[rate - 1] ^= 0x80;
    for i in 0..(rate / 8) {
        let off = i * 8;
        let lane = u64::from_le_bytes(block[off..off + 8].try_into().unwrap());
        st[i] ^= lane;
    }
    keccak_f1600(&mut st);

    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        for i in 0..(rate / 8) {
            let bytes = st[i].to_le_bytes();
            let take = (out_len - out.len()).min(8);
            out.extend_from_slice(&bytes[..take]);
            if out.len() == out_len {
                return out;
            }
        }
        keccak_f1600(&mut st);
    }
    out
}

pub fn sha3_256_bytes(input: &[u8]) -> [u8; 32] {
    keccak_sponge(136, 0x06, input, 32).try_into().unwrap()
}

pub fn sha3_512_bytes(input: &[u8]) -> [u8; 64] {
    keccak_sponge(72, 0x06, input, 64).try_into().unwrap()
}

pub fn shake128_bytes(input: &[u8], out_len: usize) -> Vec<u8> {
    keccak_sponge(168, 0x1f, input, out_len)
}

pub fn shake256_bytes(input: &[u8], out_len: usize) -> Vec<u8> {
    keccak_sponge(136, 0x1f, input, out_len)
}

// ============================================================================
// 2. IETF RFC 8439 — ChaCha20-Poly1305 AEAD
// ============================================================================

#[inline]
fn chacha_quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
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
    let mut state = [
        0x61707865,
        0x3320646e,
        0x79622d32,
        0x6b206574,
        u32::from_le_bytes(key[0..4].try_into().unwrap()),
        u32::from_le_bytes(key[4..8].try_into().unwrap()),
        u32::from_le_bytes(key[8..12].try_into().unwrap()),
        u32::from_le_bytes(key[12..16].try_into().unwrap()),
        u32::from_le_bytes(key[16..20].try_into().unwrap()),
        u32::from_le_bytes(key[20..24].try_into().unwrap()),
        u32::from_le_bytes(key[24..28].try_into().unwrap()),
        u32::from_le_bytes(key[28..32].try_into().unwrap()),
        counter,
        u32::from_le_bytes(nonce[0..4].try_into().unwrap()),
        u32::from_le_bytes(nonce[4..8].try_into().unwrap()),
        u32::from_le_bytes(nonce[8..12].try_into().unwrap()),
    ];
    let init = state;
    for _ in 0..10 {
        chacha_quarter_round(&mut state, 0, 4, 8, 12);
        chacha_quarter_round(&mut state, 1, 5, 9, 13);
        chacha_quarter_round(&mut state, 2, 6, 10, 14);
        chacha_quarter_round(&mut state, 3, 7, 11, 15);
        chacha_quarter_round(&mut state, 0, 5, 10, 15);
        chacha_quarter_round(&mut state, 1, 6, 11, 12);
        chacha_quarter_round(&mut state, 2, 7, 8, 13);
        chacha_quarter_round(&mut state, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = state[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], init_ctr: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut ctr = init_ctr;
    for chunk in data.chunks(64) {
        let ks = chacha20_block(key, ctr, nonce);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        ctr = ctr.wrapping_add(1);
    }
    out
}

/// Exact RFC 8439 §2.5 Poly1305 authenticator using base-2^26 5-limb modular reduction mod (2^130 - 5).
fn poly1305_tag(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let t0 = u32::from_le_bytes(otk[0..4].try_into().unwrap());
    let t1 = u32::from_le_bytes(otk[4..8].try_into().unwrap());
    let t2 = u32::from_le_bytes(otk[8..12].try_into().unwrap());
    let t3 = u32::from_le_bytes(otk[12..16].try_into().unwrap());

    let r0 = (t0 & 0x03ff_ffff) as u128;
    let r1 = (((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03) as u128;
    let r2 = (((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff) as u128;
    let r3 = (((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff) as u128;
    let r4 = ((t3 >> 8) & 0x000f_ffff) as u128;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0: u128 = 0;
    let mut h1: u128 = 0;
    let mut h2: u128 = 0;
    let mut h3: u128 = 0;
    let mut h4: u128 = 0;

    for chunk in msg.chunks(16) {
        let mut blk = [0u8; 17];
        blk[..chunk.len()].copy_from_slice(chunk);
        blk[chunk.len()] = 1;

        let w0 = u32::from_le_bytes(blk[0..4].try_into().unwrap()) as u128;
        let w1 = u32::from_le_bytes(blk[4..8].try_into().unwrap()) as u128;
        let w2 = u32::from_le_bytes(blk[8..12].try_into().unwrap()) as u128;
        let w3 = u32::from_le_bytes(blk[12..16].try_into().unwrap()) as u128;

        h0 += w0 & 0x03ff_ffff;
        h1 += ((w0 >> 26) | (w1 << 6)) & 0x03ff_ffff;
        h2 += ((w1 >> 20) | (w2 << 12)) & 0x03ff_ffff;
        h3 += ((w2 >> 14) | (w3 << 18)) & 0x03ff_ffff;
        h4 += (w3 >> 8) | ((blk[16] as u128) << 24);

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        h0 = d0 & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        h1 = d1 & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        h2 = d2 & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        h3 = d3 & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        h4 = d4 & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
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

    let mut g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = (h4 + c).wrapping_sub(1 << 26);

    let mask = (g4 >> 127).wrapping_sub(1);
    let nmask = !mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    let f0 = ((h0 | (h1 << 26)) & 0xffff_ffff) + (u32::from_le_bytes(otk[16..20].try_into().unwrap()) as u128);
    let mut f1 = (((h1 >> 6) | (h2 << 20)) & 0xffff_ffff) + (u32::from_le_bytes(otk[20..24].try_into().unwrap()) as u128);
    let mut f2 = (((h2 >> 12) | (h3 << 14)) & 0xffff_ffff) + (u32::from_le_bytes(otk[24..28].try_into().unwrap()) as u128);
    let mut f3 = (((h3 >> 18) | (h4 << 8)) & 0xffff_ffff) + (u32::from_le_bytes(otk[28..32].try_into().unwrap()) as u128);

    f1 += f0 >> 32;
    f2 += f1 >> 32;
    f3 += f2 >> 32;

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

fn poly1305_aead_input(aad: &[u8], ct: &[u8]) -> Vec<u8> {
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ct.len() % 16)) % 16;
    let mut out = Vec::with_capacity(aad.len() + aad_pad + ct.len() + ct_pad + 16);
    out.extend_from_slice(aad);
    out.extend(std::iter::repeat_n(0u8, aad_pad));
    out.extend_from_slice(ct);
    out.extend(std::iter::repeat_n(0u8, ct_pad));
    out.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    out.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    out
}

pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let blk0 = chacha20_block(key, 0, nonce);
    let otk: [u8; 32] = blk0[..32].try_into().unwrap();
    let ct = chacha20_xor(key, 1, nonce, plaintext);
    let mac_data = poly1305_aead_input(aad, &ct);
    let tag = poly1305_tag(&otk, &mac_data);
    (ct, tag)
}

pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let blk0 = chacha20_block(key, 0, nonce);
    let otk: [u8; 32] = blk0[..32].try_into().unwrap();
    let mac_data = poly1305_aead_input(aad, ct);
    let expected = poly1305_tag(&otk, &mac_data);
    if !constant_time_eq(&expected, tag) {
        return Err("ChaCha20-Poly1305 AEAD authentication failed".into());
    }
    Ok(chacha20_xor(key, 1, nonce, ct))
}

// ============================================================================
// 3. NIST FIPS 203 — ML-KEM-768 (k=3, n=256, q=3329, NTT, CBD eta=2, CCA2)
// ============================================================================

const MLKEM_N: usize = 256;
const MLKEM_Q: i32 = 3329;
const MLKEM_K: usize = 3;
const MLKEM_ETA: usize = 2;

pub const MLKEM768_PK_BYTES: usize = 1184;
pub const MLKEM768_SK_BYTES: usize = 2400;
pub const MLKEM768_CT_BYTES: usize = 1088;

fn bitrev7(x: usize) -> usize {
    let mut r = 0usize;
    for b in 0..7 {
        if (x >> b) & 1 == 1 {
            r |= 1 << (6 - b);
        }
    }
    r
}

fn mod_pow(mut base: i32, mut exp: usize) -> i32 {
    let mut res = 1i32;
    base = base.rem_euclid(MLKEM_Q);
    while exp > 0 {
        if exp & 1 == 1 {
            res = (res * base).rem_euclid(MLKEM_Q);
        }
        base = (base * base).rem_euclid(MLKEM_Q);
        exp >>= 1;
    }
    res
}

fn ntt(mut f: [i32; MLKEM_N]) -> [i32; MLKEM_N] {
    let mut k = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < MLKEM_N {
            let zeta = mod_pow(17, bitrev7(k));
            k += 1;
            for j in start..(start + len) {
                let t = (zeta * f[j + len]).rem_euclid(MLKEM_Q);
                f[j + len] = (f[j] - t).rem_euclid(MLKEM_Q);
                f[j] = (f[j] + t).rem_euclid(MLKEM_Q);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    f
}

fn inv_ntt(mut f: [i32; MLKEM_N]) -> [i32; MLKEM_N] {
    let mut k = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < MLKEM_N {
            let zeta = mod_pow(17, bitrev7(k));
            k = k.saturating_sub(1);
            for j in start..(start + len) {
                let t = f[j];
                f[j] = (t + f[j + len]).rem_euclid(MLKEM_Q);
                f[j + len] = (zeta * (f[j + len] - t)).rem_euclid(MLKEM_Q);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    // Multiply by 128^-1 mod 3329 = 3303
    for c in &mut f {
        *c = (*c * 3303).rem_euclid(MLKEM_Q);
    }
    f
}

fn multiply_ntts(f: &[i32; MLKEM_N], g: &[i32; MLKEM_N]) -> [i32; MLKEM_N] {
    let mut h = [0i32; MLKEM_N];
    for i in 0..128 {
        let gamma = mod_pow(17, 2 * bitrev7(i) + 1);
        let a0 = f[2 * i];
        let a1 = f[2 * i + 1];
        let b0 = g[2 * i];
        let b1 = g[2 * i + 1];
        h[2 * i] = (a0 * b0 + ((a1 * b1).rem_euclid(MLKEM_Q) * gamma)).rem_euclid(MLKEM_Q);
        h[2 * i + 1] = (a0 * b1 + a1 * b0).rem_euclid(MLKEM_Q);
    }
    h
}

fn poly_add(a: &[i32; MLKEM_N], b: &[i32; MLKEM_N]) -> [i32; MLKEM_N] {
    let mut out = [0i32; MLKEM_N];
    for i in 0..MLKEM_N {
        out[i] = (a[i] + b[i]).rem_euclid(MLKEM_Q);
    }
    out
}

fn poly_sub(a: &[i32; MLKEM_N], b: &[i32; MLKEM_N]) -> [i32; MLKEM_N] {
    let mut out = [0i32; MLKEM_N];
    for i in 0..MLKEM_N {
        out[i] = (a[i] - b[i]).rem_euclid(MLKEM_Q);
    }
    out
}

fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> [i32; MLKEM_N] {
    let mut seed = Vec::with_capacity(34);
    seed.extend_from_slice(rho);
    seed.push(j);
    seed.push(i);
    // SHAKE128 squeeze enough bytes for 256 rejections (~512-600 bytes)
    let stream = shake128_bytes(&seed, 840);
    let mut a = [0i32; MLKEM_N];
    let mut idx = 0usize;
    let mut pos = 0usize;
    while idx < MLKEM_N && pos + 2 < stream.len() {
        let d1 = (stream[pos] as i32) + 256 * ((stream[pos + 1] as i32) & 0x0f);
        let d2 = ((stream[pos + 1] as i32) >> 4) + 16 * (stream[pos + 2] as i32);
        if d1 < MLKEM_Q {
            a[idx] = d1;
            idx += 1;
        }
        if d2 < MLKEM_Q && idx < MLKEM_N {
            a[idx] = d2;
            idx += 1;
        }
        pos += 3;
    }
    a
}

fn prf_eta2(s: &[u8; 32], b: u8) -> [u8; 128] {
    let mut inp = [0u8; 33];
    inp[..32].copy_from_slice(s);
    inp[32] = b;
    shake256_bytes(&inp, 64 * MLKEM_ETA).try_into().unwrap()
}

fn sample_poly_cbd2(bytes: &[u8; 128]) -> [i32; MLKEM_N] {
    let mut f = [0i32; MLKEM_N];
    for i in 0..MLKEM_N {
        let byte_idx = i / 2;
        let shift = (i % 2) * 4;
        let nib = (bytes[byte_idx] >> shift) & 0x0f;
        let x = ((nib & 1) + ((nib >> 1) & 1)) as i32;
        let y = (((nib >> 2) & 1) + ((nib >> 3) & 1)) as i32;
        f[i] = (x - y).rem_euclid(MLKEM_Q);
    }
    f
}

fn compress_d(d: u32, x: i32) -> u16 {
    let num = ((x as u32) << d) + 1664;
    let q = (num / 3329) & ((1u32 << d) - 1);
    q as u16
}

fn decompress_d(d: u32, y: u16) -> i32 {
    let num = ((y as u32) * 3329) + (1u32 << (d - 1));
    (num >> d) as i32
}

fn byte_encode(d: usize, coeffs: &[u16; MLKEM_N]) -> Vec<u8> {
    let mut out = vec![0u8; 32 * d];
    let mut bit_pos = 0usize;
    for &c in coeffs {
        for b in 0..d {
            if (c >> b) & 1 == 1 {
                out[bit_pos / 8] |= 1 << (bit_pos % 8);
            }
            bit_pos += 1;
        }
    }
    out
}

fn byte_decode(d: usize, bytes: &[u8]) -> [u16; MLKEM_N] {
    let mut coeffs = [0u16; MLKEM_N];
    let mut bit_pos = 0usize;
    for coeff in &mut coeffs {
        let mut val = 0u16;
        for b in 0..d {
            if (bytes[bit_pos / 8] >> (bit_pos % 8)) & 1 == 1 {
                val |= 1 << b;
            }
            bit_pos += 1;
        }
        *coeff = if d == 12 { val % (MLKEM_Q as u16) } else { val };
    }
    coeffs
}

fn k_pke_keygen(d: &[u8; 32]) -> ([u8; MLKEM768_PK_BYTES], [u8; 1152]) {
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d);
    g_in[32] = MLKEM_K as u8;
    let g = sha3_512_bytes(&g_in);
    let rho: [u8; 32] = g[..32].try_into().unwrap();
    let sigma: [u8; 32] = g[32..].try_into().unwrap();

    let mut n_ctr = 0u8;
    let mut a_hat = [[[0i32; MLKEM_N]; MLKEM_K]; MLKEM_K];
    for i in 0..MLKEM_K {
        for j in 0..MLKEM_K {
            a_hat[i][j] = sample_ntt(&rho, j as u8, i as u8);
        }
    }
    let mut s_hat = [[0i32; MLKEM_N]; MLKEM_K];
    let mut e_hat = [[0i32; MLKEM_N]; MLKEM_K];
    for i in 0..MLKEM_K {
        s_hat[i] = ntt(sample_poly_cbd2(&prf_eta2(&sigma, n_ctr)));
        n_ctr += 1;
    }
    for i in 0..MLKEM_K {
        e_hat[i] = ntt(sample_poly_cbd2(&prf_eta2(&sigma, n_ctr)));
        n_ctr += 1;
    }

    let mut ek_pke = [0u8; MLKEM768_PK_BYTES];
    let mut dk_pke = [0u8; 1152];
    for i in 0..MLKEM_K {
        let mut t = [0i32; MLKEM_N];
        for j in 0..MLKEM_K {
            t = poly_add(&t, &multiply_ntts(&a_hat[i][j], &s_hat[j]));
        }
        t = poly_add(&t, &e_hat[i]);
        let t_u16: [u16; MLKEM_N] = t.map(|c| c as u16);
        let s_u16: [u16; MLKEM_N] = s_hat[i].map(|c| c as u16);
        ek_pke[i * 384..(i + 1) * 384].copy_from_slice(&byte_encode(12, &t_u16));
        dk_pke[i * 384..(i + 1) * 384].copy_from_slice(&byte_encode(12, &s_u16));
    }
    ek_pke[1152..1184].copy_from_slice(&rho);
    (ek_pke, dk_pke)
}

fn k_pke_encrypt(ek_pke: &[u8; MLKEM768_PK_BYTES], m: &[u8; 32], r: &[u8; 32]) -> [u8; MLKEM768_CT_BYTES] {
    let mut t_hat = [[0i32; MLKEM_N]; MLKEM_K];
    for i in 0..MLKEM_K {
        t_hat[i] = byte_decode(12, &ek_pke[i * 384..(i + 1) * 384]).map(|c| c as i32);
    }
    let rho: [u8; 32] = ek_pke[1152..1184].try_into().unwrap();

    let mut y = [[0i32; MLKEM_N]; MLKEM_K];
    let mut e1 = [[0i32; MLKEM_N]; MLKEM_K];
    let mut n_ctr = 0u8;
    for i in 0..MLKEM_K {
        y[i] = ntt(sample_poly_cbd2(&prf_eta2(r, n_ctr)));
        n_ctr += 1;
    }
    for i in 0..MLKEM_K {
        e1[i] = sample_poly_cbd2(&prf_eta2(r, n_ctr));
        n_ctr += 1;
    }
    let e2 = sample_poly_cbd2(&prf_eta2(r, n_ctr));

    let mut ct = [0u8; MLKEM768_CT_BYTES];
    // u = InvNTT(A^T * y) + e1
    for i in 0..MLKEM_K {
        let mut u_hat = [0i32; MLKEM_N];
        for j in 0..MLKEM_K {
            let a_ji = sample_ntt(&rho, i as u8, j as u8);
            u_hat = poly_add(&u_hat, &multiply_ntts(&a_ji, &y[j]));
        }
        let u_i = poly_add(&inv_ntt(u_hat), &e1[i]);
        let u_comp: [u16; MLKEM_N] = u_i.map(|c| compress_d(10, c));
        ct[i * 320..(i + 1) * 320].copy_from_slice(&byte_encode(10, &u_comp));
    }

    // v = InvNTT(t_hat^T * y) + e2 + Decompress_1(m)
    let mut v_hat = [0i32; MLKEM_N];
    for j in 0..MLKEM_K {
        v_hat = poly_add(&v_hat, &multiply_ntts(&t_hat[j], &y[j]));
    }
    let mu_u16 = byte_decode(1, m);
    let mu: [i32; MLKEM_N] = mu_u16.map(|b| decompress_d(1, b));
    let v = poly_add(&poly_add(&inv_ntt(v_hat), &e2), &mu);
    let v_comp: [u16; MLKEM_N] = v.map(|c| compress_d(4, c));
    ct[960..1088].copy_from_slice(&byte_encode(4, &v_comp));
    ct
}

fn k_pke_decrypt(dk_pke: &[u8; 1152], ct: &[u8; MLKEM768_CT_BYTES]) -> [u8; 32] {
    let mut u = [[0i32; MLKEM_N]; MLKEM_K];
    for i in 0..MLKEM_K {
        u[i] = byte_decode(10, &ct[i * 320..(i + 1) * 320]).map(|y| decompress_d(10, y));
    }
    let v = byte_decode(4, &ct[960..1088]).map(|y| decompress_d(4, y));

    let mut s_hat = [[0i32; MLKEM_N]; MLKEM_K];
    for i in 0..MLKEM_K {
        s_hat[i] = byte_decode(12, &dk_pke[i * 384..(i + 1) * 384]).map(|c| c as i32);
    }

    let mut su_hat = [0i32; MLKEM_N];
    for i in 0..MLKEM_K {
        su_hat = poly_add(&su_hat, &multiply_ntts(&s_hat[i], &ntt(u[i])));
    }
    let w = poly_sub(&v, &inv_ntt(su_hat));
    let m_comp: [u16; MLKEM_N] = w.map(|c| compress_d(1, c));
    byte_encode(1, &m_comp).try_into().unwrap()
}

/// NIST FIPS 203 ML-KEM.KeyGen_internal (`k=3`, 1184B public key, 2400B secret key).
pub fn mlkem768_keygen_internal(
    d: &[u8; 32],
    z: &[u8; 32],
) -> ([u8; MLKEM768_PK_BYTES], [u8; MLKEM768_SK_BYTES]) {
    let (ek, dk_pke) = k_pke_keygen(d);
    let mut dk = [0u8; MLKEM768_SK_BYTES];
    dk[0..1152].copy_from_slice(&dk_pke);
    dk[1152..2336].copy_from_slice(&ek);
    dk[2336..2368].copy_from_slice(&sha3_256_bytes(&ek));
    dk[2368..2400].copy_from_slice(z);
    (ek, dk)
}

/// NIST FIPS 203 §7.2 Encapsulation Key Check (all 3*256 12-bit integers must be < q = 3329).
pub fn mlkem768_check_ek(ek: &[u8; MLKEM768_PK_BYTES]) -> bool {
    for i in 0..MLKEM_K {
        let slice = &ek[i * 384..(i + 1) * 384];
        let mut bit_pos = 0usize;
        for _ in 0..MLKEM_N {
            let mut val = 0u16;
            for b in 0..12 {
                if (slice[bit_pos / 8] >> (bit_pos % 8)) & 1 == 1 {
                    val |= 1 << b;
                }
                bit_pos += 1;
            }
            if val >= MLKEM_Q as u16 {
                return false;
            }
        }
    }
    true
}

/// NIST FIPS 203 §7.3 Decapsulation Key Check (`H(ek) == dk[2336..2368]` and `check_ek(ek)`).
pub fn mlkem768_check_dk(dk: &[u8; MLKEM768_SK_BYTES]) -> bool {
    let ek: &[u8; MLKEM768_PK_BYTES] = dk[1152..2336].try_into().unwrap();
    let expected_h = sha3_256_bytes(ek);
    constant_time_eq(&expected_h, &dk[2336..2368]) && mlkem768_check_ek(ek)
}

/// NIST FIPS 203 ML-KEM.Encaps_internal (`1088`B ciphertext, `32`B shared secret).
pub fn mlkem768_encaps_internal(
    ek: &[u8; MLKEM768_PK_BYTES],
    m: &[u8; 32],
) -> ([u8; 32], [u8; MLKEM768_CT_BYTES]) {
    let h_ek = sha3_256_bytes(ek);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(m);
    g_in[32..].copy_from_slice(&h_ek);
    let kr = sha3_512_bytes(&g_in);
    let k: [u8; 32] = kr[..32].try_into().unwrap();
    let r: [u8; 32] = kr[32..].try_into().unwrap();
    let ct = k_pke_encrypt(ek, m, &r);
    (k, ct)
}

/// NIST FIPS 203 ML-KEM.Decaps_internal with branchless Fujisaki-Okamoto implicit rejection (`32`B shared secret).
pub fn mlkem768_decaps_internal(
    dk: &[u8; MLKEM768_SK_BYTES],
    ct: &[u8; MLKEM768_CT_BYTES],
) -> [u8; 32] {
    let dk_pke: &[u8; 1152] = dk[0..1152].try_into().unwrap();
    let ek_pke: &[u8; MLKEM768_PK_BYTES] = dk[1152..2336].try_into().unwrap();
    let h: &[u8; 32] = dk[2336..2368].try_into().unwrap();
    let z: &[u8; 32] = dk[2368..2400].try_into().unwrap();

    let m_prime = k_pke_decrypt(dk_pke, ct);
    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(&m_prime);
    g_in[32..].copy_from_slice(h);
    let kr_prime = sha3_512_bytes(&g_in);
    let mut k_prime: [u8; 32] = kr_prime[..32].try_into().unwrap();
    let r_prime: [u8; 32] = kr_prime[32..].try_into().unwrap();

    let mut j_in = [0u8; 32 + MLKEM768_CT_BYTES];
    j_in[..32].copy_from_slice(z);
    j_in[32..].copy_from_slice(ct);
    let k_bar: [u8; 32] = shake256_bytes(&j_in, 32).try_into().unwrap();

    let c_prime = k_pke_encrypt(ek_pke, &m_prime, &r_prime);
    // Branchless constant-time mask: 0xff iff ct == c_prime, 0x00 otherwise
    let mut diff = 0u8;
    for i in 0..MLKEM768_CT_BYTES {
        diff |= ct[i] ^ c_prime[i];
    }
    let is_nonzero = ((diff as u16).wrapping_add(0xff) >> 8) as u8;
    let mask = is_nonzero.wrapping_sub(1);
    for i in 0..32 {
        k_prime[i] = (k_prime[i] & mask) | (k_bar[i] & !mask);
    }
    k_prime
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{hex_decode, hex_encode};

    #[test]
    fn fips202_sha3_and_shake_match_official_nist_kat_vectors() {
        assert_eq!(
            hex_encode(&sha3_256_bytes(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex_encode(&sha3_256_bytes(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex_encode(&sha3_512_bytes(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        assert_eq!(
            hex_encode(&shake128_bytes(b"abc", 32)),
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
        );
        assert_eq!(
            hex_encode(&shake256_bytes(b"abc", 32)),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
    }

    #[test]
    fn rfc8439_chacha20_poly1305_matches_official_section_2_8_2_vector() {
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

        let (ct, auth_mac) = chacha20_poly1305_seal(&key, &nonce, &aad, pt);
        assert_eq!(
            hex_encode(&ct),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
        );
        assert_eq!(hex_encode(&auth_mac), "1ae10b594f09e26a7e902ecbd0600691");

        let decrypted = chacha20_poly1305_open(&key, &nonce, &aad, &ct, &auth_mac).unwrap();
        assert_eq!(decrypted, pt);

        // Tampered AAD or tag must fail
        assert!(chacha20_poly1305_open(&key, &nonce, b"tampered", &ct, &auth_mac).is_err());
    }

    #[test]
    fn fips203_ml_kem_768_key_checks_kat_and_implicit_rejection() {
        let d = sha3_256_bytes(b"nist-mlkem768-seed-d");
        let z = sha3_256_bytes(b"nist-mlkem768-seed-z");
        let m = sha3_256_bytes(b"nist-mlkem768-ephemeral-m");

        let (mut ek, mut dk) = mlkem768_keygen_internal(&d, &z);
        assert_eq!(ek.len(), 1184);
        assert_eq!(dk.len(), 2400);
        assert!(mlkem768_check_ek(&ek));
        assert!(mlkem768_check_dk(&dk));

        let (ss_tx, mut ct) = mlkem768_encaps_internal(&ek, &m);
        assert_eq!(ct.len(), 1088);

        let ss_rx = mlkem768_decaps_internal(&dk, &ct);
        assert_eq!(ss_tx, ss_rx);

        // Official IETF HPKE-PQ Appendix A.2 (ML-KEM-768): verify exact pkRm & decaps shared_secret
        let sk_rm = hex_decode(
            "80008d036609972cf761d7e2d3b831e48d3e941cda94fbf9bae09bca87373f9b\
             b7411f58fd3324ba1d0daa5a7b42768c5b53e1df29c28d4f5428a8233a905089",
        )
        .unwrap();
        let d_hpke: [u8; 32] = sk_rm[..32].try_into().unwrap();
        let z_hpke: [u8; 32] = sk_rm[32..].try_into().unwrap();
        let (ek_hpke, dk_hpke) = mlkem768_keygen_internal(&d_hpke, &z_hpke);
        assert!(mlkem768_check_ek(&ek_hpke));
        assert!(mlkem768_check_dk(&dk_hpke));
        let expected_pk_rm = hex_decode(
            "1a9664765a7f3322c86c451287f56dcafb799cc39a17e8c33f911a8703b90b3a\
             99bbd712962c0eb0b9cca65843cd784ada958b261116dea17e0fa2533ca23498\
             c0793078c5b8254d2a162e4042085d3c164d4615270bb56e4393672056c9f1ba\
             bad3b95307b04ed54caa699bcc3cb24b1b488fcc5448d65bf9d8cdb9cc2140b7\
             a18535232c14432e4bcba045bf80e00c8110679375406f278e96218de5662436\
             d96b161829d23bceb66c338b78ab2eb956f90b867738754763ce13f35eac655a\
             eae10949a582810a625964a58f1a6d15ea52ceabb463b211e0e1b19f736e1af4\
             a7d2c02485a4538b1551fcccb996a605ec93719c876a5c86a8782b78565c603c\
             538856228257033831eb99072a1a2d0413b007a7fa9a013efca0ca9800bae097\
             b12790506640cbbbb903d545b87a20adabaebc7c46c781a11fc08f3dea902a30\
             64ceab86525a3e33758e1fc76d17eb9796e0afce3099e2b64300d4586b24ccf2\
             9185c1e26b0ae29925527e79607e48786d27d651a290174f966200b3cea6b28a\
             dd1368a410c753b692f5388763e9530e3a4db61627a56b70d6fc545e5b8712d3\
             546a7c0548a03efe3a1312091434133520b21dc04b6d8b70c01894ca5714cd81\
             1b6f8b671544575bb5016d5e8788abb0206b22a7d8f64a09ca4f4d773ec7029a\
             6bec726aa612bec0213377b3cc8a9218b465abc8b242937fabe57ae932151092\
             c3cba5ae2734088f67244346c93a024506485af5f7ae6a8257f04b912e6c5ab9\
             f12777473b8efb73a8056ee006294ae93ea03a204a09a858d87b09d425881819\
             716b4cee09461daa8fdba8ad0ee81aeb60bd9ab59ba9c59381d3b147244c1d22\
             85b5d79d5154abb794170a945c1a0acf2e4c82a5093371836bd153b6c9bb0fd3\
             f21cc682bf1ad8467ebc88002840815a1bbd340603a8a45c002c3613503c6ab4\
             e8620150c2331987559d6987900a803b05bd4b609f3ef6cbfb74c854eb83552c\
             3db404af93746918eb7afd920434681a2eb618259c791ae58fa7e43fc083c14e\
             3001e09c82e3e31efe61a2126936a7560a4239c85d366d01c67d08a2158d3605\
             e1a8335e42b4c1d8457be130451968ab3c4325553923442892c9bd2a238b9429\
             02b6d1cf5603674811020330c9b8f77d274c885a982167ea995aab3c4ad4c15a\
             2368ab8bbcb3f27064e3cbea93b652c869db424f7722839f4b55e1acafd0a4b1\
             d6b561c3a416cfa2c175933da440b01daa4970e3b1888814dc972fd27030b150\
             51d8348ac75b91752304acf3961670341b334fe9591fd60469d1dac085ca745a\
             e0cbd7d48f951746ac523c42679a105978af3a36dfe36bcccb9386b96c3c4984\
             83d7c8ad869204d7a298d085105c8cd40601782a874bb8337bd00a2cf39650dc\
             499bf32e67233219bc597165124e194252d47f23d78df18b43dcaaa29640269f\
             f9197db15ebf919b3c702e16c01dd80881f627600d35c60c059daa53cd6114cf\
             29f739302996cb3132e17a2e852038569223e2fcc23f6a90559b9b4a1059d85b\
             827fe2568558376cb946f9bca484030988e53f61431ab60a276d9b43a85b3863\
             7aa017535533a00f72064602948c83cb1e050b0584a7628b2697d23476af2b0e\
             68b5d57d4718ede11de2080798a309cc8102fff10ad012bd3d32efdc2052d8fd",
        )
        .unwrap();
        assert_eq!(&ek_hpke[..], &expected_pk_rm[..], "ML-KEM-768 ek mismatch against IETF HPKE-PQ A.2");
        let enc_hpke: [u8; MLKEM768_CT_BYTES] = hex_decode(
            "86a740f005d8a10afb812bf6d0a97ea0c2a5c7a729af0c286418726ace669954\
             45a5f6fc099b498ac3ef9e752ddb7ef88bec618c7fb4516385d681328381924c\
             0723d92ffc9765a25ee558e29b1f7e8a38aff5debec491ef6fbbdca10170f54c\
             2bd08aec077920e59380e5cd81983cecc15b2c4b201f2c2cf70640eeee3224a7\
             849d8efc6404b317ef3b81be28dc1334ab4c71b16682db94ae7115da8069fef8\
             2a9dba4ea1671cfb5707333e4e107631016934480368514d3ead43fb3c916dba\
             86da2071066d288b12b8c9397757e643c41ed7e240c5bdd924e30d923e90af5d\
             03b7adfe1a3bb055195d37309e28a55a10ee859f812d06145a6346354ca8dfd7\
             2a829ef348de166d5dde7e41f60d3387933b41ce33d29c134ab96f2982c51388\
             4e7bcb790d31f0a8371e990c6cc9c1572d25d0efc7c0e979c88e1b6935d74b7b\
             a78d53837ca5e486e8da5e6055d13e0a1f566cbde09caa2e73c1c1f0afb2f7db\
             73a820a738a997639a96dac040e72eb8b18f48e7d9e964e3625ac12883a8a10d\
             2f4f907e7703021347885081ef38c8445698717b947aa7df75f1dd3c320b71a4\
             31dd5d18b0de1ed307dba95a201aaf8ab37d8edd71c5da6097cfea602429abaf\
             d9924de42757fcd203b8bc6feafdac6d4178c7dfeda5435eba612a0a0c603171\
             ce6ec491363c706730667445f69c9754ec0922c9f5dd593894f5c5a928488837\
             6d22002242831babcb86feb2c7ec5df5b463e2469fd7a80d4aa6ce8ac21f48db\
             b95de64ddf15b1bd0f65548122f8f61c9f41a3ea75a2d66e970a04a79dc73c73\
             b3e1ae0420677dcece4b36338d01ef7ff381a09c9aaffd1fc4f46c2461c0b8ee\
             92de43379f086151d7065c4acac7a3ffe9205db754f717f9108ae4e364f6f375\
             acf5a565de7e2c1249a353df05258c8eafdda03410ba2778714cacb64f61d494\
             c4d5bcb420f718954a1db1e937df6b2483ca88b3d78476d3b2c78fe068ac2b58\
             4832c73fcccd2ac38aad93e35c717c1e172ac096eb2909f63ba780d009fc7c83\
             b3acfe5be95be3ab11c25c86638a2cf3a2ebd23cb15b501c77eca0a28dc0a621\
             ef1f337fcd7138e01d1324e985bd7eaf6d745530334b052b8d5c5b22064a623b\
             9c7960d128e1665c8c7f8869d5afe7ed40f02f02edff64c577fd1084253aa40b\
             1f8482725f6416f3e4d59add5002ba6b6d5b7be87a1aa3af89bba6c40838011f\
             93dbb1bda2ecbd24a446619d15841f1ece8e0fb7769bd350d6bdd23ad074d0ef\
             2d683bd7a6e64e97039aa92ea70f84f42ccc6ae0871da60362de0dfc6ea338dc\
             ae3eb2bf4c0e0746588faac369eb8b6b0e38a7a96d265fc5d4a91c9941581687\
             57e9750c80a90b571ec6c914eebf67901c7974732947d3871e41c9d59cd78bfd\
             8e7e1fa6023545d54d2070ef64ecb70daa01f0b508764f6a3ad19d680927e78f\
             86a664e62313b57941524bd9b691cfc514ecca83e172bc1e0c2b2b62ea7d896b\
             3f4218fe39c1fd892b9852ac170524524205ac19ac58102a4e7562d2dd453d80",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let ss_dec = mlkem768_decaps_internal(&dk_hpke, &enc_hpke);
        assert_eq!(
            hex_encode(&ss_dec),
            "750477fb7421ec8e787e4505a99278b0c8aa15b9783453e90939cf1527617dac",
            "ML-KEM-768 shared_secret mismatch against IETF HPKE-PQ A.2"
        );

        // FIPS 203 §7.2 must reject non-canonical 12-bit coefficient >= 3329 (e.g. 0x0fff = 4095)
        ek[0] = 0xff;
        ek[1] |= 0x0f;
        assert!(!mlkem768_check_ek(&ek));

        // FIPS 203 §7.3 must reject corrupted H(ek) hash in dk
        dk[2336] ^= 0x01;
        assert!(!mlkem768_check_dk(&dk));

        // Bit-flip ciphertext triggers FIPS 203 FO implicit rejection (returns J(z||c) != ss_tx)
        ct[0] ^= 0x01;
        let ss_rej = mlkem768_decaps_internal(&mlkem768_keygen_internal(&d, &z).1, &ct);
        assert_ne!(ss_tx, ss_rej);
    }
}
