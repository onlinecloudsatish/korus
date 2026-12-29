//! NIST FIPS 204 — ML-DSA-65 (Dilithium3) Stateless Post-Quantum Signatures
//! Exact parameters: k=6, l=5, n=256, q=8380417, eta=4, d=13, tau=49, gamma1=2^19, gamma2=(q-1)/32, omega=55
//! Zero external dependencies (`std`-only, SHAKE128/SHAKE256 from `crate::pqc_std`).

use crate::crypto::constant_time_eq;
use crate::pqc_std::{shake128_bytes, shake256_bytes};

pub const MLDSA_N: usize = 256;
pub const MLDSA_Q: i64 = 8_380_417;
pub const MLDSA_D: u32 = 13;
pub const MLDSA_K: usize = 6;
pub const MLDSA_L: usize = 5;
pub const MLDSA_ETA: i64 = 4;
pub const MLDSA_TAU: usize = 49;
pub const MLDSA_BETA: i64 = 196; // tau * eta = 49 * 4
pub const MLDSA_GAMMA1: i64 = 1 << 19; // 524_288
pub const MLDSA_GAMMA2: i64 = (MLDSA_Q - 1) / 32; // 261_888
pub const MLDSA_OMEGA: usize = 55;
pub const MLDSA_CTILDE_BYTES: usize = 48;

pub const MLDSA65_PK_BYTES: usize = 1952; // 32 + 6 * 320
pub const MLDSA65_SK_BYTES: usize = 4032; // 32 + 32 + 64 + 5*128 + 6*128 + 6*416
pub const MLDSA65_SIG_BYTES: usize = 3309; // 48 + 5*640 + 55 + 6

fn bitrev8(x: usize) -> usize {
    let mut r = 0usize;
    for b in 0..8 {
        if (x >> b) & 1 == 1 {
            r |= 1 << (7 - b);
        }
    }
    r
}

fn mod_pow(mut base: i64, mut exp: usize) -> i64 {
    let mut res = 1i64;
    base = base.rem_euclid(MLDSA_Q);
    while exp > 0 {
        if exp & 1 == 1 {
            res = (res * base).rem_euclid(MLDSA_Q);
        }
        base = (base * base).rem_euclid(MLDSA_Q);
        exp >>= 1;
    }
    res
}

fn ntt(mut a: [i64; MLDSA_N]) -> [i64; MLDSA_N] {
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < MLDSA_N {
            m += 1;
            let z = mod_pow(1753, bitrev8(m));
            for j in start..(start + len) {
                let t = (z * a[j + len]).rem_euclid(MLDSA_Q);
                a[j + len] = (a[j] - t).rem_euclid(MLDSA_Q);
                a[j] = (a[j] + t).rem_euclid(MLDSA_Q);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    a
}

fn inv_ntt(mut a: [i64; MLDSA_N]) -> [i64; MLDSA_N] {
    let mut m = 256usize;
    let mut len = 1usize;
    while len < MLDSA_N {
        let mut start = 0usize;
        while start < MLDSA_N {
            m -= 1;
            let z = (MLDSA_Q - mod_pow(1753, bitrev8(m))).rem_euclid(MLDSA_Q);
            for j in start..(start + len) {
                let t = a[j];
                a[j] = (t + a[j + len]).rem_euclid(MLDSA_Q);
                a[j + len] = (z * (t - a[j + len])).rem_euclid(MLDSA_Q);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    // 256^-1 mod 8380417 = 8347681
    for c in &mut a {
        *c = (*c * 8_347_681).rem_euclid(MLDSA_Q);
    }
    a
}

fn poly_add(a: &[i64; MLDSA_N], b: &[i64; MLDSA_N]) -> [i64; MLDSA_N] {
    let mut out = [0i64; MLDSA_N];
    for i in 0..MLDSA_N {
        out[i] = (a[i] + b[i]).rem_euclid(MLDSA_Q);
    }
    out
}

fn poly_sub(a: &[i64; MLDSA_N], b: &[i64; MLDSA_N]) -> [i64; MLDSA_N] {
    let mut out = [0i64; MLDSA_N];
    for i in 0..MLDSA_N {
        out[i] = (a[i] - b[i]).rem_euclid(MLDSA_Q);
    }
    out
}

fn poly_mul_ntt(a: &[i64; MLDSA_N], b: &[i64; MLDSA_N]) -> [i64; MLDSA_N] {
    let mut out = [0i64; MLDSA_N];
    for i in 0..MLDSA_N {
        out[i] = (a[i] * b[i]).rem_euclid(MLDSA_Q);
    }
    out
}

fn center_mod_q(x: i64) -> i64 {
    let r = x.rem_euclid(MLDSA_Q);
    if r > (MLDSA_Q - 1) / 2 {
        r - MLDSA_Q
    } else {
        r
    }
}

fn poly_inf_norm(a: &[i64; MLDSA_N]) -> i64 {
    a.iter().map(|&c| center_mod_q(c).abs()).max().unwrap_or(0)
}

fn power2round(r: i64) -> (i64, i64) {
    let r = r.rem_euclid(MLDSA_Q);
    let m = 1i64 << MLDSA_D;
    let mut r0 = r.rem_euclid(m);
    if r0 > (m >> 1) {
        r0 -= m;
    }
    let r1 = (r - r0) >> MLDSA_D;
    (r1, r0)
}

fn decompose(r: i64) -> (i64, i64) {
    let r = r.rem_euclid(MLDSA_Q);
    let two_g2 = 2 * MLDSA_GAMMA2;
    let mut r0 = r.rem_euclid(two_g2);
    if r0 > MLDSA_GAMMA2 {
        r0 -= two_g2;
    }
    if r - r0 == MLDSA_Q - 1 {
        (0, r0 - 1)
    } else {
        ((r - r0) / two_g2, r0)
    }
}

fn high_bits(r: i64) -> i64 {
    decompose(r).0
}

fn make_hint(z: i64, r: i64) -> u8 {
    let r1 = high_bits(r);
    let v1 = high_bits((r + z).rem_euclid(MLDSA_Q));
    if r1 != v1 { 1 } else { 0 }
}

fn use_hint(h: u8, r: i64) -> i64 {
    let (r1, r0) = decompose(r);
    if h == 0 {
        return r1;
    }
    let m = 16i64; // (q - 1) / (2 * gamma2) = 16
    if r0 > 0 {
        (r1 + 1).rem_euclid(m)
    } else {
        (r1 - 1).rem_euclid(m)
    }
}

fn sample_ntt_a(rho: &[u8; 32], s: u8, r: u8) -> [i64; MLDSA_N] {
    let mut inp = [0u8; 34];
    inp[..32].copy_from_slice(rho);
    inp[32] = s;
    inp[33] = r;
    let stream = shake128_bytes(&inp, 1024);
    let mut a = [0i64; MLDSA_N];
    let mut idx = 0usize;
    let mut pos = 0usize;
    while idx < MLDSA_N && pos + 2 < stream.len() {
        let b0 = stream[pos] as i64;
        let b1 = stream[pos + 1] as i64;
        let b2 = (stream[pos + 2] & 0x7f) as i64;
        pos += 3;
        let cand = b0 | (b1 << 8) | (b2 << 16);
        if cand < MLDSA_Q {
            a[idx] = cand;
            idx += 1;
        }
    }
    a
}

fn rej_bounded_poly(seed: &[u8], nonce: u16) -> [i64; MLDSA_N] {
    let mut inp = Vec::with_capacity(seed.len() + 2);
    inp.extend_from_slice(seed);
    inp.extend_from_slice(&nonce.to_le_bytes());
    let stream = shake256_bytes(&inp, 512);
    let mut a = [0i64; MLDSA_N];
    let mut idx = 0usize;
    for &byte in &stream {
        let z0 = (byte & 0x0f) as i64;
        let z1 = (byte >> 4) as i64;
        if z0 < 9 && idx < MLDSA_N {
            a[idx] = (MLDSA_ETA - z0).rem_euclid(MLDSA_Q);
            idx += 1;
        }
        if z1 < 9 && idx < MLDSA_N {
            a[idx] = (MLDSA_ETA - z1).rem_euclid(MLDSA_Q);
            idx += 1;
        }
        if idx >= MLDSA_N {
            break;
        }
    }
    a
}

fn expand_mask(rho_prime: &[u8; 64], mu_idx: u16) -> [i64; MLDSA_N] {
    let mut inp = [0u8; 66];
    inp[..64].copy_from_slice(rho_prime);
    inp[64..66].copy_from_slice(&mu_idx.to_le_bytes());
    let stream = shake256_bytes(&inp, 640);
    bit_unpack_20(&stream)
}

fn sample_in_ball(c_tilde: &[u8]) -> [i64; MLDSA_N] {
    let stream = shake256_bytes(c_tilde, 512);
    let mut signs = u64::from_le_bytes(stream[0..8].try_into().unwrap());
    let mut pos = 8usize;
    let mut c = [0i64; MLDSA_N];
    for i in (MLDSA_N - MLDSA_TAU)..MLDSA_N {
        let mut j = stream[pos] as usize;
        pos += 1;
        while j > i {
            j = stream[pos] as usize;
            pos += 1;
        }
        c[i] = c[j];
        c[j] = if signs & 1 == 1 { MLDSA_Q - 1 } else { 1 };
        signs >>= 1;
    }
    c
}

fn simple_bit_pack(bits: usize, coeffs: &[i64; MLDSA_N]) -> Vec<u8> {
    let mut out = vec![0u8; 32 * bits];
    let mut bit_pos = 0usize;
    for &c in coeffs {
        let v = c as u64;
        for b in 0..bits {
            if (v >> b) & 1 == 1 {
                out[bit_pos / 8] |= 1 << (bit_pos % 8);
            }
            bit_pos += 1;
        }
    }
    out
}

fn simple_bit_unpack(bits: usize, bytes: &[u8]) -> [i64; MLDSA_N] {
    let mut coeffs = [0i64; MLDSA_N];
    let mut bit_pos = 0usize;
    for coeff in &mut coeffs {
        let mut v = 0i64;
        for b in 0..bits {
            if (bytes[bit_pos / 8] >> (bit_pos % 8)) & 1 == 1 {
                v |= 1i64 << b;
            }
            bit_pos += 1;
        }
        *coeff = v;
    }
    coeffs
}

fn pack_eta4(coeffs: &[i64; MLDSA_N]) -> Vec<u8> {
    let mapped: [i64; MLDSA_N] = coeffs.map(|c| MLDSA_ETA - center_mod_q(c));
    simple_bit_pack(4, &mapped)
}

fn unpack_eta4(bytes: &[u8]) -> [i64; MLDSA_N] {
    simple_bit_unpack(4, bytes).map(|v| (MLDSA_ETA - v).rem_euclid(MLDSA_Q))
}

fn pack_t0(coeffs: &[i64; MLDSA_N]) -> Vec<u8> {
    let mapped: [i64; MLDSA_N] = coeffs.map(|c| (1i64 << (MLDSA_D - 1)) - center_mod_q(c));
    simple_bit_pack(13, &mapped)
}

fn unpack_t0(bytes: &[u8]) -> [i64; MLDSA_N] {
    simple_bit_unpack(13, bytes).map(|v| ((1i64 << (MLDSA_D - 1)) - v).rem_euclid(MLDSA_Q))
}

fn bit_pack_20(coeffs: &[i64; MLDSA_N]) -> Vec<u8> {
    let mapped: [i64; MLDSA_N] = coeffs.map(|c| MLDSA_GAMMA1 - center_mod_q(c));
    simple_bit_pack(20, &mapped)
}

fn bit_unpack_20(bytes: &[u8]) -> [i64; MLDSA_N] {
    simple_bit_unpack(20, bytes).map(|v| (MLDSA_GAMMA1 - v).rem_euclid(MLDSA_Q))
}

fn pack_hint(h: &[[u8; MLDSA_N]; MLDSA_K]) -> Vec<u8> {
    let mut out = vec![0u8; MLDSA_OMEGA + MLDSA_K];
    let mut idx = 0usize;
    for i in 0..MLDSA_K {
        for j in 0..MLDSA_N {
            if h[i][j] != 0 {
                out[idx] = j as u8;
                idx += 1;
            }
        }
        out[MLDSA_OMEGA + i] = idx as u8;
    }
    out
}

fn unpack_hint(bytes: &[u8]) -> Option<[[u8; MLDSA_N]; MLDSA_K]> {
    if bytes.len() != MLDSA_OMEGA + MLDSA_K {
        return None;
    }
    let mut h = [[0u8; MLDSA_N]; MLDSA_K];
    let mut idx = 0usize;
    for i in 0..MLDSA_K {
        let limit = bytes[MLDSA_OMEGA + i] as usize;
        if limit < idx || limit > MLDSA_OMEGA {
            return None;
        }
        let mut prev: Option<u8> = None;
        for &pos_byte in &bytes[idx..limit] {
            if let Some(p) = prev {
                if pos_byte <= p {
                    return None;
                }
            }
            prev = Some(pos_byte);
            h[i][pos_byte as usize] = 1;
        }
        idx = limit;
    }
    for &pad in &bytes[idx..MLDSA_OMEGA] {
        if pad != 0 {
            return None;
        }
    }
    Some(h)
}

/// Generates a deterministic FIPS 204 ML-DSA-65 keypair `(pk: 1952B, sk: 4032B)` from a 32-byte seed.
pub fn mldsa65_keygen_internal(
    xi: &[u8; 32],
) -> ([u8; MLDSA65_PK_BYTES], [u8; MLDSA65_SK_BYTES]) {
    let mut h_in = [0u8; 34];
    h_in[..32].copy_from_slice(xi);
    h_in[32] = MLDSA_K as u8;
    h_in[33] = MLDSA_L as u8;
    let expanded = shake256_bytes(&h_in, 128);
    let rho: [u8; 32] = expanded[0..32].try_into().unwrap();
    let rho_prime = &expanded[32..96];
    let k_seed: [u8; 32] = expanded[96..128].try_into().unwrap();

    let mut a_hat = [[[0i64; MLDSA_N]; MLDSA_L]; MLDSA_K];
    for i in 0..MLDSA_K {
        for j in 0..MLDSA_L {
            a_hat[i][j] = sample_ntt_a(&rho, j as u8, i as u8);
        }
    }

    let mut s1 = [[0i64; MLDSA_N]; MLDSA_L];
    let mut s2 = [[0i64; MLDSA_N]; MLDSA_K];
    for i in 0..MLDSA_L {
        s1[i] = rej_bounded_poly(rho_prime, i as u16);
    }
    for i in 0..MLDSA_K {
        s2[i] = rej_bounded_poly(rho_prime, (MLDSA_L + i) as u16);
    }

    let s1_hat: [[i64; MLDSA_N]; MLDSA_L] = std::array::from_fn(|i| ntt(s1[i]));
    let mut t1 = [[0i64; MLDSA_N]; MLDSA_K];
    let mut t0 = [[0i64; MLDSA_N]; MLDSA_K];
    for i in 0..MLDSA_K {
        let mut acc = [0i64; MLDSA_N];
        for j in 0..MLDSA_L {
            acc = poly_add(&acc, &poly_mul_ntt(&a_hat[i][j], &s1_hat[j]));
        }
        let t_i = poly_add(&inv_ntt(acc), &s2[i]);
        for c in 0..MLDSA_N {
            let (hi, lo) = power2round(t_i[c]);
            t1[i][c] = hi;
            t0[i][c] = lo;
        }
    }

    let mut pk = [0u8; MLDSA65_PK_BYTES];
    pk[0..32].copy_from_slice(&rho);
    for i in 0..MLDSA_K {
        pk[32 + i * 320..32 + (i + 1) * 320].copy_from_slice(&simple_bit_pack(10, &t1[i]));
    }
    let tr = shake256_bytes(&pk, 64);

    let mut sk = [0u8; MLDSA65_SK_BYTES];
    sk[0..32].copy_from_slice(&rho);
    sk[32..64].copy_from_slice(&k_seed);
    sk[64..128].copy_from_slice(&tr);
    let mut off = 128;
    for i in 0..MLDSA_L {
        sk[off..off + 128].copy_from_slice(&pack_eta4(&s1[i]));
        off += 128;
    }
    for i in 0..MLDSA_K {
        sk[off..off + 128].copy_from_slice(&pack_eta4(&s2[i]));
        off += 128;
    }
    for i in 0..MLDSA_K {
        sk[off..off + 416].copy_from_slice(&pack_t0(&t0[i]));
        off += 416;
    }
    (pk, sk)
}

/// FIPS 204 ML-DSA-65 internal deterministic/hedged signing producing exact 3309B signature.
pub fn mldsa65_sign_internal(
    sk: &[u8; MLDSA65_SK_BYTES],
    msg: &[u8],
    rnd: &[u8; 32],
) -> [u8; MLDSA65_SIG_BYTES] {
    let rho: [u8; 32] = sk[0..32].try_into().unwrap();
    let k_seed = &sk[32..64];
    let tr = &sk[64..128];

    let mut off = 128;
    let mut s1_hat = [[0i64; MLDSA_N]; MLDSA_L];
    for i in 0..MLDSA_L {
        s1_hat[i] = ntt(unpack_eta4(&sk[off..off + 128]));
        off += 128;
    }
    let mut s2_hat = [[0i64; MLDSA_N]; MLDSA_K];
    for i in 0..MLDSA_K {
        s2_hat[i] = ntt(unpack_eta4(&sk[off..off + 128]));
        off += 128;
    }
    let mut t0_hat = [[0i64; MLDSA_N]; MLDSA_K];
    for i in 0..MLDSA_K {
        t0_hat[i] = ntt(unpack_t0(&sk[off..off + 416]));
        off += 416;
    }

    let mut a_hat = [[[0i64; MLDSA_N]; MLDSA_L]; MLDSA_K];
    for i in 0..MLDSA_K {
        for j in 0..MLDSA_L {
            a_hat[i][j] = sample_ntt_a(&rho, j as u8, i as u8);
        }
    }

    // Pure ML-DSA M' = [0x00, 0x00] || msg; mu = H(tr || M', 64)
    let mut mu_in = Vec::with_capacity(64 + 2 + msg.len());
    mu_in.extend_from_slice(tr);
    mu_in.extend_from_slice(&[0u8, 0u8]);
    mu_in.extend_from_slice(msg);
    let mu = shake256_bytes(&mu_in, 64);

    let mut rp_in = Vec::with_capacity(32 + 32 + 64);
    rp_in.extend_from_slice(k_seed);
    rp_in.extend_from_slice(rnd);
    rp_in.extend_from_slice(&mu);
    let rho_prime: [u8; 64] = shake256_bytes(&rp_in, 64).try_into().unwrap();

    let mut kappa = 0u16;
    loop {
        let y: [[i64; MLDSA_N]; MLDSA_L] =
            std::array::from_fn(|j| expand_mask(&rho_prime, kappa + j as u16));
        kappa = kappa.wrapping_add(MLDSA_L as u16);

        let y_hat: [[i64; MLDSA_N]; MLDSA_L] = std::array::from_fn(|j| ntt(y[j]));
        let mut w = [[0i64; MLDSA_N]; MLDSA_K];
        let mut w1_packed = Vec::with_capacity(MLDSA_K * 128);
        for i in 0..MLDSA_K {
            let mut acc = [0i64; MLDSA_N];
            for j in 0..MLDSA_L {
                acc = poly_add(&acc, &poly_mul_ntt(&a_hat[i][j], &y_hat[j]));
            }
            w[i] = inv_ntt(acc);
            let w1_i = w[i].map(high_bits);
            w1_packed.extend_from_slice(&simple_bit_pack(4, &w1_i));
        }

        let mut c_in = Vec::with_capacity(64 + w1_packed.len());
        c_in.extend_from_slice(&mu);
        c_in.extend_from_slice(&w1_packed);
        let c_tilde = shake256_bytes(&c_in, MLDSA_CTILDE_BYTES);
        let c_hat = ntt(sample_in_ball(&c_tilde));

        let mut z = [[0i64; MLDSA_N]; MLDSA_L];
        let mut z_ok = true;
        for j in 0..MLDSA_L {
            let cs1 = inv_ntt(poly_mul_ntt(&c_hat, &s1_hat[j]));
            z[j] = poly_add(&y[j], &cs1);
            if poly_inf_norm(&z[j]) >= MLDSA_GAMMA1 - MLDSA_BETA {
                z_ok = false;
                break;
            }
        }
        if !z_ok {
            continue;
        }

        let mut r0_ok = true;
        let mut w_minus_cs2 = [[0i64; MLDSA_N]; MLDSA_K];
        for i in 0..MLDSA_K {
            let cs2 = inv_ntt(poly_mul_ntt(&c_hat, &s2_hat[i]));
            w_minus_cs2[i] = poly_sub(&w[i], &cs2);
            let r0_norm = w_minus_cs2[i]
                .iter()
                .map(|&v| decompose(v).1.abs())
                .max()
                .unwrap_or(0);
            if r0_norm >= MLDSA_GAMMA2 - MLDSA_BETA {
                r0_ok = false;
                break;
            }
        }
        if !r0_ok {
            continue;
        }

        let mut h = [[0u8; MLDSA_N]; MLDSA_K];
        let mut h_count = 0usize;
        let mut ct0_ok = true;
        for i in 0..MLDSA_K {
            let ct0 = inv_ntt(poly_mul_ntt(&c_hat, &t0_hat[i]));
            if poly_inf_norm(&ct0) >= MLDSA_GAMMA2 {
                ct0_ok = false;
                break;
            }
            for idx in 0..MLDSA_N {
                let neg_ct0 = (MLDSA_Q - ct0[idx]).rem_euclid(MLDSA_Q);
                let r_plus_ct0 = (w_minus_cs2[i][idx] + ct0[idx]).rem_euclid(MLDSA_Q);
                let bit = make_hint(neg_ct0, r_plus_ct0);
                h[i][idx] = bit;
                h_count += bit as usize;
            }
        }
        if !ct0_ok || h_count > MLDSA_OMEGA {
            continue;
        }

        let mut sig = [0u8; MLDSA65_SIG_BYTES];
        sig[0..MLDSA_CTILDE_BYTES].copy_from_slice(&c_tilde);
        let mut soff = MLDSA_CTILDE_BYTES;
        for j in 0..MLDSA_L {
            sig[soff..soff + 640].copy_from_slice(&bit_pack_20(&z[j]));
            soff += 640;
        }
        sig[soff..MLDSA65_SIG_BYTES].copy_from_slice(&pack_hint(&h));
        return sig;
    }
}

/// FIPS 204 ML-DSA-65 verification. Returns `true` iff `(pk, msg, sig)` is mathematically valid.
pub fn mldsa65_verify_internal(
    pk: &[u8; MLDSA65_PK_BYTES],
    msg: &[u8],
    sig: &[u8; MLDSA65_SIG_BYTES],
) -> bool {
    let rho: [u8; 32] = pk[0..32].try_into().unwrap();
    let mut t1_hat = [[0i64; MLDSA_N]; MLDSA_K];
    for i in 0..MLDSA_K {
        let t1_i = simple_bit_unpack(10, &pk[32 + i * 320..32 + (i + 1) * 320])
            .map(|c| (c << MLDSA_D).rem_euclid(MLDSA_Q));
        t1_hat[i] = ntt(t1_i);
    }

    let c_tilde = &sig[0..MLDSA_CTILDE_BYTES];
    let mut soff = MLDSA_CTILDE_BYTES;
    let mut z_hat = [[0i64; MLDSA_N]; MLDSA_L];
    for j in 0..MLDSA_L {
        let z_j = bit_unpack_20(&sig[soff..soff + 640]);
        if poly_inf_norm(&z_j) >= MLDSA_GAMMA1 - MLDSA_BETA {
            return false;
        }
        z_hat[j] = ntt(z_j);
        soff += 640;
    }
    let Some(h) = unpack_hint(&sig[soff..MLDSA65_SIG_BYTES]) else {
        return false;
    };

    let tr = shake256_bytes(pk, 64);
    let mut mu_in = Vec::with_capacity(64 + 2 + msg.len());
    mu_in.extend_from_slice(&tr);
    mu_in.extend_from_slice(&[0u8, 0u8]);
    mu_in.extend_from_slice(msg);
    let mu = shake256_bytes(&mu_in, 64);

    let c_hat = ntt(sample_in_ball(c_tilde));
    let mut w1_packed = Vec::with_capacity(MLDSA_K * 128);
    for i in 0..MLDSA_K {
        let mut az = [0i64; MLDSA_N];
        for j in 0..MLDSA_L {
            let a_ij = sample_ntt_a(&rho, j as u8, i as u8);
            az = poly_add(&az, &poly_mul_ntt(&a_ij, &z_hat[j]));
        }
        let ct1 = poly_mul_ntt(&c_hat, &t1_hat[i]);
        let w_approx = inv_ntt(poly_sub(&az, &ct1));
        let mut w1_i = [0i64; MLDSA_N];
        for idx in 0..MLDSA_N {
            w1_i[idx] = use_hint(h[i][idx], w_approx[idx]);
        }
        w1_packed.extend_from_slice(&simple_bit_pack(4, &w1_i));
    }

    let mut c_in = Vec::with_capacity(64 + w1_packed.len());
    c_in.extend_from_slice(&mu);
    c_in.extend_from_slice(&w1_packed);
    let c_tilde_prime = shake256_bytes(&c_in, MLDSA_CTILDE_BYTES);
    constant_time_eq(c_tilde, &c_tilde_prime)
}

/// FIPS 204 Algorithm 2 ML-DSA-65 context-bound signing (`ctx.len() <= 255`).
pub fn mldsa65_sign_ctx(
    sk: &[u8; MLDSA65_SK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
) -> Result<[u8; MLDSA65_SIG_BYTES], String> {
    if ctx.len() > 255 {
        return Err("FIPS 204 context string exceeds 255 bytes".into());
    }
    let tr = &sk[64..128];
    let mut mu_in = Vec::with_capacity(64 + 2 + ctx.len() + msg.len());
    mu_in.extend_from_slice(tr);
    mu_in.push(0x00);
    mu_in.push(ctx.len() as u8);
    mu_in.extend_from_slice(ctx);
    mu_in.extend_from_slice(msg);
    let mu: [u8; 64] = shake256_bytes(&mu_in, 64).try_into().unwrap();
    Ok(mldsa65_sign_mu(sk, &mu, rnd))
}

/// FIPS 204 Algorithm 3 ML-DSA-65 context-bound verification (`ctx.len() <= 255`).
pub fn mldsa65_verify_ctx(
    pk: &[u8; MLDSA65_PK_BYTES],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; MLDSA65_SIG_BYTES],
) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    let tr = shake256_bytes(pk, 64);
    let mut mu_in = Vec::with_capacity(64 + 2 + ctx.len() + msg.len());
    mu_in.extend_from_slice(&tr);
    mu_in.push(0x00);
    mu_in.push(ctx.len() as u8);
    mu_in.extend_from_slice(ctx);
    mu_in.extend_from_slice(msg);
    let mu: [u8; 64] = shake256_bytes(&mu_in, 64).try_into().unwrap();
    mldsa65_verify_mu(pk, &mu, sig)
}

fn mldsa65_sign_mu(
    sk: &[u8; MLDSA65_SK_BYTES],
    mu: &[u8; 64],
    rnd: &[u8; 32],
) -> [u8; MLDSA65_SIG_BYTES] {
    let rho: [u8; 32] = sk[0..32].try_into().unwrap();
    let k_seed = &sk[32..64];
    let mut off = 128;
    let mut s1_hat = [[0i64; MLDSA_N]; MLDSA_L];
    for i in 0..MLDSA_L {
        s1_hat[i] = ntt(unpack_eta4(&sk[off..off + 128]));
        off += 128;
    }
    let mut s2_hat = [[0i64; MLDSA_N]; MLDSA_K];
    for i in 0..MLDSA_K {
        s2_hat[i] = ntt(unpack_eta4(&sk[off..off + 128]));
        off += 128;
    }
    let mut t0_hat = [[0i64; MLDSA_N]; MLDSA_K];
    for i in 0..MLDSA_K {
        t0_hat[i] = ntt(unpack_t0(&sk[off..off + 416]));
        off += 416;
    }
    let mut a_hat = [[[0i64; MLDSA_N]; MLDSA_L]; MLDSA_K];
    for i in 0..MLDSA_K {
        for j in 0..MLDSA_L {
            a_hat[i][j] = sample_ntt_a(&rho, j as u8, i as u8);
        }
    }
    let mut rp_in = Vec::with_capacity(32 + 32 + 64);
    rp_in.extend_from_slice(k_seed);
    rp_in.extend_from_slice(rnd);
    rp_in.extend_from_slice(mu);
    let rho_prime: [u8; 64] = shake256_bytes(&rp_in, 64).try_into().unwrap();
    let mut kappa = 0u16;
    loop {
        let y: [[i64; MLDSA_N]; MLDSA_L] =
            std::array::from_fn(|j| expand_mask(&rho_prime, kappa + j as u16));
        kappa = kappa.wrapping_add(MLDSA_L as u16);
        let y_hat: [[i64; MLDSA_N]; MLDSA_L] = std::array::from_fn(|j| ntt(y[j]));
        let mut w = [[0i64; MLDSA_N]; MLDSA_K];
        let mut w1_packed = Vec::with_capacity(MLDSA_K * 128);
        for i in 0..MLDSA_K {
            let mut acc = [0i64; MLDSA_N];
            for j in 0..MLDSA_L {
                acc = poly_add(&acc, &poly_mul_ntt(&a_hat[i][j], &y_hat[j]));
            }
            w[i] = inv_ntt(acc);
            let w1_i = w[i].map(high_bits);
            w1_packed.extend_from_slice(&simple_bit_pack(4, &w1_i));
        }
        let mut c_in = Vec::with_capacity(64 + w1_packed.len());
        c_in.extend_from_slice(mu);
        c_in.extend_from_slice(&w1_packed);
        let c_tilde = shake256_bytes(&c_in, MLDSA_CTILDE_BYTES);
        let c_hat = ntt(sample_in_ball(&c_tilde));
        let mut z = [[0i64; MLDSA_N]; MLDSA_L];
        let mut z_ok = true;
        for j in 0..MLDSA_L {
            let cs1 = inv_ntt(poly_mul_ntt(&c_hat, &s1_hat[j]));
            z[j] = poly_add(&y[j], &cs1);
            // Branchless-style full scan so coefficient failure position isn't short-circuited
            let mut max_c = 0i64;
            for &coef in &z[j] {
                let c_centered = center_mod_q(coef).abs();
                if c_centered > max_c {
                    max_c = c_centered;
                }
            }
            if max_c >= MLDSA_GAMMA1 - MLDSA_BETA {
                z_ok = false;
            }
        }
        if !z_ok {
            continue;
        }
        let mut r0_ok = true;
        let mut w_minus_cs2 = [[0i64; MLDSA_N]; MLDSA_K];
        for i in 0..MLDSA_K {
            let cs2 = inv_ntt(poly_mul_ntt(&c_hat, &s2_hat[i]));
            w_minus_cs2[i] = poly_sub(&w[i], &cs2);
            let r0_norm = w_minus_cs2[i]
                .iter()
                .map(|&v| decompose(v).1.abs())
                .max()
                .unwrap_or(0);
            if r0_norm >= MLDSA_GAMMA2 - MLDSA_BETA {
                r0_ok = false;
            }
        }
        if !r0_ok {
            continue;
        }
        let mut h = [[0u8; MLDSA_N]; MLDSA_K];
        let mut h_count = 0usize;
        let mut ct0_ok = true;
        for i in 0..MLDSA_K {
            let ct0 = inv_ntt(poly_mul_ntt(&c_hat, &t0_hat[i]));
            if poly_inf_norm(&ct0) >= MLDSA_GAMMA2 {
                ct0_ok = false;
                break;
            }
            for idx in 0..MLDSA_N {
                let neg_ct0 = (MLDSA_Q - ct0[idx]).rem_euclid(MLDSA_Q);
                let r_plus_ct0 = (w_minus_cs2[i][idx] + ct0[idx]).rem_euclid(MLDSA_Q);
                let bit = make_hint(neg_ct0, r_plus_ct0);
                h[i][idx] = bit;
                h_count += bit as usize;
            }
        }
        if !ct0_ok || h_count > MLDSA_OMEGA {
            continue;
        }
        let mut sig = [0u8; MLDSA65_SIG_BYTES];
        sig[0..MLDSA_CTILDE_BYTES].copy_from_slice(&c_tilde);
        let mut soff = MLDSA_CTILDE_BYTES;
        for j in 0..MLDSA_L {
            sig[soff..soff + 640].copy_from_slice(&bit_pack_20(&z[j]));
            soff += 640;
        }
        sig[soff..MLDSA65_SIG_BYTES].copy_from_slice(&pack_hint(&h));
        return sig;
    }
}

fn mldsa65_verify_mu(
    pk: &[u8; MLDSA65_PK_BYTES],
    mu: &[u8; 64],
    sig: &[u8; MLDSA65_SIG_BYTES],
) -> bool {
    let rho: [u8; 32] = pk[0..32].try_into().unwrap();
    let mut t1_hat = [[0i64; MLDSA_N]; MLDSA_K];
    for i in 0..MLDSA_K {
        let t1_i = simple_bit_unpack(10, &pk[32 + i * 320..32 + (i + 1) * 320])
            .map(|c| (c << MLDSA_D).rem_euclid(MLDSA_Q));
        t1_hat[i] = ntt(t1_i);
    }
    let c_tilde = &sig[0..MLDSA_CTILDE_BYTES];
    let mut soff = MLDSA_CTILDE_BYTES;
    let mut z_hat = [[0i64; MLDSA_N]; MLDSA_L];
    for j in 0..MLDSA_L {
        let z_j = bit_unpack_20(&sig[soff..soff + 640]);
        if poly_inf_norm(&z_j) >= MLDSA_GAMMA1 - MLDSA_BETA {
            return false;
        }
        z_hat[j] = ntt(z_j);
        soff += 640;
    }
    let Some(h) = unpack_hint(&sig[soff..MLDSA65_SIG_BYTES]) else {
        return false;
    };
    let c_hat = ntt(sample_in_ball(c_tilde));
    let mut w1_packed = Vec::with_capacity(MLDSA_K * 128);
    for i in 0..MLDSA_K {
        let mut az = [0i64; MLDSA_N];
        for j in 0..MLDSA_L {
            let a_ij = sample_ntt_a(&rho, j as u8, i as u8);
            az = poly_add(&az, &poly_mul_ntt(&a_ij, &z_hat[j]));
        }
        let ct1 = poly_mul_ntt(&c_hat, &t1_hat[i]);
        let w_approx = inv_ntt(poly_sub(&az, &ct1));
        let mut w1_i = [0i64; MLDSA_N];
        for idx in 0..MLDSA_N {
            w1_i[idx] = use_hint(h[i][idx], w_approx[idx]);
        }
        w1_packed.extend_from_slice(&simple_bit_pack(4, &w1_i));
    }
    let mut c_in = Vec::with_capacity(64 + w1_packed.len());
    c_in.extend_from_slice(mu);
    c_in.extend_from_slice(&w1_packed);
    let c_tilde_prime = shake256_bytes(&c_in, MLDSA_CTILDE_BYTES);
    constant_time_eq(c_tilde, &c_tilde_prime)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc_std::sha3_256_bytes;

    #[test]
    fn fips204_mldsa65_exact_sizes_signs_verifies_and_rejects_forgery() {
        let xi = sha3_256_bytes(b"korus-fips204-mldsa65-seed");
        let rnd = sha3_256_bytes(b"korus-fips204-hedged-rnd");
        let (pk, sk) = mldsa65_keygen_internal(&xi);
        assert_eq!(pk.len(), 1952);
        assert_eq!(sk.len(), 4032);

        let msg = b"Production artifact signed under NIST FIPS 204 ML-DSA-65";
        let mut sig = mldsa65_sign_internal(&sk, msg, &rnd);
        assert_eq!(sig.len(), 3309);
        assert!(mldsa65_verify_internal(&pk, msg, &sig));

        // FIPS 204 Algorithm 2/3 context domain separation
        let ctx_sig = mldsa65_sign_ctx(&sk, msg, b"korus-kcp-v3", &[0u8; 32]).unwrap();
        assert!(mldsa65_verify_ctx(&pk, msg, b"korus-kcp-v3", &ctx_sig));
        assert!(!mldsa65_verify_ctx(&pk, msg, b"wrong-ctx", &ctx_sig));
        assert!(!mldsa65_verify_ctx(&pk, msg, b"", &ctx_sig));

        // Verify algebraic FIPS 204 invariants: Power2Round & SampleInBall weight = 49
        for r in (0..MLDSA_Q).step_by(337) {
            let (r1, r0) = power2round(r);
            assert_eq!((r1 * (1 << MLDSA_D) + r0).rem_euclid(MLDSA_Q), r);
            assert!(r0.abs() <= (1 << (MLDSA_D - 1)));
        }
        let c = sample_in_ball(&ctx_sig[..MLDSA_CTILDE_BYTES]);
        let weight = c.iter().filter(|&&v| v == 1 || v == MLDSA_Q - 1).count();
        assert_eq!(weight, MLDSA_TAU);
        assert!(c.iter().all(|&v| v == 0 || v == 1 || v == MLDSA_Q - 1));

        // Official NIST ACVP ML-DSA Spec Table 1 (ML-DSA-65 KeyGen SHA2-256(pk||sk) + Sign_internal SHA2-256(sig))
        for (seed_hex, expected_kh, m_prime_hex, expected_sh) in [
            (
                "464756A985E5DF03739D95DD309C1ED9C5B04254CC294E7E7EB9B9365EE15117",
                "ae95ea0daa80199e7b4a74eb5a1b1dc6c3805bd01d2fa78d7c4fba8c255aa13d",
                "491101BBA044DE6E44A63796C33CDA051BB05A60725B87AF4BA9DB940C03AC09",
                "8e08ea0c8db941685b9905a73b0b57bad3500b1f73490480b24375b41230cc04",
            ),
            (
                "235A48DB4CA7916B884F424A8586EFD517E87C64AECEC0FCE9A3CC212BA1522E",
                "1ac58a909db4d7bc2473ab5e24af768279c76f86a82d448258e24eea4ea6b713",
                "F8CE85CB2EC474FFBF5A3FFAE029CE6F4526B8D597655067F97F438B81071E9B",
                "ae9531a01738615b6d33c77b3ff618a86e101fdc4c8504681f0edfa64511ad63",
            ),
            (
                "E13131B705A760305FEFFEBFE99082E2691A444BBEFCC3EDF67D909886200207",
                "b422093f95cc489c52f4fa2b8973a2fddd44426d1d04d1aaeefc8715d417181f",
                "CD365512C7E61BBAA130800B37F3BB46AAF1BEEF3742EA8A9010A6DD4576ED0B",
                "3c55e604deca7b89a99305d7a391c35f66a17c1923f467675ec951c0948d21c9",
            ),
        ] {
            let acvp_seed: [u8; 32] = crate::crypto::hex_decode(seed_hex)
                .unwrap()
                .try_into()
                .unwrap();
            let (acvp_pk, acvp_sk) = mldsa65_keygen_internal(&acvp_seed);
            let mut pk_sk = Vec::with_capacity(acvp_pk.len() + acvp_sk.len());
            pk_sk.extend_from_slice(&acvp_pk);
            pk_sk.extend_from_slice(&acvp_sk);
            assert_eq!(
                crate::crypto::sha256_hex(&pk_sk),
                expected_kh,
                "ML-DSA-65 KeyGen SHA2-256(pk||sk) mismatch against NIST ACVP Table 1"
            );

            // FIPS 204 Algorithm 7 deterministic Sign_internal check (M' raw, rnd=0)
            let m_prime = crate::crypto::hex_decode(m_prime_hex).unwrap();
            let tr = &acvp_sk[64..128];
            let mut mu_in = Vec::with_capacity(64 + m_prime.len());
            mu_in.extend_from_slice(tr);
            mu_in.extend_from_slice(&m_prime);
            let mu: [u8; 64] = shake256_bytes(&mu_in, 64).try_into().unwrap();
            let acvp_sig = mldsa65_sign_mu(&acvp_sk, &mu, &[0u8; 32]);
            assert_eq!(
                crate::crypto::sha256_hex(&acvp_sig),
                expected_sh,
                "ML-DSA-65 Sign_internal SHA2-256(sig) mismatch against NIST ACVP Table 1"
            );
            assert!(mldsa65_verify_mu(&acvp_pk, &mu, &acvp_sig));
        }

        // Tampered message & wrong PK & bit-flipped signature must fail
        assert!(!mldsa65_verify_internal(&pk, b"tampered", &sig));
        let (pk2, _) = mldsa65_keygen_internal(&sha3_256_bytes(b"other-seed"));
        assert!(!mldsa65_verify_internal(&pk2, msg, &sig));
        sig[100] ^= 0x01;
        assert!(!mldsa65_verify_internal(&pk, msg, &sig));
    }
}
