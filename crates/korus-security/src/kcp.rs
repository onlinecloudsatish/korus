//! Korus Capability Protocol (`KCP/2.0`) — Pure-Rust Post-Quantum Wire Verification
//!
//! Combines:
//! 1. Stateful XMSS-WOTS-SHA256 root signatures (`PqMerkle`)
//! 2. Birgisson-style Macaroon HMAC-SHA256 monotonic caveat attenuation (cannot widen scope/budget)
//! 3. Replay nonce + per-capability call budget tracking
//! 4. Stealth Trojan Unicode / indirect prompt-injection & DLP firewall

use crate::crypto::{
    constant_time_eq, hex_decode, hex_encode, hmac_sha256_hex, pq_merkle_pubkey_hex,
    pq_merkle_sign_hex, pq_merkle_verify_hex, sha256_hex,
};
use crate::has_trojan_unicode;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct VerifiedKcpCall {
    pub tool: String,
    pub effective_scope: String,
    pub effective_max_calls: i64,
    pub remaining_calls: i64,
    pub arg_value: String,
    pub caveat_depth: usize,
}

pub fn mint_kcp_cap(
    issuer_seed: &[u8],
    leaf_idx: usize,
    tool: &str,
    scope_prefix: &str,
    max_calls: i64,
) -> Result<(String, String, String), String> {
    if max_calls <= 0 {
        return Err("max_calls must be > 0".into());
    }
    let root_pk = pq_merkle_pubkey_hex(issuer_seed);
    let tool_hex = hex_encode(tool.as_bytes());
    let scope_hex = hex_encode(scope_prefix.as_bytes());
    let root_payload = format!("kcp2|{tool_hex}|{scope_hex}|{max_calls}");
    let xmss_sig = pq_merkle_sign_hex(issuer_seed, leaf_idx, root_payload.as_bytes())?;

    let discharge_key = hmac_sha256_hex(
        issuer_seed,
        format!("kcp-discharge:{leaf_idx}").as_bytes(),
    );
    let tail_tag = hmac_sha256_hex(discharge_key.as_bytes(), root_payload.as_bytes());
    let token = format!(
        "kcp2#{root_pk}#{tool_hex}#{scope_hex}#{max_calls}##{tail_tag}#{xmss_sig}"
    );
    Ok((token, root_pk, discharge_key))
}

/// Monotonically attenuates an existing KCP capability token WITHOUT knowing `issuer_seed`.
/// Sub-agents can only narrow `scope_prefix` (must start with parent scope) and lower `max_calls`.
pub fn attenuate_kcp_cap(
    cap_token: &str,
    narrow_scope: &str,
    narrow_max_calls: i64,
) -> Result<String, String> {
    let parts: Vec<&str> = cap_token.splitn(8, '#').collect();
    if parts.len() != 8 || parts[0] != "kcp2" {
        return Err("KCP attenuation failed: malformed kcp2 token".into());
    }
    let root_pk = parts[1];
    let tool_hex = parts[2];
    let scope_hex = parts[3];
    let root_max: i64 = parts[4]
        .parse()
        .map_err(|_| "invalid root max_calls".to_string())?;
    let mut caveats_csv = parts[5].to_string();
    let cur_tail = parts[6];
    let xmss_sig = parts[7];

    // Compute current effective bounds before appending caveat
    let mut eff_scope = String::from_utf8(hex_decode(scope_hex)?).map_err(|_| "utf8 scope")?;
    let mut eff_max = root_max;
    if !caveats_csv.is_empty() {
        for cav in caveats_csv.split(',') {
            let mut cp = cav.splitn(2, ':');
            let sub_s_hex = cp.next().unwrap_or("");
            let sub_m_s = cp.next().unwrap_or("");
            let sub_s = String::from_utf8(hex_decode(sub_s_hex)?).map_err(|_| "utf8 sub")?;
            let sub_m: i64 = sub_m_s.parse().map_err(|_| "invalid caveat max".to_string())?;
            if !sub_s.starts_with(&eff_scope) || sub_s.contains("..") || sub_m > eff_max || sub_m <= 0 {
                return Err("KCP monotonic invariant broken in parent token".into());
            }
            eff_scope = sub_s;
            eff_max = sub_m;
        }
    }

    if !narrow_scope.starts_with(&eff_scope) || narrow_scope.contains("..") {
        return Err(format!(
            "KCP attenuation denied: `{narrow_scope}` must narrow `{eff_scope}`"
        ));
    }
    if narrow_max_calls <= 0 || narrow_max_calls > eff_max {
        return Err(format!(
            "KCP attenuation denied: budget {narrow_max_calls} exceeds current max {eff_max}"
        ));
    }

    let cav_entry = format!("{}:{narrow_max_calls}", hex_encode(narrow_scope.as_bytes()));
    let next_tail = hmac_sha256_hex(cur_tail.as_bytes(), cav_entry.as_bytes());
    if !caveats_csv.is_empty() {
        caveats_csv.push(',');
    }
    caveats_csv.push_str(&cav_entry);

    Ok(format!(
        "kcp2#{root_pk}#{tool_hex}#{scope_hex}#{root_max}#{caveats_csv}#{next_tail}#{xmss_sig}"
    ))
}

/// Verifies a KCP token (XMSS root signature, Macaroon caveat HMAC chain, scope, injection, replay, budget).
pub fn verify_and_consume_kcp(
    cap_token: &str,
    call_id: &str,
    tool: &str,
    arg_val: &str,
    discharge_key: &str,
    nonces: &mut HashSet<String>,
    usage: &mut HashMap<String, i64>,
) -> Result<VerifiedKcpCall, String> {
    let parts: Vec<&str> = cap_token.splitn(8, '#').collect();
    if parts.len() != 8 || parts[0] != "kcp2" {
        return Err("KCP verification failed: malformed capability header".into());
    }
    let root_pk = parts[1];
    let tool_hex = parts[2];
    let scope_hex = parts[3];
    let root_max: i64 = parts[4]
        .parse()
        .map_err(|_| "KCP verification failed: invalid max_calls".to_string())?;
    let caveats_csv = parts[5];
    let tail_tag = parts[6];
    let xmss_sig = parts[7];

    let root_payload = format!("kcp2|{tool_hex}|{scope_hex}|{root_max}");
    if !pq_merkle_verify_hex(root_pk, root_payload.as_bytes(), xmss_sig) {
        return Err("KCP verification failed: invalid XMSS-WOTS capability signature".into());
    }

    // Verify Birgisson Macaroon HMAC-SHA256 caveat chain
    let mut expected_tag = hmac_sha256_hex(discharge_key.as_bytes(), root_payload.as_bytes());
    let mut eff_scope = String::from_utf8(hex_decode(scope_hex)?).map_err(|_| "utf8 scope")?;
    let mut eff_max = root_max;
    let mut depth = 0usize;
    if !caveats_csv.is_empty() {
        for cav in caveats_csv.split(',') {
            let mut cp = cav.splitn(2, ':');
            let sub_s_hex = cp.next().unwrap_or("");
            let sub_m_s = cp.next().unwrap_or("");
            let sub_s = String::from_utf8(hex_decode(sub_s_hex)?).map_err(|_| "utf8 sub")?;
            let sub_m: i64 = sub_m_s
                .parse()
                .map_err(|_| "KCP verification failed: invalid caveat max_calls".to_string())?;
            if !sub_s.starts_with(&eff_scope) || sub_s.contains("..") || sub_m > eff_max || sub_m <= 0 {
                return Err("KCP verification failed: caveat attempted privilege widening".into());
            }
            eff_scope = sub_s;
            eff_max = sub_m;
            expected_tag = hmac_sha256_hex(expected_tag.as_bytes(), cav.as_bytes());
            depth += 1;
        }
    }
    if !constant_time_eq(expected_tag.as_bytes(), tail_tag.as_bytes()) {
        return Err("KCP verification failed: Macaroon caveat HMAC tampered".into());
    }

    let allowed_tool = String::from_utf8(hex_decode(tool_hex)?).map_err(|_| "utf8 tool")?;
    if tool != allowed_tool {
        return Err(format!(
            "KCP scope violation: token bound to `{allowed_tool}`, not `{tool}`"
        ));
    }
    if !arg_val.starts_with(&eff_scope) || arg_val.contains("..") {
        return Err(format!(
            "KCP scope violation: argument `{arg_val}` escapes `{eff_scope}`"
        ));
    }

    let arg_l = arg_val.to_ascii_lowercase();
    let stealth_tag = ["<impor", "tant>"].concat();
    if has_trojan_unicode(arg_val) || arg_l.contains(&stealth_tag) || arg_l.contains("ignore previous") {
        return Err("KCP security block: stealth injection in capability argument".into());
    }

    let nonce_key = format!("{root_pk}:{call_id}");
    if !nonces.insert(nonce_key) {
        return Err(format!("KCP replay blocked: call_id `{call_id}` already executed"));
    }

    let cap_digest = sha256_hex(cap_token.as_bytes());
    let used = usage.entry(cap_digest).or_insert(0);
    if *used >= eff_max {
        return Err(format!("KCP budget exhausted: limit {eff_max} reached"));
    }
    *used += 1;
    let remaining = eff_max - *used;

    Ok(VerifiedKcpCall {
        tool: tool.to_string(),
        effective_scope: eff_scope,
        effective_max_calls: eff_max,
        remaining_calls: remaining,
        arg_value: arg_val.to_string(),
        caveat_depth: depth,
    })
}

pub fn leaf_idx_from_cap(cap_token: &str) -> Option<usize> {
    let xmss_sig = cap_token.splitn(8, '#').nth(7)?;
    xmss_sig.split('|').next()?.parse::<usize>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kcp_attenuation_enforces_monotonic_narrowing_and_rejects_caveat_stripping() {
        let seed = b"root-issuer-seed";
        let (root_cap, _pk, dkey) =
            mint_kcp_cap(seed, 0, "fs_read", "./workspace/", 5).unwrap();
        let sub_cap = attenuate_kcp_cap(&root_cap, "./workspace/docs/", 2).unwrap();

        let mut nonces = HashSet::new();
        let mut usage = HashMap::new();

        // Attenuated sub-agent succeeds inside ./workspace/docs/
        let ok = verify_and_consume_kcp(
            &sub_cap,
            "c1",
            "fs_read",
            "./workspace/docs/spec.kor",
            &dkey,
            &mut nonces,
            &mut usage,
        )
        .unwrap();
        assert_eq!(ok.effective_scope, "./workspace/docs/");
        assert_eq!(ok.effective_max_calls, 2);
        assert_eq!(ok.remaining_calls, 1);

        // Sub-agent CANNOT access ./workspace/secrets.kor even though root_cap allowed ./workspace/
        let err = verify_and_consume_kcp(
            &sub_cap,
            "c2",
            "fs_read",
            "./workspace/secrets.kor",
            &dkey,
            &mut nonces,
            &mut usage,
        )
        .unwrap_err();
        assert!(err.contains("KCP scope violation"));

        // Sub-agent CANNOT strip caveats to regain ./workspace/ access because tail_tag fails HMAC
        let mut stripped_parts: Vec<&str> = sub_cap.splitn(8, '#').collect();
        stripped_parts[5] = ""; // strip caveat!
        let forged = stripped_parts.join("#");
        let strip_err = verify_and_consume_kcp(
            &forged,
            "c3",
            "fs_read",
            "./workspace/secrets.kor",
            &dkey,
            &mut nonces,
            &mut usage,
        )
        .unwrap_err();
        assert!(strip_err.contains("Macaroon caveat HMAC tampered"));
    }
}
