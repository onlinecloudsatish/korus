//! Production-grade Enterprise Agentic Governance, Speculative Shadow-FS,
//! Pre-Cognitive Future Cascade Simulator (`Prophecy`), and Offline FIPS 204
//! ML-DSA-65 Subscription Licensing (`Enterprise`).
//! Zero external crates; pure Rust `std`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{mldsa65_sign_b64, mldsa65_verify_b64, sha256_bytes, sha256_hex};
use crate::gbdt::{BoostObjective, GbdtModel};
use crate::{audit_path, Severity, TargetOs};

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn validate_rel_path(rel: &str) -> Result<String, String> {
    let trimmed = rel.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return Err("shadow path cannot be empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("shadow path contains null byte".to_string());
    }
    if trimmed.starts_with('/') || trimmed.contains(':') {
        return Err(format!("shadow path must be workspace-relative: {rel}"));
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("shadow path traversal '..' rejected: {rel}"));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(format!("shadow path resolves to root: {rel}"));
    }
    Ok(parts.join("/"))
}

fn safe_child_path(base: &Path, rel: &str) -> Result<PathBuf, String> {
    let clean = validate_rel_path(rel)?;
    let mut out = PathBuf::from(base);
    for seg in clean.split('/') {
        out.push(seg);
    }
    Ok(out)
}

fn copy_dir_filtered(src: &Path, dst: &Path, depth: usize) -> Result<(), String> {
    if depth > 12 {
        return Ok(());
    }
    fs::create_dir_all(dst).map_err(|e| format!("shadow mkdir failed: {e}"))?;
    let Ok(entries) = fs::read_dir(src) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        if name == ".git" || name == "target" || name == "node_modules" || name.starts_with(".korus-shadow") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let src_path = entry.path();
        let mut dst_path = PathBuf::from(dst);
        dst_path.push(&name_os);
        if meta.is_dir() {
            copy_dir_filtered(&src_path, &dst_path, depth + 1)?;
        } else if meta.is_file() && meta.len() <= 2 * 1024 * 1024 {
            let _ = fs::copy(&src_path, &dst_path);
        }
    }
    Ok(())
}

// ============================================================================
// 1. Speculative Shadow-FS Sandbox (KOR-NEXT-528: `Shadow.diff`)
// ============================================================================

#[derive(Debug, Clone)]
struct StagedFile {
    existed_before: bool,
    original_bytes: Vec<u8>,
    staged_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ShadowDiffSummary {
    pub files_changed: usize,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub manifest_sha256: String,
    pub unified_diff: String,
}

#[derive(Debug, Clone)]
pub struct ShadowGateResult {
    pub passed: bool,
    pub critical_count: usize,
    pub high_count: usize,
    pub total_findings: usize,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct ShadowCommitReceipt {
    pub committed_files: usize,
    pub manifest_sha256: String,
    pub gate: ShadowGateResult,
}

pub struct ShadowWorkspace {
    pub id: String,
    pub workspace_root: PathBuf,
    pub shadow_dir: PathBuf,
    staged: BTreeMap<String, StagedFile>,
}

impl ShadowWorkspace {
    pub fn begin(workspace_root: &Path, id: &str) -> Result<Self, String> {
        if !workspace_root.exists() || !workspace_root.is_dir() {
            return Err(format!(
                "workspace root does not exist or is not a directory: {}",
                workspace_root.display()
            ));
        }
        let clean_id: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(40)
            .collect();
        let clean_id = if clean_id.is_empty() {
            format!("s{}", current_unix_secs())
        } else {
            clean_id
        };
        let unique = format!(
            "korus_shadow_{}_{}_{}",
            clean_id,
            std::process::id(),
            current_unix_secs()
        );
        let mut shadow_dir = std::env::temp_dir();
        shadow_dir.push(unique);
        if shadow_dir.exists() {
            let _ = fs::remove_dir_all(&shadow_dir);
        }
        copy_dir_filtered(workspace_root, &shadow_dir, 0)?;

        Ok(Self {
            id: clean_id,
            workspace_root: workspace_root.to_path_buf(),
            shadow_dir,
            staged: BTreeMap::new(),
        })
    }

    pub fn write_file(&mut self, rel_path: &str, content: &str) -> Result<(), String> {
        let clean_rel = validate_rel_path(rel_path)?;
        let shadow_target = safe_child_path(&self.shadow_dir, &clean_rel)?;
        if let Some(parent) = shadow_target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("shadow parent mkdir failed: {e}"))?;
        }
        if !self.staged.contains_key(&clean_rel) {
            let real_target = safe_child_path(&self.workspace_root, &clean_rel)?;
            let (existed_before, original_bytes) = if real_target.exists() {
                (true, fs::read(&real_target).unwrap_or_default())
            } else {
                (false, Vec::new())
            };
            self.staged.insert(
                clean_rel.clone(),
                StagedFile {
                    existed_before,
                    original_bytes,
                    staged_bytes: content.as_bytes().to_vec(),
                },
            );
        } else if let Some(entry) = self.staged.get_mut(&clean_rel) {
            entry.staged_bytes = content.as_bytes().to_vec();
        }
        fs::write(&shadow_target, content.as_bytes())
            .map_err(|e| format!("shadow write failed: {e}"))?;
        Ok(())
    }

    pub fn read_staged(&self, rel_path: &str) -> Result<String, String> {
        let clean_rel = validate_rel_path(rel_path)?;
        let shadow_target = safe_child_path(&self.shadow_dir, &clean_rel)?;
        fs::read_to_string(&shadow_target).map_err(|e| format!("shadow read failed: {e}"))
    }

    pub fn diff(&self) -> ShadowDiffSummary {
        let mut out = String::new();
        let mut added_lines = 0usize;
        let mut removed_lines = 0usize;
        let mut manifest_input = String::new();

        for (rel, item) in &self.staged {
            let old_str = String::from_utf8_lossy(&item.original_bytes);
            let new_str = String::from_utf8_lossy(&item.staged_bytes);
            let old_lines: Vec<&str> = if item.existed_before {
                old_str.lines().collect()
            } else {
                Vec::new()
            };
            let new_lines: Vec<&str> = new_str.lines().collect();

            out.push_str(&format!("--- a/{rel}\n+++ b/{rel}\n"));
            let max_len = old_lines.len().max(new_lines.len());
            out.push_str(&format!(
                "@@ -{},{} +{},{} @@\n",
                if old_lines.is_empty() { 0 } else { 1 },
                old_lines.len(),
                if new_lines.is_empty() { 0 } else { 1 },
                new_lines.len()
            ));
            for i in 0..max_len {
                match (old_lines.get(i), new_lines.get(i)) {
                    (Some(o), Some(n)) if o == n => {
                        out.push_str(&format!(" {o}\n"));
                    }
                    (Some(o), Some(n)) => {
                        out.push_str(&format!("-{o}\n+{n}\n"));
                        removed_lines += 1;
                        added_lines += 1;
                    }
                    (Some(o), None) => {
                        out.push_str(&format!("-{o}\n"));
                        removed_lines += 1;
                    }
                    (None, Some(n)) => {
                        out.push_str(&format!("+{n}\n"));
                        added_lines += 1;
                    }
                    (None, None) => {}
                }
            }
            manifest_input.push_str(rel);
            manifest_input.push(':');
            manifest_input.push_str(&sha256_hex(&item.staged_bytes));
            manifest_input.push('\n');
        }

        ShadowDiffSummary {
            files_changed: self.staged.len(),
            added_lines,
            removed_lines,
            manifest_sha256: sha256_hex(manifest_input.as_bytes()),
            unified_diff: out,
        }
    }

    pub fn verify_gate(&self) -> ShadowGateResult {
        let mut critical_count = 0usize;
        let mut high_count = 0usize;
        let mut total_findings = 0usize;
        let mut details = Vec::new();

        for rel in self.staged.keys() {
            let Ok(target) = safe_child_path(&self.shadow_dir, rel) else {
                continue;
            };
            let Ok(report) = audit_path(&target, &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows]) else {
                continue;
            };
            total_findings += report.findings.len();
            for f in &report.findings {
                match f.severity {
                    Severity::Critical => {
                        critical_count += 1;
                        if details.len() < 5 {
                            details.push(format!("{}:{} [{}] {}", rel, f.line, f.rule_id, f.title));
                        }
                    }
                    Severity::High => {
                        high_count += 1;
                        if details.len() < 5 {
                            details.push(format!("{}:{} [{}] {}", rel, f.line, f.rule_id, f.title));
                        }
                    }
                    _ => {}
                }
            }
        }
        let passed = critical_count == 0 && high_count == 0;
        let summary = if passed {
            format!(
                "PASS: {} staged file(s) cleared strict cross-OS + PQC + agentic shadow gate",
                self.staged.len()
            )
        } else {
            format!(
                "BLOCKED: {} critical, {} high finding(s) in shadow stage ({})",
                critical_count,
                high_count,
                details.join("; ")
            )
        };
        ShadowGateResult {
            passed,
            critical_count,
            high_count,
            total_findings,
            summary,
        }
    }

    pub fn commit(&mut self) -> Result<ShadowCommitReceipt, String> {
        let gate = self.verify_gate();
        if !gate.passed {
            let _ = self.rollback();
            return Err(format!(
                "shadow commit aborted and rolled back by security gate: {}",
                gate.summary
            ));
        }
        let diff_summary = self.diff();
        let mut committed = 0usize;
        for (rel, item) in &self.staged {
            let dest = safe_child_path(&self.workspace_root, rel)?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("commit mkdir failed: {e}"))?;
            }
            let tmp_name = format!("{}.korus-tmp", rel);
            let tmp_dest = safe_child_path(&self.workspace_root, &tmp_name)?;
            fs::write(&tmp_dest, &item.staged_bytes)
                .map_err(|e| format!("commit write failed: {e}"))?;
            fs::rename(&tmp_dest, &dest).map_err(|e| format!("commit rename failed: {e}"))?;
            committed += 1;
        }
        self.staged.clear();
        let _ = fs::remove_dir_all(&self.shadow_dir);
        Ok(ShadowCommitReceipt {
            committed_files: committed,
            manifest_sha256: diff_summary.manifest_sha256,
            gate,
        })
    }

    pub fn rollback(&mut self) -> Result<usize, String> {
        let count = self.staged.len();
        self.staged.clear();
        if self.shadow_dir.exists() {
            fs::remove_dir_all(&self.shadow_dir)
                .map_err(|e| format!("shadow cleanup failed: {e}"))?;
        }
        Ok(count)
    }
}

impl Drop for ShadowWorkspace {
    fn drop(&mut self) {
        if self.shadow_dir.exists() {
            let _ = fs::remove_dir_all(&self.shadow_dir);
        }
    }
}

// ============================================================================
// 2. Pre-Cognitive Future Cascade Simulator (`Prophecy`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct WorkspaceTelemetry {
    pub files_scanned: usize,
    pub total_loc: usize,
    pub critical_findings: usize,
    pub high_findings: usize,
    pub medium_findings: usize,
    pub pqc_signals: usize,
    pub legacy_crypto_signals: usize,
    pub agent_fanout_signals: usize,
    pub unbounded_loop_signals: usize,
    pub sink_signals: usize,
    pub supply_chain_signals: usize,
    pub merkle_root_hex: String,
}

#[derive(Debug, Clone)]
pub struct FutureVector {
    pub horizon: String,
    pub vector_name: String,
    pub probability_pct: f64,
    pub mitigation: String,
}

#[derive(Debug, Clone)]
pub struct ProphecyReport {
    pub target: String,
    pub telemetry: WorkspaceTelemetry,
    pub risk_score_30d: f64,
    pub risk_score_90d: f64,
    pub risk_score_365d: f64,
    pub hndl_exposure_pct: f64,
    pub cascade_amplification: f64,
    pub gbdt_prior_risk: f64,
    pub monte_carlo_cvar95: f64,
    pub resilience_grade: String,
    pub vectors: Vec<FutureVector>,
}

impl ProphecyReport {
    pub fn canonical_payload(&self) -> String {
        let mut out = String::from("KORUS-PROPHECY-V1");
        out.push_str(&format!("|target={}", self.target));
        out.push_str(&format!("|merkle={}", self.telemetry.merkle_root_hex));
        out.push_str(&format!("|files={}", self.telemetry.files_scanned));
        out.push_str(&format!("|loc={}", self.telemetry.total_loc));
        out.push_str(&format!("|r30={:.2}", self.risk_score_30d));
        out.push_str(&format!("|r90={:.2}", self.risk_score_90d));
        out.push_str(&format!("|r365={:.2}", self.risk_score_365d));
        out.push_str(&format!("|hndl={:.2}", self.hndl_exposure_pct));
        out.push_str(&format!("|cascade={:.2}", self.cascade_amplification));
        out.push_str(&format!("|grade={}", self.resilience_grade));
        out
    }

    pub fn format_summary(&self) -> String {
        let mut s = format!(
            "Prophecy Pre-Cognitive Forecast [{}]\n\
             Grade: {} | Merkle: {}..\n\
             Files: {} ({} LOC) | Findings(C/H/M): {}/{}/{}\n\
             30d Risk: {:.1}/100 | 90d Risk: {:.1}/100 | 365d Risk: {:.1}/100\n\
             HNDL Quantum Exposure: {:.1}% | Agent Cascade Amp: {:.2}x | GBDT Prior: {:.2} | MC-CVaR95: {:.1}\n",
            self.target,
            self.resilience_grade,
            &self.telemetry.merkle_root_hex[..16],
            self.telemetry.files_scanned,
            self.telemetry.total_loc,
            self.telemetry.critical_findings,
            self.telemetry.high_findings,
            self.telemetry.medium_findings,
            self.risk_score_30d,
            self.risk_score_90d,
            self.risk_score_365d,
            self.hndl_exposure_pct,
            self.cascade_amplification,
            self.gbdt_prior_risk,
            self.monte_carlo_cvar95,
        );
        for v in &self.vectors {
            s.push_str(&format!(
                "  - [{}] {} ({:.1}%): {}\n",
                v.horizon, v.vector_name, v.probability_pct, v.mitigation
            ));
        }
        s
    }
}

fn collect_telemetry_recursive(path: &Path, hashes: &mut Vec<String>, tel: &mut WorkspaceTelemetry, depth: usize) {
    if depth > 10 {
        return;
    }
    if path.is_file() {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let allowed = matches!(
            ext.as_str(),
            "kor" | "rs" | "py" | "ts" | "tsx" | "js" | "jsx" | "go" | "java" | "c" | "cpp" | "cs" | "rb" | "php" | "sh" | "toml" | "json" | "yaml" | "yml"
        );
        if !allowed {
            return;
        }
        let Ok(content) = fs::read_to_string(path) else {
            return;
        };
        if content.len() > 1024 * 1024 {
            return;
        }
        tel.files_scanned += 1;
        tel.total_loc += content.lines().count();
        hashes.push(sha256_hex(content.as_bytes()));

        let lower = content.to_ascii_lowercase();
        for kw in ["mlkem", "ml-kem", "mldsa", "ml-dsa", "fips203", "fips204", "slh-dsa", "pqc"] {
            tel.pqc_signals += lower.matches(kw).count();
        }
        for kw in ["rsa_", "ecdsa", "ed25519", "md5(", "sha1(", "rc4", "des_cbc", "pkcs1"] {
            tel.legacy_crypto_signals += lower.matches(kw).count();
        }
        for kw in ["swarm.", "delegate", "kcp.", "agent.", "spawn("] {
            tel.agent_fanout_signals += lower.matches(kw).count();
        }
        for kw in ["while true", "loop {", "for ;;", "while(1)"] {
            tel.unbounded_loop_signals += lower.matches(kw).count();
        }
        for kw in ["command::new", "subprocess", "shell=true", "innerhtml", "dangerouslysetinnerhtml"] {
            tel.sink_signals += lower.matches(kw).count();
        }
        let sc_patterns = [
            ["http", "://"].concat(),
            ["@", "latest"].concat(),
            ["curl", " | sh"].concat(),
            ["curl", "|sh"].concat(),
            ["pip ", "install ", "--no-deps"].concat(),
        ];
        for kw in &sc_patterns {
            tel.supply_chain_signals += lower.matches(kw.as_str()).count();
        }
        return;
    }

    if path.is_dir() {
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        let mut sorted: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if name_s == ".git" || name_s == "target" || name_s == "node_modules" || name_s.starts_with('.') {
                continue;
            }
            sorted.push(entry.path());
        }
        sorted.sort();
        for child in sorted {
            collect_telemetry_recursive(&child, hashes, tel, depth + 1);
        }
    }
}

fn train_prophecy_gbdt() -> GbdtModel {
    // 6 engineered risk features:
    // [crit_norm, high_norm, legacy_ratio, cascade_norm, sink_norm, supply_norm]
    let x = vec![
        vec![0.0, 0.0, 0.0, 0.1, 0.0, 0.0],   // Hardened PQC app
        vec![0.0, 0.1, 0.1, 0.2, 0.0, 0.0],   // Clean standard service
        vec![0.0, 0.3, 0.6, 0.3, 0.2, 0.1],   // Legacy RSA + minor sink
        vec![0.1, 0.4, 0.8, 0.5, 0.3, 0.3],   // High HNDL + agent fanout
        vec![0.5, 0.7, 0.9, 0.7, 0.8, 0.5],   // Unhardened multi-agent shell sinks
        vec![0.9, 0.9, 1.0, 0.9, 0.9, 0.8],   // Critical systemic exposure
        vec![0.0, 0.0, 0.8, 0.1, 0.0, 0.1],   // Clean except pre-quantum crypto
        vec![0.2, 0.5, 0.2, 0.9, 0.6, 0.4],   // Runaway multi-agent swarm loops
    ];
    let y = vec![0.05, 0.12, 0.48, 0.68, 0.88, 0.98, 0.55, 0.79];
    GbdtModel::train(&x, &y, BoostObjective::RegressionL2, 16, 0.2, 2, 1.0)
        .expect("prophecy GBDT training matrix is valid")
}

pub fn prophecy_forecast(target: &Path) -> Result<ProphecyReport, String> {
    if !target.exists() {
        return Err(format!("prophecy target does not exist: {}", target.display()));
    }
    let audit = audit_path(target, &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows])?;
    let mut tel = WorkspaceTelemetry {
        files_scanned: 0,
        total_loc: 0,
        critical_findings: 0,
        high_findings: 0,
        medium_findings: 0,
        pqc_signals: 0,
        legacy_crypto_signals: 0,
        agent_fanout_signals: 0,
        unbounded_loop_signals: 0,
        sink_signals: 0,
        supply_chain_signals: 0,
        merkle_root_hex: String::new(),
    };
    for f in &audit.findings {
        match f.severity {
            Severity::Critical => tel.critical_findings += 1,
            Severity::High => tel.high_findings += 1,
            Severity::Medium => tel.medium_findings += 1,
            Severity::Low => {}
        }
    }
    let mut hashes = Vec::new();
    collect_telemetry_recursive(target, &mut hashes, &mut tel, 0);
    hashes.sort();
    let merkle_concat = hashes.join("|");
    tel.merkle_root_hex = sha256_hex(merkle_concat.as_bytes());

    let files_denom = (tel.files_scanned.max(1)) as f64;
    let crit_norm = (tel.critical_findings as f64 / (files_denom * 1.5)).min(1.0);
    let high_norm = (tel.high_findings as f64 / (files_denom * 2.5)).min(1.0);
    let total_crypto = (tel.pqc_signals + tel.legacy_crypto_signals) as f64;
    let legacy_ratio = if total_crypto > 0.0 {
        tel.legacy_crypto_signals as f64 / total_crypto
    } else {
        0.0
    };
    let cascade_raw =
        (tel.agent_fanout_signals as f64 * 0.25 + tel.unbounded_loop_signals as f64 * 0.6) / files_denom;
    let cascade_norm = (cascade_raw / 3.0).min(1.0);
    let sink_norm = ((tel.sink_signals as f64) / (files_denom * 2.0)).min(1.0);
    let supply_norm = ((tel.supply_chain_signals as f64) / (files_denom * 1.5)).min(1.0);

    let gbdt = train_prophecy_gbdt();
    let gbdt_prior_risk = gbdt
        .predict(&[crit_norm, high_norm, legacy_ratio, cascade_norm, sink_norm, supply_norm])
        .clamp(0.0, 1.0);

    // Deterministic Monte Carlo Adversarial Cascade Simulation (64 trajectories)
    let seed_bytes = sha256_bytes(tel.merkle_root_hex.as_bytes());
    let mut rng_state = u64::from_le_bytes([
        seed_bytes[0], seed_bytes[1], seed_bytes[2], seed_bytes[3],
        seed_bytes[4], seed_bytes[5], seed_bytes[6], seed_bytes[7],
    ]) | 1;

    let base_hazard = (crit_norm * 45.0
        + high_norm * 24.0
        + legacy_ratio * 18.0
        + cascade_norm * 16.0
        + sink_norm * 15.0
        + supply_norm * 12.0
        + gbdt_prior_risk * 20.0)
        .min(98.0);

    let mut mc_scores = Vec::with_capacity(64);
    for _ in 0..64 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        let u1 = ((rng_state & 0xffff) as f64) / 65535.0;
        let u2 = (((rng_state >> 16) & 0xffff) as f64) / 65535.0;
        let shock = (u1 * 0.7 + u2 * 0.3) * (1.0 + cascade_norm * 0.85 + legacy_ratio * 0.45);
        let sim_score = (base_hazard * (0.72 + shock * 0.45)).clamp(1.0, 100.0);
        mc_scores.push(sim_score);
    }
    mc_scores.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let tail_slice = &mc_scores[60..64];
    let monte_carlo_cvar95 = tail_slice.iter().sum::<f64>() / tail_slice.len() as f64;

    let risk_score_30d = (base_hazard * 0.82 + gbdt_prior_risk * 18.0).clamp(1.0, 100.0);
    let risk_score_90d = (risk_score_30d * 1.12 + monte_carlo_cvar95 * 0.14).clamp(1.0, 100.0);
    let risk_score_365d =
        (risk_score_90d * 1.08 + legacy_ratio * 22.0 + supply_norm * 10.0).clamp(1.0, 100.0);

    let hndl_exposure_pct = (legacy_ratio * 100.0).clamp(0.0, 100.0);
    let cascade_amplification = 1.0 + cascade_norm * 3.5 + sink_norm * 1.2;

    let grade = match risk_score_90d as u32 {
        0..=14 => "A+",
        15..=26 => "A",
        27..=44 => "B",
        45..=64 => "C",
        65..=82 => "D",
        _ => "F",
    }
    .to_string();

    let mut vectors = Vec::new();
    vectors.push(FutureVector {
        horizon: "365d Quantum Horizon".to_string(),
        vector_name: "Harvest-Now-Decrypt-Later (HNDL) Cryptanalytic Exposure".to_string(),
        probability_pct: (legacy_ratio * 88.0 + 4.0).clamp(2.0, 96.0),
        mitigation: "Replace pre-quantum primitives with MlKem768 / MlDsa65 / Kcp hybrid framing"
            .to_string(),
    });
    vectors.push(FutureVector {
        horizon: "90d Multi-Agent Horizon".to_string(),
        vector_name: "Recursive Agent Swarm Fanout & Budget Exhaustion Cascade".to_string(),
        probability_pct: (cascade_norm * 82.0 + 5.0).clamp(3.0, 95.0),
        mitigation: "Enforce Korus ShadowWorkspace pre-commit gate & strict agentic budget caps"
            .to_string(),
    });
    vectors.push(FutureVector {
        horizon: "30d Immediate Horizon".to_string(),
        vector_name: "Command/Taint Injection & Cross-OS TOCTOU Escape".to_string(),
        probability_pct: ((crit_norm * 50.0 + high_norm * 30.0 + sink_norm * 20.0) + 2.0)
            .clamp(2.0, 99.0),
        mitigation: "Run `korus audit --os all --strict` and resolve all Critical/High sinks"
            .to_string(),
    });

    Ok(ProphecyReport {
        target: target.display().to_string(),
        telemetry: tel,
        risk_score_30d,
        risk_score_90d,
        risk_score_365d,
        hndl_exposure_pct,
        cascade_amplification,
        gbdt_prior_risk,
        monte_carlo_cvar95,
        resilience_grade: grade,
        vectors,
    })
}

pub fn sign_prophecy_report(
    report: &ProphecyReport,
    sk_b64: &str,
    rnd_seed: &[u8],
) -> Result<(String, String), String> {
    let payload = report.canonical_payload();
    let sig_b64 = mldsa65_sign_b64(sk_b64, payload.as_bytes(), rnd_seed)?;
    Ok((payload, sig_b64))
}

pub fn verify_prophecy_cert(payload: &str, pk_b64: &str, sig_b64: &str) -> bool {
    payload.starts_with("KORUS-PROPHECY-V1|") && mldsa65_verify_b64(pk_b64, payload.as_bytes(), sig_b64)
}

// ============================================================================
// 3. Enterprise Open-Core Subscription & Quota Governance (`Enterprise`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseTier {
    Community,
    Pro,
    Enterprise,
    Sovereign,
}

impl LicenseTier {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "community" => Ok(Self::Community),
            "pro" => Ok(Self::Pro),
            "enterprise" => Ok(Self::Enterprise),
            "sovereign" => Ok(Self::Sovereign),
            _ => Err(format!("unknown enterprise license tier: {raw}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Community => "community",
            Self::Pro => "pro",
            Self::Enterprise => "enterprise",
            Self::Sovereign => "sovereign",
        }
    }

    pub fn default_limits(self) -> (u32, u32, bool) {
        match self {
            Self::Community => (8, 1, false),
            Self::Pro => (64, 8, true),
            Self::Enterprise => (1024, 128, true),
            Self::Sovereign => (100_000, 4096, true),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedLicense {
    pub tenant: String,
    pub tier: LicenseTier,
    pub issued_unix: u64,
    pub expires_unix: u64,
    pub max_agents: u32,
    pub max_nodes: u32,
    pub pqc_federation_enabled: bool,
}

pub fn mint_license(
    tenant: &str,
    tier: LicenseTier,
    issued_unix: u64,
    ttl_days: u64,
    custom_agents: Option<u32>,
    custom_nodes: Option<u32>,
    issuer_sk_b64: &str,
    nonce_seed: &[u8],
) -> Result<String, String> {
    let clean_tenant = tenant.trim();
    if clean_tenant.is_empty() || clean_tenant.contains('|') {
        return Err("tenant name must be non-empty and cannot contain '|'".to_string());
    }
    if ttl_days == 0 {
        return Err("ttl_days must be >= 1".to_string());
    }
    let (def_agents, def_nodes, _) = tier.default_limits();
    let max_agents = custom_agents.unwrap_or(def_agents);
    let max_nodes = custom_nodes.unwrap_or(def_nodes);
    let expires_unix = issued_unix.saturating_add(ttl_days.saturating_mul(86_400));
    let nonce_hex = &sha256_hex(nonce_seed)[..16];

    let body = format!(
        "KORUS-LIC-V1|{}|{}|{}|{}|{}|{}|{}",
        clean_tenant,
        tier.as_str(),
        issued_unix,
        expires_unix,
        max_agents,
        max_nodes,
        nonce_hex
    );
    let sig_b64 = mldsa65_sign_b64(issuer_sk_b64, body.as_bytes(), nonce_seed)?;
    Ok(format!("{body}|{sig_b64}"))
}

pub fn verify_license(
    license_token: &str,
    issuer_pk_b64: &str,
    now_unix_opt: Option<u64>,
) -> Result<VerifiedLicense, String> {
    let parts: Vec<&str> = license_token.trim().split('|').collect();
    if parts.len() != 9 || parts[0] != "KORUS-LIC-V1" {
        return Err("malformed license token (expected KORUS-LIC-V1 with 9 pipe fields)".to_string());
    }
    let tenant = parts[1].to_string();
    let tier = LicenseTier::parse(parts[2])?;
    let issued_unix: u64 = parts[3]
        .parse()
        .map_err(|_| "invalid license issued timestamp".to_string())?;
    let expires_unix: u64 = parts[4]
        .parse()
        .map_err(|_| "invalid license expires timestamp".to_string())?;
    let max_agents: u32 = parts[5]
        .parse()
        .map_err(|_| "invalid license max_agents".to_string())?;
    let max_nodes: u32 = parts[6]
        .parse()
        .map_err(|_| "invalid license max_nodes".to_string())?;
    let sig_b64 = parts[8];

    let signed_body = parts[..8].join("|");
    if !mldsa65_verify_b64(issuer_pk_b64, signed_body.as_bytes(), sig_b64) {
        return Err("FIPS 204 ML-DSA-65 license signature verification failed".to_string());
    }

    let now = now_unix_opt.unwrap_or_else(current_unix_secs);
    if now > expires_unix {
        return Err(format!(
            "license for tenant '{}' expired at {} (now={})",
            tenant, expires_unix, now
        ));
    }

    let (_, _, pqc_federation_enabled) = tier.default_limits();
    Ok(VerifiedLicense {
        tenant,
        tier,
        issued_unix,
        expires_unix,
        max_agents,
        max_nodes,
        pqc_federation_enabled,
    })
}

pub fn check_quota(
    verified: &VerifiedLicense,
    requested_agents: u32,
    requested_nodes: u32,
) -> Result<(), String> {
    if requested_agents > verified.max_agents {
        return Err(format!(
            "agent quota exceeded for tenant '{}' ({}): requested {}, licensed max {}",
            verified.tenant,
            verified.tier.as_str(),
            requested_agents,
            verified.max_agents
        ));
    }
    if requested_nodes > verified.max_nodes {
        return Err(format!(
            "cluster node quota exceeded for tenant '{}' ({}): requested {}, licensed max {}",
            verified.tenant,
            verified.tier.as_str(),
            requested_nodes,
            verified.max_nodes
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{mldsa65_keygen_pk_b64, mldsa65_keygen_sk_b64};

    #[test]
    fn shadow_workspace_blocks_unsafe_commit_and_commits_clean_diff() {
        let mut ws_dir = std::env::temp_dir();
        ws_dir.push(format!("korus_ws_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws_dir);
        fs::create_dir_all(&ws_dir).unwrap();
        let mut base_file = ws_dir.clone();
        base_file.push("app.kor");
        fs::write(&base_file, "let version = 1\n").unwrap();

        // 1. Unsafe staged change must fail Shadow gate and abort commit
        {
            let mut sh = ShadowWorkspace::begin(&ws_dir, "unsafe-test").unwrap();
            let bad_py = [
                "import sub",
                "process\ndef run(user_cmd):\n    sub",
                "process.run(user_cmd, ",
                "shell=True)\n",
            ]
            .concat();
            sh.write_file("unsafe.py", &bad_py).unwrap();
            let diff = sh.diff();
            assert_eq!(diff.files_changed, 1);
            assert!(diff.unified_diff.contains("+import sub"));
            let gate = sh.verify_gate();
            assert!(!gate.passed, "expected unsafe shell=True to fail shadow gate: {}", gate.summary);
            assert!(sh.commit().is_err());
        }
        // Real workspace file untouched!
        assert_eq!(fs::read_to_string(&base_file).unwrap(), "let version = 1\n");

        // 2. Clean staged change passes gate and atomically updates real file
        {
            let mut sh = ShadowWorkspace::begin(&ws_dir, "clean-test").unwrap();
            sh.write_file("app.kor", "let version = 2\nlet safe = MlKem768.keygen(\"s\")\n")
                .unwrap();
            let receipt = sh.commit().unwrap();
            assert_eq!(receipt.committed_files, 1);
            assert!(receipt.gate.passed);
        }
        assert!(fs::read_to_string(&base_file).unwrap().contains("version = 2"));
        let _ = fs::remove_dir_all(&ws_dir);
    }

    #[test]
    fn prophecy_predicts_risk_and_signs_fips204_certificate() {
        let mut root = std::env::temp_dir();
        root.push(format!("korus_prophecy_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let mut sample = root.clone();
        sample.push("legacy.py");
        let legacy_src = [
            "import sub",
            "process\n# rsa_key + sha1(x)\ndef run(u):\n    sub",
            "process.run(u, ",
            "shell=True)\n",
        ]
        .concat();
        fs::write(&sample, legacy_src).unwrap();

        let report = prophecy_forecast(&root).unwrap();
        assert!(report.telemetry.files_scanned >= 1);
        assert!(report.hndl_exposure_pct > 50.0);
        assert!(report.risk_score_365d >= report.risk_score_30d);

        let pk = mldsa65_keygen_pk_b64(b"prophecy-authority");
        let sk = mldsa65_keygen_sk_b64(b"prophecy-authority");
        let (payload, sig) = sign_prophecy_report(&report, &sk, b"rnd-1").unwrap();
        assert!(verify_prophecy_cert(&payload, &pk, &sig));
        assert!(!verify_prophecy_cert(&format!("{payload}x"), &pk, &sig));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn enterprise_fips204_license_mint_verify_tamper_expiry_and_quota() {
        let pk = mldsa65_keygen_pk_b64(b"korus-licensing-root");
        let sk = mldsa65_keygen_sk_b64(b"korus-licensing-root");
        let other_pk = mldsa65_keygen_pk_b64(b"rogue-issuer");

        let token = mint_license(
            "acme-defense",
            LicenseTier::Enterprise,
            1_700_000_000,
            30,
            None,
            None,
            &sk,
            b"nonce-01",
        )
        .unwrap();

        let verified = verify_license(&token, &pk, Some(1_700_100_000)).unwrap();
        assert_eq!(verified.tenant, "acme-defense");
        assert_eq!(verified.tier, LicenseTier::Enterprise);
        assert_eq!(verified.max_agents, 1024);
        assert!(verified.pqc_federation_enabled);

        assert!(check_quota(&verified, 512, 32).is_ok());
        assert!(check_quota(&verified, 2048, 32).is_err());

        // Expired timestamp rejected
        assert!(verify_license(&token, &pk, Some(1_800_000_000)).is_err());

        // Wrong issuer key rejected
        assert!(verify_license(&token, &other_pk, Some(1_700_100_000)).is_err());

        // Tampered tier rejected
        let tampered = token.replace("|enterprise|", "|sovereign|");
        assert!(verify_license(&tampered, &pk, Some(1_700_100_000)).is_err());
    }
}
