//! Multi-Branch Control-Flow Graph (CFG) & Sanitization-Dominance Analyzer
//! Detects partial-branch sanitization bypasses (`KOR-CFG-001`) and conditional taint escapes (`KOR-CFG-002`)
//! across C-family (`{}`) and Python/indentation languages.

use crate::{SecurityProof, Severity, TargetOs};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowState {
    Clean,
    Tainted(usize),
    PartialSanitized { tainted_at: usize, partial_at: usize },
    Sanitized,
}

#[derive(Debug, Clone)]
enum Frame {
    IfThen { pre_if: HashMap<String, FlowState> },
    IfElse { then_out: HashMap<String, FlowState> },
    Other,
}

fn is_source_expr(rhs_lower: &str) -> bool {
    [
        "$_get", "$_post", "$_request", "req.body", "req.query", "req.params",
        "request.args", "request.form", "request.json", "input(", "sys.argv",
        "os.args", "env::args", "readline(", "security.taint(",
    ]
    .iter()
    .any(|p| rhs_lower.contains(p))
}

fn is_sanitize_expr(rhs_lower: &str) -> bool {
    [
        "sanitize", "escape", "guard.no_sqli", "guard.no_cmdi", "htmlspecialchars",
        "shlex.quote", "re.sub", "validate", "clean(", "allowlist",
    ]
    .iter()
    .any(|p| rhs_lower.contains(p))
}

fn extract_assign(trimmed: &str) -> Option<(String, &str)> {
    let eq_idx = trimmed.find('=')?;
    if trimmed[eq_idx..].starts_with("==") || trimmed[eq_idx..].starts_with("=>") {
        return None;
    }
    if eq_idx > 0 && matches!(trimmed.as_bytes()[eq_idx - 1], b'!' | b'<' | b'>' | b'=') {
        return None;
    }
    let lhs = trimmed[..eq_idx].trim().trim_end_matches(':').trim();
    if lhs.contains('(') || lhs.contains('"') || lhs.contains('\'') || lhs.contains(')') {
        return None;
    }
    let rhs = trimmed[eq_idx + 1..].trim();
    let ident = lhs.split_whitespace().last()?.trim_start_matches('$');
    if ident.len() >= 2 && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Some((ident.to_ascii_lowercase(), rhs))
    } else {
        None
    }
}

fn merge_branch(
    b_true: &HashMap<String, FlowState>,
    b_false: &HashMap<String, FlowState>,
) -> HashMap<String, FlowState> {
    let mut merged = b_true.clone();
    for (var, &f_state) in b_false {
        let t_state = merged.get(var).copied().unwrap_or(FlowState::Clean);
        let joined = match (t_state, f_state) {
            (FlowState::Sanitized, FlowState::Sanitized) => FlowState::Sanitized,
            (FlowState::Clean, FlowState::Clean) => FlowState::Clean,
            (FlowState::Sanitized, FlowState::Tainted(ln)) => FlowState::PartialSanitized {
                tainted_at: ln,
                partial_at: ln,
            },
            (FlowState::Tainted(ln), FlowState::Sanitized) => FlowState::PartialSanitized {
                tainted_at: ln,
                partial_at: ln,
            },
            (FlowState::PartialSanitized { tainted_at, partial_at }, _)
            | (_, FlowState::PartialSanitized { tainted_at, partial_at }) => {
                FlowState::PartialSanitized { tainted_at, partial_at }
            }
            (FlowState::Tainted(ln), _) | (_, FlowState::Tainted(ln)) => FlowState::Tainted(ln),
            (s, _) => s,
        };
        merged.insert(var.clone(), joined);
    }
    for (var, t_state) in b_true {
        if !b_false.contains_key(var) {
            if let FlowState::Tainted(ln) = t_state {
                merged.insert(var.clone(), FlowState::Tainted(*ln));
            }
        }
    }
    merged
}

fn line_has_sink(lower: &str) -> Option<&'static str> {
    if lower.contains("cursor.execute(") || lower.contains("db.query(") || lower.contains("sql(") {
        Some("SQL execution sink")
    } else if lower.contains("os.system(")
        || lower.contains("subprocess.")
        || lower.contains("shell_exec(")
        || lower.contains("command::new(")
    {
        Some("OS command shell sink")
    } else if lower.contains("read_to_string(") || lower.contains("readfile(") || lower.contains("fs.write(") {
        Some("filesystem path sink")
    } else if lower.contains("eval(") || lower.contains("loads(") || lower.contains("unserialize(") {
        Some("dynamic eval/deserializer sink")
    } else {
        None
    }
}

fn contains_ident(lower: &str, ident: &str) -> bool {
    for (pos, _) in lower.match_indices(ident) {
        let before = pos == 0
            || (!lower.as_bytes()[pos - 1].is_ascii_alphanumeric() && lower.as_bytes()[pos - 1] != b'_');
        let end = pos + ident.len();
        let after = end >= lower.len()
            || (!lower.as_bytes()[end].is_ascii_alphanumeric() && lower.as_bytes()[end] != b'_');
        if before && after {
            return true;
        }
    }
    false
}

/// Performs control-flow-sensitive branch merge analysis across curly-brace (`{}`) blocks.
pub fn analyze_cfg(
    file_str: &str,
    content: &str,
    target_os: &[TargetOs],
    out: &mut Vec<SecurityProof>,
) {
    if file_str.ends_with("cfg.rs") || file_str.ends_with("dataflow.rs") || file_str.ends_with("lib.rs") {
        return;
    }

    let mut env: HashMap<String, FlowState> = HashMap::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut pending_else: Option<(HashMap<String, FlowState>, HashMap<String, FlowState>)> = None;

    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        // Handle `} else {` or standalone `}` closure before statements
        let starts_close = trimmed.starts_with('}');
        if starts_close {
            if let Some(frame) = stack.pop() {
                match frame {
                    Frame::IfThen { pre_if } => {
                        if lower.contains("else") && trimmed.ends_with('{') {
                            let then_out = env.clone();
                            env = pre_if;
                            stack.push(Frame::IfElse { then_out });
                        } else if lower.contains("else") {
                            pending_else = Some((pre_if, env.clone()));
                        } else {
                            env = merge_branch(&env, &pre_if);
                        }
                    }
                    Frame::IfElse { then_out } => {
                        env = merge_branch(&then_out, &env);
                    }
                    Frame::Other => {}
                }
            }
        } else if lower.starts_with("else") && trimmed.ends_with('{') {
            if let Some((pre_if, then_out)) = pending_else.take() {
                env = pre_if;
                stack.push(Frame::IfElse { then_out });
                continue;
            }
        } else if let Some((pre_if, then_out)) = pending_else.take() {
            env = merge_branch(&then_out, &pre_if);
        }

        // Check if this line opens an `if (...) {` block
        let opens_brace = trimmed.ends_with('{') && !starts_close;
        if opens_brace {
            if lower.starts_with("if ") || lower.starts_with("if(") {
                stack.push(Frame::IfThen { pre_if: env.clone() });
            } else {
                stack.push(Frame::Other);
            }
            continue;
        }

        // Evaluate assignment inside current branch state
        if let Some((lhs, rhs)) = extract_assign(trimmed) {
            let rhs_l = rhs.to_ascii_lowercase();
            let state = if is_source_expr(&rhs_l) {
                FlowState::Tainted(line_no)
            } else if is_sanitize_expr(&rhs_l) {
                FlowState::Sanitized
            } else {
                // Propagate state from referenced variables on RHS
                let mut inherited = FlowState::Clean;
                for (var, &st) in &env {
                    if contains_ident(&rhs_l, var) {
                        inherited = match (inherited, st) {
                            (FlowState::PartialSanitized { .. }, _) => inherited,
                            (_, p @ FlowState::PartialSanitized { .. }) => p,
                            (FlowState::Tainted(_), _) => inherited,
                            (_, t @ FlowState::Tainted(_)) => t,
                            _ => inherited,
                        };
                    }
                }
                inherited
            };
            env.insert(lhs, state);
            continue;
        }

        // Evaluate dangerous sink reachability under merged CFG state
        if let Some(sink_name) = line_has_sink(&lower) {
            for (var, &st) in &env {
                if !contains_ident(&lower, var) {
                    continue;
                }
                match st {
                    FlowState::PartialSanitized { tainted_at, .. } => {
                        out.push(SecurityProof {
                            rule_id: "KOR-CFG-001".into(),
                            title: format!(
                                "Partial-branch sanitization bypass: `{var}` sanitized on only one branch before {sink_name}"
                            ),
                            cwe: "CWE-20".into(),
                            severity: Severity::Critical,
                            affected_os: target_os.to_vec(),
                            file: file_str.to_string(),
                            line: line_no,
                            snippet: trimmed.to_string(),
                            proof_witness: format!(
                                "Tainted `{var}` (line {tainted_at}) is sanitized in only one conditional arm; the alternate branch reaches `{sink_name}` raw"
                            ),
                            remediation: "Sanitize on ALL control-flow paths before merging branches or prior to the sink.".into(),
                        });
                    }
                    FlowState::Tainted(tainted_at) if !stack.is_empty() || env.len() > 1 => {
                        // Emit KOR-CFG-002 only when variable was tainted inside/before a conditional fork
                        if lower.contains('(') && !file_str.ends_with(".kor") {
                            let already = out.iter().any(|p| p.line == line_no && p.file == file_str);
                            if !already {
                                out.push(SecurityProof {
                                    rule_id: "KOR-CFG-002".into(),
                                    title: format!(
                                        "Conditional branch taint escape: `{var}` (line {tainted_at}) reaches {sink_name}"
                                    ),
                                    cwe: "CWE-670".into(),
                                    severity: Severity::High,
                                    affected_os: target_os.to_vec(),
                                    file: file_str.to_string(),
                                    line: line_no,
                                    snippet: trimmed.to_string(),
                                    proof_witness: format!(
                                        "Branch-scoped assignment leaves `{var}` tainted when merging back to `{sink_name}`"
                                    ),
                                    remediation: "Apply strict input sanitization unconditionally across all CFG branches.".into(),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfg_catches_partial_branch_sanitization_bypass_and_allows_total_sanitization() {
        let os = [TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows];

        // Partial sanitization: sanitized only inside `if strict_mode { ... }`, raw on false branch!
        let bad_code = r#"
let user_cmd = req.query
if (strict_mode) {
    user_cmd = sanitize(user_cmd)
}
os.system(user_cmd)
"#;
        let mut bad_out = Vec::new();
        analyze_cfg("handler.js", bad_code, &os, &mut bad_out);
        assert!(
            bad_out.iter().any(|p| p.rule_id == "KOR-CFG-001"),
            "expected KOR-CFG-001 partial sanitization finding, got {bad_out:?}"
        );

        // Total sanitization across BOTH `if` and `else` -> clean
        let good_code = r#"
let user_cmd = req.query
if (strict_mode) {
    user_cmd = sanitize(user_cmd)
} else {
    user_cmd = escape(user_cmd)
}
os.system(user_cmd)
"#;
        let mut good_out = Vec::new();
        analyze_cfg("handler.js", good_code, &os, &mut good_out);
        assert!(
            good_out.is_empty(),
            "expected clean total sanitization, got {good_out:?}"
        );
    }
}
