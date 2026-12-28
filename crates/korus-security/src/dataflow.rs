//! Multi-line intra-file Source -> Variable -> Sink Taint Dataflow Analyzer
//! Tracks untrusted input and sensitive secret propagation across statements in polyglot codebases.

use crate::{SecurityProof, Severity, TargetOs};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaintKind {
    UntrustedInput,
    SecretSource,
}

fn is_input_source(rhs_lower: &str) -> bool {
    [
        "$_get",
        "$_post",
        "$_request",
        "req.body",
        "req.query",
        "req.params",
        "request.args",
        "request.form",
        "request.json",
        "input(",
        "sys.argv",
        "os.args",
        "env::args",
        "scanner.nextline(",
        "readline(",
        "security.taint(",
    ]
    .iter()
    .any(|p| rhs_lower.contains(p))
}

fn is_secret_source(lhs_lower: &str, rhs_lower: &str) -> bool {
    let name_hit = lhs_lower.contains("api_key")
        || lhs_lower.contains("secret")
        || lhs_lower.contains("password")
        || lhs_lower.contains("private_key")
        || lhs_lower.contains("auth_token");
    let rhs_hit = rhs_lower.contains("getenv")
        || rhs_lower.contains("secret.wrap")
        || rhs_lower.contains("vault.unseal")
        || rhs_lower.contains("\"sk-");
    name_hit && rhs_hit
}

fn extract_assignment_lhs(trimmed: &str) -> Option<(String, &str)> {
    // Handles: `let x = rhs`, `let mut x = rhs`, `const x = rhs`, `var x = rhs`, `x := rhs`, `x = rhs`
    let eq_idx = trimmed.find('=')?;
    // Ignore `==`, `!=`, `<=`, `>=`, `=>`
    if trimmed[eq_idx..].starts_with("==") || trimmed[eq_idx..].starts_with("=>") {
        return None;
    }
    if eq_idx > 0 {
        let prev = trimmed.as_bytes()[eq_idx - 1];
        if matches!(prev, b'!' | b'<' | b'>' | b'=') {
            return None;
        }
    }
    let lhs_part = trimmed[..eq_idx].trim().trim_end_matches(':').trim();
    let rhs_part = trimmed[eq_idx + 1..].trim();
    let ident = lhs_part.split_whitespace().last()?.trim_start_matches('$');
    if ident.len() >= 2
        && ident
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        Some((ident.to_ascii_lowercase(), rhs_part))
    } else {
        None
    }
}

fn contains_var(line_lower: &str, vars: &HashSet<String>) -> Option<String> {
    for v in vars {
        for (pos, _) in line_lower.match_indices(v.as_str()) {
            let before_ok = pos == 0
                || (!line_lower.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    && line_lower.as_bytes()[pos - 1] != b'_');
            let after_idx = pos + v.len();
            let after_ok = after_idx >= line_lower.len()
                || (!line_lower.as_bytes()[after_idx].is_ascii_alphanumeric()
                    && line_lower.as_bytes()[after_idx] != b'_');
            if before_ok && after_ok {
                return Some(v.clone());
            }
        }
    }
    None
}

pub fn analyze_dataflow(
    file_str: &str,
    content: &str,
    target_os: &[TargetOs],
    out: &mut Vec<SecurityProof>,
) {
    if file_str.ends_with("dataflow.rs")
        || file_str.ends_with("rules.rs")
        || file_str.ends_with("languages.rs")
        || file_str.ends_with("features.rs")
    {
        return;
    }

    let mut untrusted_vars: HashSet<String> = HashSet::new();
    let mut secret_vars: HashSet<String> = HashSet::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        // Track assignments & taint propagation: y = sanitize(x) clears; y = x propagates!
        if let Some((lhs, rhs)) = extract_assignment_lhs(trimmed) {
            let rhs_lower = rhs.to_ascii_lowercase();
            let sanitized = rhs_lower.contains("sanitize")
                || rhs_lower.contains("redact")
                || rhs_lower.contains("escape")
                || rhs_lower.contains("guard.")
                || rhs_lower.contains("preparedstatement");

            if sanitized {
                untrusted_vars.remove(&lhs);
                secret_vars.remove(&lhs);
            } else if is_secret_source(&lhs, &rhs_lower)
                || contains_var(&rhs_lower, &secret_vars).is_some()
            {
                let _ = TaintKind::SecretSource;
                secret_vars.insert(lhs);
            } else if is_input_source(&rhs_lower)
                || contains_var(&rhs_lower, &untrusted_vars).is_some()
            {
                let _ = TaintKind::UntrustedInput;
                untrusted_vars.insert(lhs);
            }
            continue;
        }

        // Check sinks using tainted variables across lines
        if let Some(var) = contains_var(&lower, &untrusted_vars) {
            if !lower.contains("sanitize") && !lower.contains("prepare") {
                if lower.contains("execute(")
                    || lower.contains("cursor.execute")
                    || lower.contains("db.query(")
                    || lower.contains(".query(")
                {
                    out.push(SecurityProof {
                        rule_id: "KOR-DF-001".into(),
                        title: format!("Multi-line taint flow: `{var}` reaches SQL sink"),
                        cwe: "CWE-89".into(),
                        severity: Severity::Critical,
                        affected_os: target_os.to_vec(),
                        file: file_str.to_string(),
                        line: line_no,
                        snippet: trimmed.to_string(),
                        proof_witness: format!("Tainted input `{var}` propagates from earlier source statement into SQL query execution without sanitization"),
                        remediation: "Bind parameters (`?` / `$1`) or pass input through `Sanitize.sql_ident`/`Guard.no_sqli`.".into(),
                    });
                } else if lower.contains("os.system(")
                    || lower.contains("exec(")
                    || lower.contains("subprocess.")
                    || lower.contains("shell_exec(")
                    || lower.contains("process.start(")
                {
                    out.push(SecurityProof {
                        rule_id: "KOR-DF-002".into(),
                        title: format!("Multi-line taint flow: `{var}` reaches OS command sink"),
                        cwe: "CWE-78".into(),
                        severity: Severity::Critical,
                        affected_os: target_os.to_vec(),
                        file: file_str.to_string(),
                        line: line_no,
                        snippet: trimmed.to_string(),
                        proof_witness: format!("Tainted input `{var}` flows across lines into OS process/shell execution"),
                        remediation: "Validate with `Guard.no_cmdi` and pass explicit argument arrays instead of shell strings.".into(),
                    });
                } else if lower.contains("open(")
                    || lower.contains("read_to_string(")
                    || lower.contains("readfile(")
                    || lower.contains("fs.write(")
                {
                    out.push(SecurityProof {
                        rule_id: "KOR-DF-003".into(),
                        title: format!("Multi-line taint flow: `{var}` reaches filesystem path sink"),
                        cwe: "CWE-22".into(),
                        severity: Severity::High,
                        affected_os: target_os.to_vec(),
                        file: file_str.to_string(),
                        line: line_no,
                        snippet: trimmed.to_string(),
                        proof_witness: format!("Unsanitized path `{var}` enables cross-OS traversal (`../` or Windows drive reset)"),
                        remediation: "Canonicalize and sanitize path with `Security.sanitize_path` before file I/O.".into(),
                    });
                } else if lower.contains("eval(")
                    || lower.contains("loads(")
                    || lower.contains("unserialize(")
                {
                    out.push(SecurityProof {
                        rule_id: "KOR-DF-004".into(),
                        title: format!("Multi-line taint flow: `{var}` reaches code eval/deserialization sink"),
                        cwe: "CWE-94".into(),
                        severity: Severity::Critical,
                        affected_os: target_os.to_vec(),
                        file: file_str.to_string(),
                        line: line_no,
                        snippet: trimmed.to_string(),
                        proof_witness: format!("Untrusted `{var}` flows across statements into dynamic eval/deserializer"),
                        remediation: "Parse strict typed JSON schemas instead of eval/pickle/unserialize.".into(),
                    });
                } else if lower.contains("fetch(")
                    || lower.contains("requests.get(")
                    || lower.contains("http.get(")
                {
                    out.push(SecurityProof {
                        rule_id: "KOR-DF-006".into(),
                        title: format!("Multi-line taint flow: `{var}` reaches outbound HTTP sink (SSRF)"),
                        cwe: "CWE-918".into(),
                        severity: Severity::High,
                        affected_os: target_os.to_vec(),
                        file: file_str.to_string(),
                        line: line_no,
                        snippet: trimmed.to_string(),
                        proof_witness: format!("User-controlled URL `{var}` can probe internal metadata or localhost services"),
                        remediation: "Validate URL against an allowlist with `Egress.check_url` / `Security.sanitize_url`.".into(),
                    });
                }
            }
        }

        if let Some(svar) = contains_var(&lower, &secret_vars) {
            if (lower.contains("console.log(")
                || lower.contains("println!(")
                || lower.contains("print(")
                || lower.contains("logging.info("))
                && !lower.contains("redact")
            {
                out.push(SecurityProof {
                    rule_id: "KOR-DF-005".into(),
                    title: format!("Multi-line secret leak flow: `{svar}` reaches log/output sink"),
                    cwe: "CWE-532".into(),
                    severity: Severity::High,
                    affected_os: target_os.to_vec(),
                    file: file_str.to_string(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: format!("Sensitive secret variable `{svar}` is logged in cleartext"),
                    remediation: "Wrap secrets in `Secret<T>` and use `Secret.redact(...)` before logging.".into(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_multi_hop_taint_across_lines_and_clears_on_sanitization() {
        let code = "\
            let user_q = req.query\n\
            let forwarded = user_q\n\
            db.query(forwarded)\n\
            let safe_q = sanitize(forwarded)\n\
            db.query(safe_q)\n\
        ";
        let mut proofs = Vec::new();
        analyze_dataflow("app.js", code, &[TargetOs::Linux], &mut proofs);
        assert_eq!(proofs.len(), 1);
        assert_eq!(proofs[0].rule_id, "KOR-DF-001");
        assert_eq!(proofs[0].line, 3);
    }
}
