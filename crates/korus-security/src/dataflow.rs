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
    if !ident.is_empty()
        && !ident.chars().all(|c| c.is_ascii_digit())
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

#[derive(Debug, Clone)]
struct FnSummary {
    file: String,
    def_line: usize,
    returns_tainted: bool,
    param_sinks: Vec<(usize, &'static str, &'static str, usize)>, // (param_idx, sink_kind, cwe, sink_line)
}

fn parse_fn_header(trimmed: &str) -> Option<(String, Vec<String>)> {
    let prefixes = ["pub async fn ", "async fn ", "pub fn ", "fn ", "async def ", "def ", "export function ", "function ", "func "];
    let mut rest = None;
    for p in prefixes {
        if let Some(r) = trimmed.strip_prefix(p) {
            rest = Some(r);
            break;
        }
    }
    let r = rest?.trim_start();
    let paren = r.find('(')?;
    let name = r[..paren].trim();
    if name.len() < 3
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        || matches!(name, "main" | "print" | "println" | "open" | "eval" | "exec" | "query" | "fetch")
    {
        return None;
    }
    let close = r[paren + 1..].find(')')?;
    let raw_params = &r[paren + 1..paren + 1 + close];
    let mut params = Vec::new();
    for part in raw_params.split(',') {
        let p = part.trim();
        if p.is_empty() || p == "self" || p == "&self" || p == "&mut self" {
            continue;
        }
        let pname = p
            .split(':')
            .next()
            .unwrap_or(p)
            .split('=')
            .next()
            .unwrap_or(p)
            .trim()
            .trim_start_matches("mut ")
            .trim();
        if pname.len() >= 1 && pname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            params.push(pname.to_ascii_lowercase());
        }
    }
    Some((name.to_string(), params))
}

fn detect_sink_kind(lower: &str) -> Option<(&'static str, &'static str)> {
    if lower.contains("sanitize") || lower.contains("prepare") || lower.contains("guard.") {
        return None;
    }
    if lower.contains("execute(") || lower.contains("cursor.execute") || lower.contains("db.query(") || lower.contains(".query(") {
        Some(("SQL execution", "CWE-89"))
    } else if lower.contains("os.system(") || lower.contains("exec(") || lower.contains("subprocess.") || lower.contains("shell_exec(") {
        Some(("OS command shell", "CWE-78"))
    } else if lower.contains("open(") || lower.contains("read_to_string(") || lower.contains("readfile(") || lower.contains("fs.write(") {
        Some(("filesystem path", "CWE-22"))
    } else if lower.contains("eval(") || lower.contains("loads(") || lower.contains("unserialize(") {
        Some(("code eval/deserialization", "CWE-94"))
    } else if lower.contains("fetch(") || lower.contains("requests.get(") || lower.contains("http.get(") {
        Some(("HTTP SSRF request", "CWE-918"))
    } else {
        None
    }
}

fn extract_call_args<'a>(trimmed: &'a str, fn_name: &str) -> Option<Vec<&'a str>> {
    let needle = format!("{fn_name}(");
    let mut start_search = 0usize;
    while let Some(pos) = trimmed[start_search..].find(&needle) {
        let abs = start_search + pos;
        let before_ok = abs == 0
            || (!trimmed.as_bytes()[abs - 1].is_ascii_alphanumeric()
                && trimmed.as_bytes()[abs - 1] != b'_'
                && trimmed.as_bytes()[abs - 1] != b':');
        let is_def = trimmed[..abs].trim_end().ends_with("fn")
            || trimmed[..abs].trim_end().ends_with("def")
            || trimmed[..abs].trim_end().ends_with("function")
            || trimmed[..abs].trim_end().ends_with("func");
        if before_ok && !is_def {
            let arg_start = abs + needle.len();
            let mut depth = 1usize;
            let mut in_str = false;
            let bytes = trimmed.as_bytes();
            let mut end = None;
            for i in arg_start..bytes.len() {
                if bytes[i] == b'"' || bytes[i] == b'\'' {
                    in_str = !in_str;
                } else if !in_str {
                    if bytes[i] == b'(' {
                        depth += 1;
                    } else if bytes[i] == b')' {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(i);
                            break;
                        }
                    }
                }
            }
            if let Some(close) = end {
                let inside = &trimmed[arg_start..close];
                return Some(inside.split(',').map(|s| s.trim()).collect());
            }
        }
        start_search = abs + 1;
    }
    None
}

/// Whole-program cross-file inter-procedural taint analyzer across all scanned source files.
pub fn analyze_cross_file_taint(
    files: &[(String, String)],
    target_os: &[TargetOs],
    out: &mut Vec<SecurityProof>,
) {
    use std::collections::HashMap;
    let mut summaries: HashMap<String, FnSummary> = HashMap::new();

    // Pass 1: Summarize every user-defined function (tainted return source OR param -> sink)
    for (file_str, content) in files {
        if file_str.ends_with("dataflow.rs")
            || file_str.ends_with("rules.rs")
            || file_str.ends_with("languages.rs")
            || file_str.ends_with("features.rs")
            || file_str.ends_with("korus-security/src/lib.rs")
        {
            continue;
        }
        let lines: Vec<&str> = content.lines().collect();
        let mut i = 0usize;
        while i < lines.len() {
            let trimmed = lines[i].trim();
            if let Some((fn_name, params)) = parse_fn_header(trimmed) {
                let mut fn_tainted_src: HashSet<String> = HashSet::new();
                let mut param_taints: HashMap<String, usize> = HashMap::new();
                for (pidx, pname) in params.iter().enumerate() {
                    param_taints.insert(pname.clone(), pidx);
                }
                let mut returns_tainted = false;
                let mut param_sinks = Vec::new();
                let mut body_idx = i + 1;
                let mut brace_depth: i32 = if trimmed.contains('{') { 1 } else { 0 };
                let end_limit = (i + 60).min(lines.len());
                while body_idx < end_limit {
                    let btrim = lines[body_idx].trim();
                    if brace_depth == 0 && parse_fn_header(btrim).is_some() {
                        break;
                    }
                    let lower = btrim.to_ascii_lowercase();
                    if let Some((lhs, rhs)) = extract_assignment_lhs(btrim) {
                        let rhs_l = rhs.to_ascii_lowercase();
                        if rhs_l.contains("sanitize") || rhs_l.contains("guard.") {
                            fn_tainted_src.remove(&lhs);
                            param_taints.remove(&lhs);
                        } else if is_input_source(&rhs_l) || contains_var(&rhs_l, &fn_tainted_src).is_some() {
                            fn_tainted_src.insert(lhs);
                        } else {
                            let matched_p = param_taints
                                .iter()
                                .find(|(pv, _)| {
                                    let mut hs = HashSet::new();
                                    hs.insert((*pv).clone());
                                    contains_var(&rhs_l, &hs).is_some()
                                })
                                .map(|(_, &idx)| idx);
                            if let Some(pidx) = matched_p {
                                param_taints.insert(lhs, pidx);
                            }
                        }
                    } else {
                        if let Some((sink_kind, cwe)) = detect_sink_kind(&lower) {
                            for (pv, &pidx) in &param_taints {
                                let mut hs = HashSet::new();
                                hs.insert(pv.clone());
                                if contains_var(&lower, &hs).is_some() {
                                    param_sinks.push((pidx, sink_kind, cwe, body_idx + 1));
                                }
                            }
                        }
                        if lower.starts_with("return ") {
                            let ret_rhs = &lower[7..];
                            if is_input_source(ret_rhs) || contains_var(ret_rhs, &fn_tainted_src).is_some() {
                                returns_tainted = true;
                            }
                        }
                    }
                    for ch in btrim.chars() {
                        if ch == '{' {
                            brace_depth += 1;
                        } else if ch == '}' {
                            brace_depth -= 1;
                        }
                    }
                    if brace_depth <= 0 && btrim.ends_with('}') {
                        break;
                    }
                    body_idx += 1;
                }
                if returns_tainted || !param_sinks.is_empty() {
                    summaries.insert(
                        fn_name,
                        FnSummary {
                            file: file_str.clone(),
                            def_line: i + 1,
                            returns_tainted,
                            param_sinks,
                        },
                    );
                }
                i = body_idx + 1;
                continue;
            }
            i += 1;
        }
    }

    if summaries.is_empty() {
        return;
    }

    // Pass 2: Propagate taint across file boundaries at call sites
    for (file_str, content) in files {
        if file_str.ends_with("dataflow.rs")
            || file_str.ends_with("rules.rs")
            || file_str.ends_with("languages.rs")
            || file_str.ends_with("features.rs")
            || file_str.ends_with("korus-security/src/lib.rs")
        {
            continue;
        }
        let mut tainted_vars: HashSet<String> = HashSet::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
                continue;
            }

            if let Some((lhs, rhs)) = extract_assignment_lhs(trimmed) {
                let rhs_l = rhs.to_ascii_lowercase();
                let sanitized = rhs_l.contains("sanitize") || rhs_l.contains("guard.");
                let cross_ret_hit = summaries.iter().find(|(fn_n, sum)| {
                    sum.returns_tainted
                        && &sum.file != file_str
                        && extract_call_args(rhs, fn_n).is_some()
                });
                if sanitized {
                    tainted_vars.remove(&lhs);
                } else if cross_ret_hit.is_some()
                    || is_input_source(&rhs_l)
                    || contains_var(&rhs_l, &tainted_vars).is_some()
                {
                    tainted_vars.insert(lhs);
                }
            }

            if parse_fn_header(trimmed).is_some() {
                continue;
            }

            for (fn_name, sum) in &summaries {
                if sum.param_sinks.is_empty() || &sum.file == file_str {
                    continue;
                }
                if let Some(args) = extract_call_args(trimmed, fn_name) {
                    for &(pidx, sink_kind, cwe, sink_line) in &sum.param_sinks {
                        if let Some(arg) = args.get(pidx) {
                            let arg_l = arg.to_ascii_lowercase();
                            let arg_tainted = !arg_l.contains("sanitize")
                                && !arg_l.contains("guard.")
                                && (is_input_source(&arg_l) || contains_var(&arg_l, &tainted_vars).is_some());
                            if arg_tainted {
                                out.push(SecurityProof {
                                    rule_id: "KOR-DF-CROSS-001".into(),
                                    title: format!(
                                        "Cross-file taint flow: call `{fn_name}(...)` passes untrusted arg#{} to {sink_kind}",
                                        pidx + 1
                                    ),
                                    cwe: cwe.into(),
                                    severity: Severity::Critical,
                                    affected_os: target_os.to_vec(),
                                    file: file_str.clone(),
                                    line: line_no,
                                    snippet: trimmed.to_string(),
                                    proof_witness: format!(
                                        "Tainted argument `{arg}` at {file_str}:{line_no} enters `{fn_name}` defined at {}:{}, reaching {sink_kind} at line {sink_line}",
                                        sum.file, sum.def_line
                                    ),
                                    remediation: "Sanitize untrusted input before crossing module boundaries or parameterize the sink.".into(),
                                });
                            }
                        }
                    }
                }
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

    #[test]
    fn detects_cross_file_interprocedural_taint_and_clears_sanitized() {
        let sources_py = "def read_user_filter():\n    q = request.args\n    return q\n";
        let db_py = "def run_filter(sql_expr):\n    cursor.execute(sql_expr)\n";
        let routes_py = "\
            raw = read_user_filter()\n\
            run_filter(raw)\n\
            safe = sanitize(raw)\n\
            run_filter(safe)\n\
        ";
        let mut proofs = Vec::new();
        analyze_cross_file_taint(
            &[
                ("sources.py".into(), sources_py.into()),
                ("db.py".into(), db_py.into()),
                ("routes.py".into(), routes_py.into()),
            ],
            &[TargetOs::Linux],
            &mut proofs,
        );
        assert_eq!(proofs.len(), 1, "expected 1 cross-file hit, got {:?}", proofs);
        assert_eq!(proofs[0].rule_id, "KOR-DF-CROSS-001");
        assert_eq!(proofs[0].cwe, "CWE-89");
        assert_eq!(proofs[0].file, "routes.py");
        assert_eq!(proofs[0].line, 2);
    }
}
