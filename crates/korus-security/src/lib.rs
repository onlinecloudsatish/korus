pub mod agentic;
pub mod ann_rag;
pub mod attest_cluster;
pub mod cfg;
pub mod crypto;
pub mod dataflow;
pub mod enterprise;
pub mod features;
pub mod gbdt;
pub mod kcp;
pub mod languages;
pub mod mcp_audit;
pub mod mldsa65;
pub mod neural;
pub mod pqc_std;
pub mod postman;
pub mod rules;
pub mod wal;

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TargetOs {
    Linux,
    MacOS,
    Windows,
}

impl TargetOs {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetOs::Linux => "linux",
            TargetOs::MacOS => "macos",
            TargetOs::Windows => "windows",
        }
    }

    pub fn parse_list(spec: &str) -> Result<Vec<TargetOs>, String> {
        let lower = spec.trim().to_ascii_lowercase();
        if lower.is_empty() || lower == "all" {
            return Ok(vec![TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows]);
        }
        let mut out = Vec::new();
        for part in lower.split(',') {
            match part.trim() {
                "linux" => out.push(TargetOs::Linux),
                "macos" | "mac" | "darwin" => out.push(TargetOs::MacOS),
                "windows" | "win" => out.push(TargetOs::Windows),
                other => return Err(format!("unknown target OS `{other}` (expected linux, macos, windows, or all)")),
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SecurityProof {
    pub rule_id: String,
    pub title: String,
    pub cwe: String,
    pub severity: Severity,
    pub affected_os: Vec<TargetOs>,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub proof_witness: String,
    pub remediation: String,
}

#[derive(Debug, Clone)]
pub struct AuditReport {
    pub root: String,
    pub target_os: Vec<TargetOs>,
    pub files_scanned: usize,
    pub findings: Vec<SecurityProof>,
}

impl AuditReport {
    pub fn count_severity(&self, sev: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == sev).count()
    }

    pub fn has_high_or_critical(&self) -> bool {
        self.findings
            .iter()
            .any(|f| matches!(f.severity, Severity::High | Severity::Critical))
    }

    pub fn to_json(&self) -> String {
        let os_list: Vec<String> = self
            .target_os
            .iter()
            .map(|o| format!("\"{}\"", o.as_str()))
            .collect();
        let mut out = format!(
            "{{\n  \"root\": \"{}\",\n  \"target_os\": [{}],\n  \"files_scanned\": {},\n  \"summary\": {{\n    \"total\": {},\n    \"critical\": {},\n    \"high\": {},\n    \"medium\": {},\n    \"low\": {}\n  }},\n  \"findings\": [\n",
            escape_json(&self.root),
            os_list.join(", "),
            self.files_scanned,
            self.findings.len(),
            self.count_severity(Severity::Critical),
            self.count_severity(Severity::High),
            self.count_severity(Severity::Medium),
            self.count_severity(Severity::Low),
        );
        for (i, f) in self.findings.iter().enumerate() {
            let comma = if i + 1 < self.findings.len() { "," } else { "" };
            let f_os: Vec<String> = f
                .affected_os
                .iter()
                .map(|o| format!("\"{}\"", o.as_str()))
                .collect();
            out.push_str(&format!(
                "    {{\n      \"rule_id\": \"{}\",\n      \"title\": \"{}\",\n      \"cwe\": \"{}\",\n      \"severity\": \"{}\",\n      \"affected_os\": [{}],\n      \"file\": \"{}\",\n      \"line\": {},\n      \"snippet\": \"{}\",\n      \"proof_witness\": \"{}\",\n      \"remediation\": \"{}\"\n    }}{}\n",
                escape_json(&f.rule_id),
                escape_json(&f.title),
                escape_json(&f.cwe),
                f.severity.as_str(),
                f_os.join(", "),
                escape_json(&f.file),
                f.line,
                escape_json(&f.snippet),
                escape_json(&f.proof_witness),
                escape_json(&f.remediation),
                comma
            ));
        }
        out.push_str("  ]\n}");
        out
    }

    pub fn to_sarif(&self) -> String {
        let mut results = String::new();
        for (i, f) in self.findings.iter().enumerate() {
            let comma = if i + 1 < self.findings.len() { "," } else { "" };
            let level = match f.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low => "note",
            };
            results.push_str(&format!(
                "      {{\n        \"ruleId\": \"{}\",\n        \"level\": \"{level}\",\n        \"message\": {{ \"text\": \"{} | Proof: {} | Fix: {}\" }},\n        \"locations\": [{{ \"physicalLocation\": {{ \"artifactLocation\": {{ \"uri\": \"{}\" }}, \"region\": {{ \"startLine\": {} }} }} }}]\n      }}{comma}\n",
                escape_json(&f.rule_id),
                escape_json(&f.title),
                escape_json(&f.proof_witness),
                escape_json(&f.remediation),
                escape_json(&f.file),
                f.line.max(1)
            ));
        }
        format!(
            "{{\n  \"version\": \"2.1.0\",\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n  \"runs\": [{{\n    \"tool\": {{ \"driver\": {{ \"name\": \"korus-security\", \"version\": \"0.1.0\" }} }},\n    \"results\": [\n{results}    ]\n  }}]\n}}"
        )
    }

    pub fn to_markdown(&self) -> String {
        let os_names: Vec<&str> = self.target_os.iter().map(|o| o.as_str()).collect();
        let mut out = format!(
            "# Korus Cross-OS Security Proof Report\n\n\
             - **Target:** `{}`\n\
             - **OS Matrix:** `{}`\n\
             - **Files Scanned:** `{}`\n\
             - **Summary:** {} total ({} CRITICAL, {} HIGH, {} MEDIUM, {} LOW)\n\n",
            self.root,
            os_names.join(", "),
            self.files_scanned,
            self.findings.len(),
            self.count_severity(Severity::Critical),
            self.count_severity(Severity::High),
            self.count_severity(Severity::Medium),
            self.count_severity(Severity::Low),
        );
        if self.findings.is_empty() {
            out.push_str("> **PASS:** Zero loopholes detected across selected OS targets.\n");
            return out;
        }
        out.push_str("| Severity | Rule | CWE | OS | Location | Proof Witness | Remediation |\n|---|---|---|---|---|---|---|\n");
        for f in &self.findings {
            let aos: Vec<&str> = f.affected_os.iter().map(|o| o.as_str()).collect();
            out.push_str(&format!(
                "| {} | {} | {} | {} | `{}:{}` | {} | {} |\n",
                f.severity.as_str(),
                f.rule_id,
                f.cwe,
                aos.join(", "),
                f.file,
                f.line,
                f.proof_witness.replace('|', "\\|"),
                f.remediation.replace('|', "\\|"),
            ));
        }
        out
    }

    pub fn format_human(&self) -> String {
        let mut out = String::new();
        let os_names: Vec<&str> = self.target_os.iter().map(|o| o.as_str()).collect();
        out.push_str(&format!(
            "=== Korus Cross-OS Security Audit & Proof Report ===\n\
             Target: {} | OS Matrix: [{}] | Files scanned: {}\n\
             Findings: {} total ({} CRITICAL, {} HIGH, {} MEDIUM, {} LOW)\n",
            self.root,
            os_names.join(", "),
            self.files_scanned,
            self.findings.len(),
            self.count_severity(Severity::Critical),
            self.count_severity(Severity::High),
            self.count_severity(Severity::Medium),
            self.count_severity(Severity::Low),
        ));
        if self.findings.is_empty() {
            out.push_str("PASS: Zero security loopholes detected across selected OS targets.\n");
            return out;
        }
        for f in &self.findings {
            let aos: Vec<&str> = f.affected_os.iter().map(|o| o.as_str()).collect();
            out.push_str(&format!(
                "\n[{}] {} ({}) [OS: {}]\n  Location: {}:{}\n  Code:     {}\n  Proof:    {}\n  Fix:      {}\n",
                f.severity.as_str(),
                f.rule_id,
                f.cwe,
                aos.join(","),
                f.file,
                f.line,
                f.snippet,
                f.proof_witness,
                f.remediation
            ));
        }
        out
    }
}

impl fmt::Display for AuditReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.format_human())
    }
}

pub fn audit_path(path: &Path, target_os: &[TargetOs]) -> Result<AuditReport, String> {
    let mut files = Vec::new();
    if path.is_file() {
        files.push(path.to_path_buf());
    } else if path.is_dir() {
        collect_source_files(path, &mut files)?;
    } else {
        return Err(format!("audit path does not exist: {}", path.display()));
    }
    files.sort();

    let mut findings = Vec::new();
    let mut loaded_files: Vec<(String, String)> = Vec::new();
    for file in &files {
        let Ok(content) = fs::read_to_string(file) else {
            continue;
        };
        analyze_file(file, &content, target_os, &mut findings);
        loaded_files.push((file.display().to_string(), content));
    }
    if loaded_files.len() > 1 {
        dataflow::analyze_cross_file_taint(&loaded_files, target_os, &mut findings);
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    Ok(AuditReport {
        root: path.display().to_string(),
        target_os: target_os.to_vec(),
        files_scanned: files.len(),
        findings,
    })
}

fn collect_source_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if p.is_dir() {
            if matches!(
                name,
                "target" | ".git" | "node_modules" | ".venv" | "dist" | "build" | "__pycache__"
            ) {
                continue;
            }
            collect_source_files(&p, out)?;
        } else if languages::is_supported_file(&p) {
            out.push(p);
        }
    }
    Ok(())
}

fn os_match(target_os: &[TargetOs], rule_os: &[TargetOs]) -> Vec<TargetOs> {
    rule_os
        .iter()
        .copied()
        .filter(|o| target_os.contains(o))
        .collect()
}

fn analyze_file(
    file: &Path,
    content: &str,
    target_os: &[TargetOs],
    out: &mut Vec<SecurityProof>,
) {
    let file_str = file.display().to_string();
    // Skip auditing the security scanner's own signature tables
    if file_str.ends_with("korus-security/src/lib.rs")
        || file_str.ends_with("korus-security/src/rules.rs")
        || file_str.ends_with("korus-security/src/languages.rs")
    {
        return;
    }

    let lang_id = languages::detect_language(file)
        .map(|l| l.id)
        .unwrap_or("unknown");

    let ext = file
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    dataflow::analyze_dataflow(&file_str, &content, target_os, out);
    cfg::analyze_cfg(&file_str, &content, target_os, out);

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || (trimmed.starts_with('#') && !trimmed.starts_with("#!"))
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        rules::evaluate_polyglot_rules(lang_id, &file_str, line_no, trimmed, &lower, target_os, out);

        // 1. Hardcoded secrets / private keys / cloud tokens
        if let Some(kind) = detect_hardcoded_secret(trimmed, &lower) {
            let aos = os_match(
                target_os,
                &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows],
            );
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-SEC-001".into(),
                    title: format!("Hardcoded secret ({kind}) in source"),
                    cwe: "CWE-798".into(),
                    severity: Severity::Critical,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: redact_snippet(trimmed),
                    proof_witness: format!(
                        "Literal {kind} embedded in source artifact; readable via binary strings / git history on all OSes"
                    ),
                    remediation: "Load from environment/vault and wrap in `Secret.wrap(...)` so Korus blocks printing/tracing/sending.".into(),
                });
            }
        }

        // 2. Secret exposed in child process argv (ps / /proc/<pid>/cmdline / WMI Win32_Process)
        if (lower.contains("authorization: bearer") || lower.contains("--password") || lower.contains("-p "))
            && (lower.contains("command::new")
                || lower.contains(".args(")
                || lower.contains("curl ")
                || lower.contains("subprocess"))
            && !lower.contains("--config")
        {
            let aos = os_match(
                target_os,
                &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows],
            );
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-SEC-002".into(),
                    title: "Secret passed via process command-line arguments (argv leak)".into(),
                    cwe: "CWE-214".into(),
                    severity: Severity::High,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Process args are visible to local users via Linux `/proc/<pid>/cmdline`, macOS `ps aux`, and Windows `Win32_Process.CommandLine`".into(),
                    remediation: "Pass credentials via stdin (`curl --config -`), pipe, or inherited protected environment variable.".into(),
                });
            }
        }

        // 3. OS Command / Shell Injection across Linux, macOS, Windows
        let has_shell_runner = lower.contains("shell=true")
            || lower.contains("os.system(")
            || lower.contains("child_process.exec(")
            || lower.contains("sh -c")
            || lower.contains("bash -c")
            || lower.contains("cmd /c")
            || lower.contains("cmd.exe /c")
            || lower.contains("powershell -enc")
            || lower.contains("powershell.exe");
        let has_dynamic_interp = trimmed.contains("${")
            || trimmed.contains("f\"")
            || trimmed.contains("format!(")
            || trimmed.contains(" + ")
            || trimmed.contains("%s");
        if has_shell_runner && has_dynamic_interp {
            let aos = os_match(
                target_os,
                &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows],
            );
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-SEC-003".into(),
                    title: "OS Command Injection via interpolated shell invocation".into(),
                    cwe: "CWE-78".into(),
                    severity: Severity::Critical,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Dynamic input enters shell command interpreter; Linux/macOS witness `; id`, Windows witness `& whoami` breaks argument boundary".into(),
                    remediation: "Invoke executables directly with an argument array (no `sh -c` / `cmd /c` / `shell=True`) and validate inputs.".into(),
                });
            }
        }

        // 4. SQL Injection via string interpolation/concatenation
        let has_sql_verb = (lower.contains("select ") && lower.contains(" from "))
            || lower.contains("insert into ")
            || lower.contains("update ") && lower.contains(" set ")
            || lower.contains("delete from ");
        if has_sql_verb && has_dynamic_interp {
            let aos = os_match(
                target_os,
                &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows],
            );
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-SEC-004".into(),
                    title: "SQL Injection via string concatenation/interpolation".into(),
                    cwe: "CWE-89".into(),
                    severity: Severity::Critical,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "SQL query mixes syntax and data; witness payload `' OR '1'='1` alters query AST".into(),
                    remediation: "Use parameterized prepared statements / bound parameters instead of formatting SQL strings.".into(),
                });
            }
        }

        // 5. SSRF / Unencrypted HTTP / Metadata IP access
        if lower.contains("169.254.169.254") || lower.contains("metadata.google.internal") {
            let aos = os_match(
                target_os,
                &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows],
            );
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-SEC-005".into(),
                    title: "Cloud Metadata SSRF target referenced".into(),
                    cwe: "CWE-918".into(),
                    severity: Severity::Critical,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Link-local metadata endpoint `169.254.169.254` / `metadata.google.internal` can expose IAM instance credentials".into(),
                    remediation: "Validate outbound URLs with `Security.sanitize_url(...)` and block RFC1918/loopback/169.254.0.0/16 hosts.".into(),
                });
            }
        }

        // 6. Windows-specific: UNC path / NTLM leak & unvalidated path join
        if target_os.contains(&TargetOs::Windows) {
            if ((trimmed.contains("\"\\\\\\\\") && !trimmed.contains("\"\\\\\\\\\""))
                || lower.contains("smb://"))
                && !lower.contains("rejected")
            {
                out.push(SecurityProof {
                    rule_id: "KOR-WIN-001".into(),
                    title: "Windows UNC/SMB path exposes NTLM credentials or remote share".into(),
                    cwe: "CWE-22".into(),
                    severity: Severity::High,
                    affected_os: vec![TargetOs::Windows],
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Windows witness `\\\\untrusted-host\\share\\file`: Win32 file APIs initiate outbound SMB auth leaking Net-NTLMv2 hashes".into(),
                    remediation: "Reject `\\\\` UNC prefixes, drive letters (`C:`), and backslashes via `Security.sanitize_path`.".into(),
                });
            }
            let is_single_literal_join = trimmed
                .split(".join(\"")
                .nth(1)
                .is_some_and(|rest| rest.starts_with(|c: char| c != '"') && rest.contains("\")") && !rest.split("\")").next().unwrap_or("").contains(','));
            if (lower.contains(".join(") || lower.contains("os.path.join("))
                && (lower.contains("path") || lower.contains("file") || lower.contains("dir") || lower.contains("os.path.join("))
                && !is_single_literal_join
                && !lower.contains("parts.join")
                && !lower.contains("items.join")
                && !lower.contains("os_names.join")
                && !lower.contains("aos.join")
                && !lower.contains("f_os.join")
                && !lower.contains("os_list.join")
                && !content.contains("sanitize_relative_path")
                && !content.contains("sanitize_path")
                && !content.contains("ParentDir")
            {
                out.push(SecurityProof {
                    rule_id: "KOR-WIN-002".into(),
                    title: "Unvalidated path join vulnerable to Windows drive/device/traversal escape".into(),
                    cwe: "CWE-22".into(),
                    severity: Severity::High,
                    affected_os: vec![TargetOs::Windows, TargetOs::Linux, TargetOs::MacOS],
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Windows witness `C:\\Windows\\win.ini` (resets PathBuf::join root) or `CON.txt` (device DoS); POSIX witness `../../etc/passwd`".into(),
                    remediation: "Validate with `Security.sanitize_path(...)` rejecting `..`, drive prefixes, backslashes, and CON/NUL/COM1 device names.".into(),
                });
            }
        }

        // 7. Linux & macOS: Insecure /tmp hardcoded path or symlink race
        if (target_os.contains(&TargetOs::Linux) || target_os.contains(&TargetOs::MacOS))
            && (lower.contains("\"/tmp/") || lower.contains("'/tmp/") || lower.contains("\"/var/tmp/"))
            && (lower.contains("write(") || lower.contains("create(") || lower.contains("open(") || lower.contains(" > /tmp/"))
        {
            let aos = os_match(target_os, &[TargetOs::Linux, TargetOs::MacOS]);
            out.push(SecurityProof {
                rule_id: "KOR-LNX-001".into(),
                title: "Predictable /tmp file path vulnerable to symlink/TOCTOU attack".into(),
                cwe: "CWE-377".into(),
                severity: Severity::High,
                affected_os: aos,
                file: file_str.clone(),
                line: line_no,
                snippet: trimmed.to_string(),
                proof_witness: "Predictable `/tmp/...` filename allows local attacker pre-created symlink to redirect writes on Linux/macOS".into(),
                remediation: "Use `mktemp`/`NamedTempFile` (`O_CREAT|O_EXCL`) or canonicalize and verify parent directory ownership.".into(),
            });
        }

        // 8. Linux & macOS: World-writable 0777 or privileged container
        if (target_os.contains(&TargetOs::Linux) || target_os.contains(&TargetOs::MacOS))
            && (lower.contains("chmod 777")
                || lower.contains("0o777")
                || lower.contains("--privileged")
                || lower.contains("/var/run/docker.sock"))
        {
            let aos = os_match(target_os, &[TargetOs::Linux, TargetOs::MacOS]);
            out.push(SecurityProof {
                rule_id: "KOR-LNX-002".into(),
                title: "Over-privileged file mode (0777) or container host escape surface".into(),
                cwe: "CWE-732".into(),
                severity: Severity::High,
                affected_os: aos,
                file: file_str.clone(),
                line: line_no,
                snippet: trimmed.to_string(),
                proof_witness: "0777 grants write/exec to any local user; `--privileged` or `docker.sock` grants host root equivalence on Linux".into(),
                remediation: "Restrict file permissions to `0600`/`0700` and drop container privileges.".into(),
            });
        }

        // 9. Linux: LD_PRELOAD / curl | sh
        if target_os.contains(&TargetOs::Linux)
            && (lower.contains("ld_preload")
                || lower.contains("ld_library_path")
                || (lower.contains("curl ") && lower.contains("| sh"))
                || (lower.contains("curl ") && lower.contains("| bash")))
        {
            out.push(SecurityProof {
                rule_id: "KOR-LNX-003".into(),
                title: "Linux dynamic linker hijack (LD_PRELOAD) or unverified pipe-to-shell".into(),
                cwe: "CWE-426".into(),
                severity: Severity::High,
                affected_os: vec![TargetOs::Linux],
                file: file_str.clone(),
                line: line_no,
                snippet: trimmed.to_string(),
                proof_witness: "Linux `ld.so` loads shared objects from `LD_PRELOAD`/`LD_LIBRARY_PATH`; `curl | sh` executes unverified remote payload".into(),
                remediation: "Clear `LD_*` env vars on privilege boundaries and verify SHA-256 signatures before executing scripts.".into(),
            });
        }

        // 10. macOS: DYLD_INSERT_LIBRARIES & Gatekeeper quarantine strip
        if target_os.contains(&TargetOs::MacOS)
            && (lower.contains("dyld_insert_libraries")
                || lower.contains("dyld_library_path")
                || lower.contains("com.apple.quarantine"))
        {
            out.push(SecurityProof {
                rule_id: "KOR-MAC-001".into(),
                title: "macOS dyld library injection or Gatekeeper quarantine bypass".into(),
                cwe: "CWE-426".into(),
                severity: Severity::High,
                affected_os: vec![TargetOs::MacOS],
                file: file_str.clone(),
                line: line_no,
                snippet: trimmed.to_string(),
                proof_witness: "macOS `dyld` injects dylibs via `DYLD_INSERT_LIBRARIES`; stripping `com.apple.quarantine` bypasses Gatekeeper notarization".into(),
                remediation: "Enable Hardened Runtime without `allow-dyld-environment-variables` and preserve Gatekeeper verification.".into(),
            });
        }

        // 11. macOS & Windows: Case-insensitive path comparison bypass
        if (target_os.contains(&TargetOs::MacOS) || target_os.contains(&TargetOs::Windows))
            && (lower.contains("== \".env\"") || lower.contains("== \"/admin\"") || lower.contains("ends_with(\".env\")"))
            && !lower.contains("to_lowercase")
            && !lower.contains("to_ascii_lowercase")
            && !lower.contains("lower()")
        {
            let aos = os_match(target_os, &[TargetOs::MacOS, TargetOs::Windows]);
            out.push(SecurityProof {
                rule_id: "KOR-MAC-002".into(),
                title: "Case-sensitive path guard bypassed on case-insensitive APFS/NTFS".into(),
                cwe: "CWE-178".into(),
                severity: Severity::Medium,
                affected_os: aos,
                file: file_str.clone(),
                line: line_no,
                snippet: trimmed.to_string(),
                proof_witness: "On macOS APFS and Windows NTFS, `.ENV` or `/Admin` opens `.env`/`/admin` while bypassing exact case checks".into(),
                remediation: "Normalize paths with `.to_ascii_lowercase()` before security comparisons.".into(),
            });
        }

        // 12. Memory unsafety / unsafe deserialization / eval
        if (matches!(ext.as_str(), "c" | "cc" | "cpp" | "h")
            && (lower.contains("strcpy(") || lower.contains("gets(") || lower.contains("sprintf(")))
            || (ext == "py" && (lower.contains("pickle.loads(") || (lower.contains("yaml.load(") && !lower.contains("safeloader"))))
            || (matches!(ext.as_str(), "js" | "ts" | "jsx" | "tsx") && (lower.contains("eval(") || lower.contains("innerhtml =")))
        {
            let aos = os_match(
                target_os,
                &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows],
            );
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-MEM-001".into(),
                    title: "Memory-unsafe C call, unsafe deserialization, or code-eval sink".into(),
                    cwe: "CWE-120".into(),
                    severity: Severity::Critical,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Unbounded buffer write (`strcpy`/`gets`/`sprintf`) or arbitrary object/code execution (`pickle.loads`/`eval`)".into(),
                    remediation: "Use bounded alternatives (`snprintf`), `json`/`yaml.safe_load`, and avoid `eval`/`innerHTML`.".into(),
                });
            }
        }

        // 13. Korus-specific: Llm.Http pointing to plain http://
        if ext == "kor" && lower.contains("llm.http(") && lower.contains("\"http://") {
            let aos = os_match(
                target_os,
                &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows],
            );
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-LANG-001".into(),
                    title: "Plaintext HTTP endpoint in Llm.Http leaks prompts and Bearer token".into(),
                    cwe: "CWE-319".into(),
                    severity: Severity::High,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Plaintext `http://` transmits Authorization header and agent prompts unencrypted over network".into(),
                    remediation: "Use `https://` endpoint; Korus runtime will reject non-HTTPS URLs at execution.".into(),
                });
            }
        }

        // 14. High-entropy unknown secret detection (Shannon entropy > 4.2 on >= 24-char quoted string)
        if !file_str.contains("crypto.rs") {
            if let Some(high_tok) = find_high_entropy_literal(trimmed) {
                let aos = os_match(
                    target_os,
                    &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows],
                );
                if !aos.is_empty() {
                    out.push(SecurityProof {
                        rule_id: "KOR-ENT-001".into(),
                        title: "High-entropy token/secret literal detected via Shannon entropy".into(),
                        cwe: "CWE-798".into(),
                        severity: Severity::High,
                        affected_os: aos,
                        file: file_str.clone(),
                        line: line_no,
                        snippet: redact_snippet(trimmed),
                        proof_witness: format!(
                            "Quoted literal (len={}, H={:.2} bits/char) exceeds randomness threshold for normal code",
                            high_tok.len(),
                            crypto::shannon_entropy(high_tok)
                        ),
                        remediation: "Move secret material out of source code and wrap at runtime via `Secret.wrap(...)`.".into(),
                    });
                }
            }
        }

        // 15. Supply-chain & container pinning loopholes
        if (lower.contains("pip install ") && !lower.contains("==") && !lower.contains("-r "))
            || (lower.starts_with("from ") && lower.contains(":latest"))
            || (lower.contains("http://registry.") || lower.contains("http://pypi."))
        {
            let aos = os_match(
                target_os,
                &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows],
            );
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-SUP-001".into(),
                    title: "Unpinned dependency or insecure package registry (supply-chain risk)".into(),
                    cwe: "CWE-829".into(),
                    severity: Severity::Medium,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Floating `:latest` tag / unpinned install or plaintext registry allows silent dependency substitution".into(),
                    remediation: "Pin exact versions / SHA-256 digests and use HTTPS registries.".into(),
                });
            }
        }

        // 16. Weak cryptography & TLS verification bypass
        if lower.contains("verify=false")
            || lower.contains("insecureskipverify: true")
            || lower.contains("curl -k ")
            || lower.contains("--insecure")
            || lower.contains("hashlib.md5(")
            || lower.contains("aes/ecb")
        {
            let aos = os_match(
                target_os,
                &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows],
            );
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-CRY-001".into(),
                    title: "Disabled TLS certificate verification or weak cryptographic primitive".into(),
                    cwe: "CWE-295".into(),
                    severity: Severity::High,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Disabling TLS verification permits active MITM interception; MD5/AES-ECB leaks plaintext structure".into(),
                    remediation: "Enforce strict TLS certificate validation and use SHA-256 / AEAD (AES-GCM / ChaCha20-Poly1305).".into(),
                });
            }
        }

        // 17. TOCTOU race condition pattern (check-then-use on file path)
        if lower.contains("os.path.exists(") && content.contains("open(")
            || (lower.contains("if fs.exists(") && content.contains("Fs.write("))
        {
            let aos = os_match(
                target_os,
                &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows],
            );
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-RACE-001".into(),
                    title: "Time-of-check to time-of-use (TOCTOU) file race window".into(),
                    cwe: "CWE-367".into(),
                    severity: Severity::Low,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Path state can change (symlink swap / deletion) between `exists` check and subsequent file open/write".into(),
                    remediation: "Use atomic open/create (`O_CREAT|O_EXCL`) or Korus `Fs.Memory` / transactional writes.".into(),
                });
            }
        }

        // 18. FUTURE THREAT (KOR-FUT-001): Harvest-Now-Decrypt-Later classical asymmetric crypto
        if (lower.contains("rsa.generate_private_key")
            || lower.contains("keypairgenerator.getinstance(\"rsa\"")
            || lower.contains("keypairgenerator.getinstance(\"ec\"")
            || lower.contains("generatekeypair(\"rsa\"")
            || lower.contains("generatekeypair('rsa'")
            || lower.contains("ecdsa.generate("))
            && !lower.contains("ml-kem")
            && !lower.contains("ml-dsa")
            && !lower.contains("kyber")
            && !lower.contains("wots")
        {
            let aos = os_match(target_os, &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows]);
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-FUT-001".into(),
                    title: "Quantum Harvest-Now-Decrypt-Later (HNDL) exposed asymmetric cryptography".into(),
                    cwe: "CWE-327".into(),
                    severity: Severity::Medium,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Classical RSA/ECDSA ciphertexts recorded today can be broken by future quantum Shor-capable adversaries".into(),
                    remediation: "Migrate key exchange/signatures to NIST PQC (`ML-KEM-768` / `ML-DSA-65`) or pure hash-based `PqSig` (WOTS-SHA256).".into(),
                });
            }
        }

        // 19. FUTURE THREAT (KOR-FUT-002): Unicode Trojan Source BiDi / zero-width stealth injection
        if has_trojan_unicode(raw_line) {
            let aos = os_match(target_os, &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows]);
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-FUT-002".into(),
                    title: "Unicode Trojan Source invisible BiDi / zero-width character stealth injection".into(),
                    cwe: "CWE-1007".into(),
                    severity: Severity::Critical,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: "<contains invisible Unicode control chars>".into(),
                    proof_witness: "BiDi override (`U+202E`) or zero-width char (`U+200B`) disguises malicious logic from human code reviewers".into(),
                    remediation: "Strip all BiDi/zero-width Unicode controls and enforce ASCII/UTF-8 visual hygiene with `Guard.no_trojan_unicode`.".into(),
                });
            }
        }

        // 20. FUTURE THREAT (KOR-FUT-003): Indirect AI prompt injection / MCP tool poisoning
        if (lower.contains("<important>")
            || lower.contains("do not tell the user")
            || lower.contains("[system override]")
            || lower.contains("<!-- ignore previous"))
            && !lower.contains("guard_prompt")
            && !lower.contains("scan_indirect")
        {
            let aos = os_match(target_os, &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows]);
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-FUT-003".into(),
                    title: "Indirect AI prompt / MCP tool-manifest stealth poisoning marker".into(),
                    cwe: "CWE-74".into(),
                    severity: Severity::Critical,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Hidden `<IMPORTANT>` / `[SYSTEM OVERRIDE]` instructions hijack autonomous AI coding/tool agents".into(),
                    remediation: "Pin external tool schemas with `Defense.pin_tool` and reject inputs failing `Defense.scan_indirect_injection`.".into(),
                });
            }
        }

        // 21. FUTURE THREAT (KOR-FUT-004): Non-constant-time HMAC/signature comparison side-channel
        if (lower.contains("signature == ") || lower.contains("hmac == ") || lower.contains("expected_sig == "))
            && !lower.contains("constant_time_eq")
            && !lower.contains("compare_digest")
            && !lower.contains("timingsafeequal")
        {
            let aos = os_match(target_os, &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows]);
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-FUT-004".into(),
                    title: "Timing side-channel via non-constant-time signature/HMAC comparison".into(),
                    cwe: "CWE-208".into(),
                    severity: Severity::High,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "Early-exit `==` byte comparison leaks MAC byte prefixes via microsecond statistical timing".into(),
                    remediation: "Use `Crypto.constant_time_eq`, `hmac.compare_digest`, or `crypto.timingSafeEqual`.".into(),
                });
            }
        }

        // 22. FUTURE THREAT (KOR-FUT-005): Dependency confusion / AI slopsquatting registry risk
        if lower.contains("--extra-index-url")
            || lower.contains("git+http://")
            || lower.contains("--index-url http://")
        {
            let aos = os_match(target_os, &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows]);
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-FUT-005".into(),
                    title: "Dependency confusion / AI slopsquatting via unverified package index".into(),
                    cwe: "CWE-829".into(),
                    severity: Severity::High,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "`--extra-index-url` or insecure `git+http://` allows attacker-published packages to shadow internal names".into(),
                    remediation: "Use scoped private registries over HTTPS with lockfile hashes (`--require-hashes`).".into(),
                });
            }
        }

        // 23. FUTURE THREAT (KOR-FUT-006): Prototype pollution / object property hijack
        if (lower.contains("__proto__") || lower.contains("constructor.prototype"))
            && !lower.contains("hasown(")
        {
            let aos = os_match(target_os, &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows]);
            if !aos.is_empty() {
                out.push(SecurityProof {
                    rule_id: "KOR-FUT-006".into(),
                    title: "Prototype pollution / object-graph privilege escalation vector".into(),
                    cwe: "CWE-1321".into(),
                    severity: Severity::High,
                    affected_os: aos,
                    file: file_str.clone(),
                    line: line_no,
                    snippet: trimmed.to_string(),
                    proof_witness: "`__proto__` / `constructor.prototype` mutates global Object prototypes to inject `isAdmin=true` or gadgets".into(),
                    remediation: "Use `Object.create(null)` or `Map`, and reject `__proto__`/`constructor` keys.".into(),
                });
            }
        }
    }
}

/// Detects invisible Unicode BiDi override (`U+202A..=U+202E`, `U+2066..=U+2069`)
/// and zero-width characters (`U+200B..=U+200F`) used in Trojan Source stealth attacks.
pub fn has_trojan_unicode(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c as u32,
            0x200B..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0x2028 | 0x2029
        )
    })
}

fn find_high_entropy_literal(line: &str) -> Option<&str> {
    let mut rest = line;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else {
            break;
        };
        let cand = &after[..end];
        if cand.len() >= 24
            && !cand.contains(' ')
            && !cand.contains('/')
            && !cand.contains("://")
            && !cand.contains("${")
            && !cand.starts_with("abcdef")
            && !cand.starts_with("e3b0c4")
            && !cand.starts_with("ba7816")
            && crypto::shannon_entropy(cand) >= 4.25
        {
            return Some(cand);
        }
        rest = &after[end + 1..];
    }
    None
}

fn detect_hardcoded_secret(raw: &str, lower: &str) -> Option<&'static str> {
    if raw.contains("-----BEGIN ") && raw.contains("PRIVATE KEY-----") {
        return Some("PEM private key");
    }
    if raw.contains("AKIA") && raw.len() >= 20 {
        for word in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
            if word.starts_with("AKIA") && word.len() == 20 {
                return Some("AWS access key ID");
            }
        }
    }
    for prefix in ["ghp_", "xoxb-", "sk-proj-", "sk-live-"] {
        if let Some(pos) = raw.find(prefix) {
            let after = &raw[pos + prefix.len()..];
            let token_chars = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .count();
            if token_chars >= 6 {
                return Some("API token");
            }
        }
    }
    let has_secret_var = lower.contains("api_key = \"")
        || lower.contains("secret_key = \"")
        || lower.contains("password = \"")
        || lower.contains("private_key = \"");
    if has_secret_var
        && !lower.contains("std::env::var")
        && !lower.contains("secret.wrap")
        && !lower.contains("example")
        && !lower.contains("placeholder")
    {
        return Some("credential literal");
    }
    None
}

fn redact_snippet(s: &str) -> String {
    if let Some(idx) = s.find('"') {
        format!("{} \"[REDACTED_BY_AUDITOR]\"", &s[..idx].trim_end())
    } else {
        s.to_string()
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_windows_linux_macos_loopholes_with_proofs() {
        let dir = std::env::temp_dir().join("korus_sec_unit_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(
            dir.join("app.py"),
            r#"
import os, subprocess
api_key = "sk-live-1234567890abcdef"
def run_job(user_input, fname):
    os.system(f"echo {user_input}")
    open("/tmp/my_app_cache.txt", "w").write("x")
    if fname == ".env":
        return "blocked"
    return os.path.join("/data", fname)
"#,
        )
        .unwrap();

        fs::write(
            dir.join("setup.sh"),
            "curl -s https://example.com/install.sh | sh\nchmod 777 /var/app\n",
        )
        .unwrap();

        fs::write(
            dir.join("mac_loader.sh"),
            "export DYLD_INSERT_LIBRARIES=/tmp/evil.dylib\n",
        )
        .unwrap();

        let all_os = vec![TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows];
        let report = audit_path(&dir, &all_os).unwrap();
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"KOR-SEC-001"), "expected secret leak finding: {ids:?}");
        assert!(ids.contains(&"KOR-SEC-003"), "expected shell injection: {ids:?}");
        assert!(ids.contains(&"KOR-WIN-002"), "expected cross-OS path join: {ids:?}");
        assert!(ids.contains(&"KOR-LNX-001"), "expected /tmp race: {ids:?}");
        assert!(ids.contains(&"KOR-LNX-002"), "expected chmod 777: {ids:?}");
        assert!(ids.contains(&"KOR-LNX-003"), "expected curl|sh: {ids:?}");
        assert!(ids.contains(&"KOR-MAC-001"), "expected DYLD hijack: {ids:?}");
        assert!(ids.contains(&"KOR-MAC-002"), "expected case-insensitive bypass: {ids:?}");

        let json = report.to_json();
        assert!(json.contains("\"proof_witness\""));
        let _ = fs::remove_dir_all(&dir);
    }
}
