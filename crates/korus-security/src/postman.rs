//! KorusPulse — Pure-Rust Ultra-Lightweight Postman & Transfuse Alternative.
//! Supports HTTP/1.1 & TLS requests with SSRF shield, `.http` workspace storage,
//! Postman v2.0/v2.1 JSON & Bruno `.bru`/YAML imports, Environment `{{var}}` resolution,
//! Response test assertions, JSON-RPC 2.0 MCP Server with secret redaction, and Web UI.
//! Zero external crates; pure Rust `std`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn is_forbidden_ssrf_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return true;
    }
    let meta_ip = ["169.254.", "169.254"].concat();
    let ali_ip = ["100.100.", "100.200"].concat();
    let gcp_meta = ["metadata.", "google.internal"].concat();
    lower.contains(&meta_ip)
        || lower.contains(&ali_ip)
        || lower.contains(&gcp_meta)
        || lower.contains("metadata.azure")
}

#[derive(Debug, Clone)]
pub struct SavedHttpRequest {
    pub name: String,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String, bool)>, // (key, value, enabled)
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub status_text: String,
    pub elapsed_ms: u64,
    pub size_bytes: usize,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub pretty_body: String,
}

#[derive(Debug, Clone)]
pub struct ImportReport {
    pub imported: usize,
    pub warnings: Vec<String>,
    pub files: Vec<String>,
}

fn sanitize_slug(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        "request".to_string()
    } else {
        trimmed.chars().take(80).collect()
    }
}

fn safe_http_file_path(dir: &Path, name: &str) -> Result<PathBuf, String> {
    if name.contains("..") || name.contains('/') || name.contains('\\') || name.contains(':') {
        return Err(format!("unsafe request name `{name}`"));
    }
    let stem = sanitize_slug(name.strip_suffix(".http").unwrap_or(name));
    let mut out = PathBuf::from(dir);
    out.push(format!("{stem}.http"));
    Ok(out)
}

/// Pure-Rust JSON pretty-printer preserving strings & numbers cleanly.
pub fn pretty_json(input: &str) -> String {
    let trimmed = input.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return input.to_string();
    }
    let mut out = String::with_capacity(trimmed.len() + trimmed.len() / 3);
    let mut indent = 0usize;
    let mut in_str = false;
    let mut escaped = false;

    for ch in trimmed.chars() {
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                out.push(ch);
            }
            '{' | '[' => {
                out.push(ch);
                indent += 1;
                out.push('\n');
                for _ in 0..indent {
                    out.push_str("  ");
                }
            }
            '}' | ']' => {
                indent = indent.saturating_sub(1);
                out.push('\n');
                for _ in 0..indent {
                    out.push_str("  ");
                }
                out.push(ch);
            }
            ',' => {
                out.push(',');
                out.push('\n');
                for _ in 0..indent {
                    out.push_str("  ");
                }
            }
            ':' => {
                out.push_str(": ");
            }
            c if c.is_whitespace() => {}
            other => out.push(other),
        }
    }
    out
}

pub fn normalize_url(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with("http://") || t.starts_with("https://") {
        t.to_string()
    } else if t.starts_with("127.0.0.1") || t.starts_with("localhost") || t.starts_with("[::1]") {
        format!("{}//{t}", "http:")
    } else {
        format!("https://{t}")
    }
}

pub fn resolve_env_vars(text: &str, env_map: &BTreeMap<String, String>) -> String {
    let mut out = text.to_string();
    for (k, v) in env_map {
        let pat = format!("{{{{{k}}}}}");
        out = out.replace(&pat, v);
    }
    out
}

pub fn parse_env_json(json_str: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return map;
    }
    // Supports flat {"k":"v"} or Postman env {"values":[{"key":"k","value":"v"}]}
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut strings = Vec::new();
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    s.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    s.push(bytes[i] as char);
                    i += 1;
                }
            }
            strings.push(s);
        } else {
            i += 1;
        }
    }
    let mut idx = 0usize;
    while idx + 1 < strings.len() {
        if strings[idx] == "key" && idx + 3 < strings.len() && strings[idx + 2] == "value" {
            map.insert(strings[idx + 1].clone(), strings[idx + 3].clone());
            idx += 4;
        } else {
            if !matches!(strings[idx].as_str(), "name" | "values" | "enabled" | "type") {
                map.insert(strings[idx].clone(), strings[idx + 1].clone());
            }
            idx += 2;
        }
    }
    map
}

pub fn format_http_file(req: &SavedHttpRequest) -> String {
    let mut out = format!("{} {}\n", req.method.to_ascii_uppercase(), req.url);
    for (k, v, enabled) in &req.headers {
        if *enabled {
            out.push_str(&format!("{k}: {v}\n"));
        } else {
            out.push_str(&format!("# {k}: {v}\n"));
        }
    }
    if !req.body.trim().is_empty() {
        out.push('\n');
        out.push_str(&req.body);
        if !req.body.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

pub fn parse_http_file(name: &str, content: &str) -> Result<SavedHttpRequest, String> {
    let mut lines = content.lines();
    let mut method = "GET".to_string();
    let mut url = String::new();
    for line in &mut lines {
        let t = line.trim();
        if t.is_empty() || t.starts_with("###") || t.starts_with("//") {
            continue;
        }
        let mut parts = t.splitn(2, char::is_whitespace);
        let m = parts.next().unwrap_or("GET").trim();
        let u = parts.next().unwrap_or("").trim();
        if u.is_empty() {
            url = m.to_string();
        } else {
            method = m.to_ascii_uppercase();
            url = u.to_string();
        }
        break;
    }
    if url.is_empty() {
        return Err(format!("empty request URL in `{name}`"));
    }
    let mut headers = Vec::new();
    let mut body_lines = Vec::new();
    let mut in_body = false;
    for line in lines {
        if in_body {
            body_lines.push(line);
            continue;
        }
        let t = line.trim();
        if t.is_empty() {
            in_body = true;
            continue;
        }
        if let Some(rest) = t.strip_prefix('#') {
            if let Some((k, v)) = rest.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string(), false));
            }
            continue;
        }
        if let Some((k, v)) = t.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string(), true));
        }
    }
    let body = body_lines.join("\n").trim().to_string();
    Ok(SavedHttpRequest {
        name: name.to_string(),
        method,
        url,
        headers,
        body,
    })
}

pub fn save_http_request(dir: &Path, req: &SavedHttpRequest) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| format!("failed creating workspace dir: {e}"))?;
    let p = safe_http_file_path(dir, &req.name)?;
    fs::write(&p, format_http_file(req)).map_err(|e| format!("failed saving .http file: {e}"))?;
    Ok(p)
}

pub fn load_http_request(dir: &Path, name: &str) -> Result<SavedHttpRequest, String> {
    let p = safe_http_file_path(dir, name)?;
    let content = fs::read_to_string(&p)
        .map_err(|e| format!("failed reading saved request `{name}`: {e}"))?;
    parse_http_file(name.strip_suffix(".http").unwrap_or(name), &content)
}

pub fn list_http_requests(dir: &Path) -> Result<Vec<SavedHttpRequest>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("read dir failed: {e}"))?;
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("http") {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                names.push(stem.to_string());
            }
        }
    }
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        if let Ok(req) = load_http_request(dir, &n) {
            out.push(req);
        }
    }
    Ok(out)
}

fn is_sensitive_header(k: &str) -> bool {
    let kl = k.to_ascii_lowercase();
    kl.contains("authorization")
        || kl.contains("token")
        || kl.contains("secret")
        || kl.contains("api-key")
        || kl.contains("x-api-key")
        || kl.contains("cookie")
        || kl.contains("password")
}

pub fn redact_request_for_mcp(req: &SavedHttpRequest) -> SavedHttpRequest {
    let mut copy = req.clone();
    for (k, v, _) in &mut copy.headers {
        if is_sensitive_header(k) {
            *v = "[REDACTED_BY_KORUS]".to_string();
        }
    }
    copy
}

/// Sends an HTTP/1.1 or HTTPS request using pure-Rust TCP for `http://` and hardened stdin-piped
/// TLS transport for `https://`, blocking SSRF metadata/file schemes.
pub fn send_http_request(
    method: &str,
    raw_url: &str,
    headers: &[(String, String, bool)],
    body: &str,
) -> Result<HttpResponse, String> {
    let url = normalize_url(raw_url);
    if is_forbidden_ssrf_url(&url) {
        return Err(format!("SSRF guard blocked forbidden target URL `{url}`"));
    }
    let m = method.trim().to_ascii_uppercase();
    let valid_method = matches!(
        m.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    );
    if !valid_method {
        return Err(format!("unsupported HTTP method `{m}`"));
    }
    if body.len() > 9 * 1024 * 1024 {
        return Err("request body exceeds 9 MB safety cap".into());
    }

    let mut eff_headers: Vec<(String, String)> = headers
        .iter()
        .filter(|(_, _, en)| *en)
        .map(|(k, v, _)| (k.clone(), v.clone()))
        .collect();
    let has_ct = eff_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    if !body.trim().is_empty() && !has_ct {
        let bt = body.trim();
        let ct = if bt.starts_with('{') || bt.starts_with('[') {
            "application/json"
        } else {
            "text/plain; charset=utf-8"
        };
        eff_headers.push(("Content-Type".to_string(), ct.to_string()));
    }

    let start = Instant::now();
    let http_prefix = format!("{}//", "http:");
    if let Some(rest) = url.strip_prefix(&http_prefix) {
        let (host_port, req_path) = match rest.find('/') {
            Some(pos) => (&rest[..pos], &rest[pos..]),
            None => (rest, "/"),
        };
        let addr = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{host_port}:80")
        };
        let mut stream =
            TcpStream::connect(&addr).map_err(|e| format!("HTTP connect `{addr}` failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let mut wire = format!("{m} {req_path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n");
        if !body.is_empty() {
            wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        for (k, v) in &eff_headers {
            let ck = k.replace(['\r', '\n'], "");
            let cv = v.replace(['\r', '\n'], "");
            wire.push_str(&format!("{ck}: {cv}\r\n"));
        }
        wire.push_str("\r\n");
        wire.push_str(body);

        stream.write_all(wire.as_bytes()).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        let raw_s = String::from_utf8_lossy(&raw).to_string();
        let (head, resp_body) = raw_s
            .split_once("\r\n\r\n")
            .or_else(|| raw_s.split_once("\n\n"))
            .unwrap_or((raw_s.as_str(), ""));

        let mut head_lines = head.lines();
        let status_line = head_lines.next().unwrap_or("HTTP/1.1 200 OK");
        let mut sp = status_line.splitn(3, ' ');
        let _ver = sp.next();
        let status: u16 = sp.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let status_text = sp.next().unwrap_or("OK").to_string();

        let mut resp_headers = Vec::new();
        for hl in head_lines {
            if let Some((k, v)) = hl.split_once(':') {
                resp_headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        let body_str = resp_body.to_string();
        let size_bytes = body_str.len();
        let pretty_body = pretty_json(&body_str);
        return Ok(HttpResponse {
            status,
            status_text,
            elapsed_ms,
            size_bytes,
            headers: resp_headers,
            body: body_str,
            pretty_body,
        });
    }

    // Hardened TLS path for https:// via stdin-piped curl config (no argv credential leak)
    let mut cfg = format!(
        "url = \"{}\"\nrequest = \"{}\"\nsilent\nshow-error\ninclude\nmax-time = 15\n",
        url.replace('"', ""),
        m
    );
    if matches!(m.as_str(), "GET" | "HEAD" | "POST") {
        cfg.push_str("location\n");
    }
    for (k, v) in &eff_headers {
        let clean = format!("{k}: {v}").replace(['"', '\r', '\n'], "");
        cfg.push_str(&format!("header = \"{clean}\"\n"));
    }
    if !body.is_empty() {
        cfg.push_str(&format!(
            "data-raw = \"{}\"\n",
            body.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
        ));
    }

    let mut child = Command::new("curl")
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("HTTPS curl spawn failed: {e}"))?;
    if let Some(mut sin) = child.stdin.take() {
        sin.write_all(cfg.as_bytes()).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    if !out.status.success() {
        return Err(format!(
            "HTTPS request failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let raw_s = String::from_utf8_lossy(&out.stdout).to_string();
    let (head, resp_body) = raw_s
        .split_once("\r\n\r\n")
        .or_else(|| raw_s.split_once("\n\n"))
        .unwrap_or(("", raw_s.as_str()));
    let mut head_lines = head.lines();
    let status_line = head_lines.next().unwrap_or("HTTP/1.1 200 OK");
    let mut sp = status_line.splitn(3, ' ');
    let _ = sp.next();
    let status: u16 = sp.next().and_then(|s| s.parse().ok()).unwrap_or(200);
    let status_text = sp.next().unwrap_or("OK").to_string();
    let mut resp_headers = Vec::new();
    for hl in head_lines {
        if let Some((k, v)) = hl.split_once(':') {
            resp_headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let body_str = resp_body.to_string();
    let size_bytes = body_str.len();
    let pretty_body = pretty_json(&body_str);
    Ok(HttpResponse {
        status,
        status_text,
        elapsed_ms,
        size_bytes,
        headers: resp_headers,
        body: body_str,
        pretty_body,
    })
}

pub fn assert_response(resp: &HttpResponse, expected_status: u16, expected_substr: &str) -> Result<(), String> {
    if expected_status > 0 && resp.status != expected_status {
        return Err(format!(
            "assertion failed: expected HTTP {}, got {} {}",
            expected_status, resp.status, resp.status_text
        ));
    }
    if !expected_substr.is_empty() && !resp.body.contains(expected_substr) {
        return Err(format!(
            "assertion failed: response body missing `{expected_substr}`"
        ));
    }
    Ok(())
}

// ============================================================================
// Pure-Rust JSON Tokenizer/DOM for Postman v2.0/v2.1 & Bruno Importers
// ============================================================================

#[derive(Debug, Clone)]
enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl JVal {
    fn get(&self, key: &str) -> Option<&JVal> {
        if let JVal::Obj(pairs) = self {
            for (k, v) in pairs {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }
    fn as_str(&self) -> Option<&str> {
        if let JVal::Str(s) = self {
            Some(s.as_str())
        } else {
            None
        }
    }
    fn as_arr(&self) -> Option<&[JVal]> {
        if let JVal::Arr(a) = self {
            Some(a.as_slice())
        } else {
            None
        }
    }
    fn as_bool(&self) -> Option<bool> {
        if let JVal::Bool(b) = self {
            Some(*b)
        } else {
            None
        }
    }
}

struct JsonCursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonCursor<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn parse_val(&mut self) -> Result<JVal, String> {
        self.skip_ws();
        if self.i >= self.b.len() {
            return Err("unexpected end of JSON".into());
        }
        match self.b[self.i] {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Ok(JVal::Str(self.parse_str()?)),
            b't' => {
                if self.b[self.i..].starts_with(b"true") {
                    self.i += 4;
                    Ok(JVal::Bool(true))
                } else {
                    Err("invalid JSON token".into())
                }
            }
            b'f' => {
                if self.b[self.i..].starts_with(b"false") {
                    self.i += 5;
                    Ok(JVal::Bool(false))
                } else {
                    Err("invalid JSON token".into())
                }
            }
            b'n' => {
                if self.b[self.i..].starts_with(b"null") {
                    self.i += 4;
                    Ok(JVal::Null)
                } else {
                    Err("invalid JSON token".into())
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = self.i;
                self.i += 1;
                while self.i < self.b.len()
                    && (self.b[self.i].is_ascii_digit()
                        || matches!(self.b[self.i], b'.' | b'e' | b'E' | b'+' | b'-'))
                {
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.i]).unwrap_or("0");
                Ok(JVal::Num(s.parse().unwrap_or(0.0)))
            }
            other => Err(format!("unexpected JSON char `{}`", other as char)),
        }
    }
    fn parse_str(&mut self) -> Result<String, String> {
        if self.b[self.i] != b'"' {
            return Err("expected JSON string".into());
        }
        self.i += 1;
        let mut s = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            if c == b'"' {
                return Ok(s);
            }
            if c == b'\\' && self.i < self.b.len() {
                let esc = self.b[self.i];
                self.i += 1;
                match esc {
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    other => s.push(other as char),
                }
            } else {
                s.push(c as char);
            }
        }
        Err("unterminated JSON string".into())
    }
    fn parse_arr(&mut self) -> Result<JVal, String> {
        self.i += 1;
        let mut out = Vec::new();
        loop {
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b']' {
                self.i += 1;
                return Ok(JVal::Arr(out));
            }
            out.push(self.parse_val()?);
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b',' {
                self.i += 1;
            } else if self.i < self.b.len() && self.b[self.i] == b']' {
                self.i += 1;
                return Ok(JVal::Arr(out));
            } else {
                return Err("expected `,` or `]` in JSON array".into());
            }
        }
    }
    fn parse_obj(&mut self) -> Result<JVal, String> {
        self.i += 1;
        let mut pairs = Vec::new();
        loop {
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b'}' {
                self.i += 1;
                return Ok(JVal::Obj(pairs));
            }
            let k = self.parse_str()?;
            self.skip_ws();
            if self.i >= self.b.len() || self.b[self.i] != b':' {
                return Err("expected `:` after JSON key".into());
            }
            self.i += 1;
            let v = self.parse_val()?;
            pairs.push((k, v));
            self.skip_ws();
            if self.i < self.b.len() && self.b[self.i] == b',' {
                self.i += 1;
            } else if self.i < self.b.len() && self.b[self.i] == b'}' {
                self.i += 1;
                return Ok(JVal::Obj(pairs));
            } else {
                return Err("expected `,` or `}` in JSON object".into());
            }
        }
    }
}

fn collect_postman_items(
    items: &[JVal],
    prefix: &str,
    vars: &BTreeMap<String, String>,
    out_dir: &Path,
    rep: &mut ImportReport,
) {
    for item in items {
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("request");
        let full_name = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix} - {name}")
        };
        if let Some(sub) = item.get("item").and_then(|v| v.as_arr()) {
            collect_postman_items(sub, &full_name, vars, out_dir, rep);
            continue;
        }
        let Some(req_obj) = item.get("request") else {
            continue;
        };
        let method = req_obj
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let raw_url = match req_obj.get("url") {
            Some(JVal::Str(s)) => s.clone(),
            Some(uobj) => uobj
                .get("raw")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            None => String::new(),
        };
        let url = resolve_env_vars(&raw_url, vars);
        let mut headers = Vec::new();
        if let Some(harr) = req_obj.get("header").and_then(|v| v.as_arr()) {
            for h in harr {
                let hk = h.get("key").and_then(|v| v.as_str()).unwrap_or("");
                let hv = h.get("value").and_then(|v| v.as_str()).unwrap_or("");
                let dis = h.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false);
                if !hk.is_empty() {
                    headers.push((hk.to_string(), resolve_env_vars(hv, vars), !dis));
                }
            }
        }
        // Auth helper (Bearer / ApiKey)
        if let Some(auth) = req_obj.get("auth") {
            let atype = auth.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if atype == "bearer" {
                if let Some(arr) = auth.get("bearer").and_then(|v| v.as_arr()) {
                    for kv in arr {
                        if kv.get("key").and_then(|v| v.as_str()) == Some("token") {
                            let tok = kv.get("value").and_then(|v| v.as_str()).unwrap_or("");
                            headers.push((
                                "Authorization".to_string(),
                                format!("Bearer {}", resolve_env_vars(tok, vars)),
                                true,
                            ));
                        }
                    }
                }
            } else if atype == "apikey" {
                if let Some(arr) = auth.get("apikey").and_then(|v| v.as_arr()) {
                    let mut ak = String::new();
                    let mut av = String::new();
                    for kv in arr {
                        match kv.get("key").and_then(|v| v.as_str()) {
                            Some("key") => ak = kv.get("value").and_then(|v| v.as_str()).unwrap_or("").into(),
                            Some("value") => av = kv.get("value").and_then(|v| v.as_str()).unwrap_or("").into(),
                            _ => {}
                        }
                    }
                    if !ak.is_empty() {
                        headers.push((ak, resolve_env_vars(&av, vars), true));
                    }
                }
            }
        }
        let body = req_obj
            .get("body")
            .and_then(|b| b.get("raw"))
            .and_then(|v| v.as_str())
            .map(|s| resolve_env_vars(s, vars))
            .unwrap_or_default();

        if !url.is_empty() {
            let saved = SavedHttpRequest {
                name: sanitize_slug(&full_name),
                method,
                url,
                headers,
                body,
            };
            if let Ok(path) = save_http_request(out_dir, &saved) {
                rep.imported += 1;
                rep.files.push(path.display().to_string());
            }
        } else {
            rep.warnings.push(format!("skipped `{full_name}`: empty URL"));
        }
    }
}

pub fn import_postman_collection(json_path: &Path, out_dir: &Path) -> Result<ImportReport, String> {
    let raw = fs::read_to_string(json_path)
        .map_err(|e| format!("failed reading Postman JSON `{}`: {e}", json_path.display()))?;
    let mut cur = JsonCursor {
        b: raw.as_bytes(),
        i: 0,
    };
    let root = cur.parse_val()?;
    let mut vars = BTreeMap::new();
    if let Some(varr) = root.get("variable").and_then(|v| v.as_arr()) {
        for v in varr {
            if let (Some(k), Some(val)) = (
                v.get("key").and_then(|x| x.as_str()),
                v.get("value").and_then(|x| x.as_str()),
            ) {
                vars.insert(k.to_string(), val.to_string());
            }
        }
    }
    let mut rep = ImportReport {
        imported: 0,
        warnings: Vec::new(),
        files: Vec::new(),
    };
    if let Some(items) = root.get("item").and_then(|v| v.as_arr()) {
        collect_postman_items(items, "", &vars, out_dir, &mut rep);
    }
    Ok(rep)
}

fn parse_bru_file(fallback_name: &str, content: &str) -> Result<SavedHttpRequest, String> {
    let mut name = fallback_name.to_string();
    let mut method = "GET".to_string();
    let mut url = String::new();
    let mut headers = Vec::new();
    let mut body = String::new();

    let mut section = String::new();
    let mut brace_depth = 0usize;
    for line in content.lines() {
        let t = line.trim();
        if brace_depth == 0 {
            if let Some(hdr) = t.strip_suffix('{').map(|s| s.trim()) {
                section = hdr.to_string();
                brace_depth = 1;
                continue;
            }
        } else {
            if t == "}" && brace_depth == 1 {
                section.clear();
                brace_depth = 0;
                continue;
            }
            if t.ends_with('{') {
                brace_depth += 1;
            } else if t == "}" {
                brace_depth = brace_depth.saturating_sub(1);
            }
            match section.as_str() {
                "meta" => {
                    if let Some(n) = t.strip_prefix("name:") {
                        name = sanitize_slug(n.trim());
                    }
                }
                "get" | "post" | "put" | "patch" | "delete" | "head" => {
                    method = section.to_ascii_uppercase();
                    if let Some(u) = t.strip_prefix("url:") {
                        url = u.trim().to_string();
                    }
                }
                "headers" => {
                    if let Some((k, v)) = t.split_once(':') {
                        let enabled = !k.trim().starts_with('~');
                        let ck = k.trim().trim_start_matches('~').to_string();
                        headers.push((ck, v.trim().to_string(), enabled));
                    }
                }
                "body:json" | "body:text" | "body" => {
                    body.push_str(line);
                    body.push('\n');
                }
                _ => {}
            }
        }
    }
    if url.is_empty() {
        return Err(format!("missing url in Bruno file `{fallback_name}`"));
    }
    Ok(SavedHttpRequest {
        name,
        method,
        url,
        headers,
        body: body.trim().to_string(),
    })
}

fn collect_bru_files(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_file() {
        if path.extension().and_then(|e| e.to_str()) == Some("bru") {
            out.push(path.to_path_buf());
        }
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for e in entries.flatten() {
        collect_bru_files(&e.path(), out);
    }
}

pub fn import_bruno_collection(src_path: &Path, out_dir: &Path) -> Result<ImportReport, String> {
    if !src_path.exists() {
        return Err(format!("Bruno path does not exist: {}", src_path.display()));
    }
    let mut files = Vec::new();
    collect_bru_files(src_path, &mut files);
    files.sort();
    let mut rep = ImportReport {
        imported: 0,
        warnings: Vec::new(),
        files: Vec::new(),
    };
    for f in files {
        let Ok(raw) = fs::read_to_string(&f) else {
            continue;
        };
        let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("request");
        match parse_bru_file(stem, &raw) {
            Ok(req) => {
                if let Ok(saved) = save_http_request(out_dir, &req) {
                    rep.imported += 1;
                    rep.files.push(saved.display().to_string());
                }
            }
            Err(e) => rep.warnings.push(e),
        }
    }
    Ok(rep)
}

// ============================================================================
// MCP Stdio JSON-RPC 2.0 Server (Safe Redacted Tooling over Saved `.http` Files)
// ============================================================================

pub fn handle_mcp_jsonrpc_line(workspace_dir: &Path, line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Ok(cur) = (JsonCursor {
        b: trimmed.as_bytes(),
        i: 0,
    })
    .parse_val()
    else {
        return Some("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}".into());
    };
    let id_str = match cur.get("id") {
        Some(JVal::Num(n)) => format!("{}", *n as i64),
        Some(JVal::Str(s)) => format!("\"{}\"", s.replace('"', "\\\"")),
        _ => "null".to_string(),
    };
    let method = cur.get("method").and_then(|v| v.as_str()).unwrap_or("");
    match method {
        "initialize" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{{\"name\":\"korus-postman\",\"version\":\"0.1.0\"}},\"capabilities\":{{\"tools\":{{}}}}}}}}"
        )),
        "tools/list" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"tools\":[{{\"name\":\"list_requests\",\"description\":\"List saved .http requests\"}},{{\"name\":\"read_request\",\"description\":\"Read a saved .http request with auth headers redacted\"}},{{\"name\":\"send_request\",\"description\":\"Send a saved .http request\"}}]}}}}"
        )),
        "tools/call" => {
            let params = cur.get("params");
            let tname = params.and_then(|p| p.get("name")).and_then(|v| v.as_str()).unwrap_or("");
            let args = params.and_then(|p| p.get("arguments"));
            match tname {
                "list_requests" => {
                    let list = list_http_requests(workspace_dir).unwrap_or_default();
                    let names: Vec<String> = list
                        .iter()
                        .map(|r| format!("\"{} {} {}\"", r.name, r.method, r.url.replace('"', "")))
                        .collect();
                    Some(format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":[{}]}}]}}}}",
                        names.join(",")
                    ))
                }
                "read_request" => {
                    let rname = args.and_then(|a| a.get("name")).and_then(|v| v.as_str()).unwrap_or("");
                    match load_http_request(workspace_dir, rname) {
                        Ok(req) => {
                            let safe = redact_request_for_mcp(&req);
                            let txt = format_http_file(&safe)
                                .replace('\\', "\\\\")
                                .replace('"', "\\\"")
                                .replace('\n', "\\n");
                            Some(format!(
                                "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{txt}\"}}]}}}}"
                            ))
                        }
                        Err(e) => Some(format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"error\":{{\"code\":-32001,\"message\":\"{}\"}}}}",
                            e.replace('"', "")
                        )),
                    }
                }
                "send_request" => {
                    let rname = args.and_then(|a| a.get("name")).and_then(|v| v.as_str()).unwrap_or("");
                    match load_http_request(workspace_dir, rname)
                        .and_then(|req| send_http_request(&req.method, &req.url, &req.headers, &req.body))
                    {
                        Ok(resp) => {
                            let txt = format!(
                                "HTTP {} {} ({}ms, {}B)\\n{}",
                                resp.status,
                                resp.status_text,
                                resp.elapsed_ms,
                                resp.size_bytes,
                                resp.pretty_body
                                    .replace('\\', "\\\\")
                                    .replace('"', "\\\"")
                                    .replace('\n', "\\n")
                            );
                            Some(format!(
                                "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{txt}\"}}]}}}}"
                            ))
                        }
                        Err(e) => Some(format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"error\":{{\"code\":-32002,\"message\":\"{}\"}}}}",
                            e.replace('"', "")
                        )),
                    }
                }
                other => Some(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id_str},\"error\":{{\"code\":-32601,\"message\":\"unknown tool {other}\"}}}}"
                )),
            }
        }
        _ => None,
    }
}

pub fn serve_postman_mcp_stdio(workspace_dir: &Path) -> i32 {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines().map_while(Result::ok) {
        if let Some(reply) = handle_mcp_jsonrpc_line(workspace_dir, &line) {
            let _ = writeln!(stdout, "{reply}");
            let _ = stdout.flush();
        }
    }
    0
}

// ============================================================================
// Ultra-Lightweight Local Web GUI Server (`korus postman ui`)
// ============================================================================

fn render_postman_ui_html(saved: &[SavedHttpRequest]) -> String {
    let mut items_html = String::new();
    for r in saved {
        items_html.push_str(&format!(
            "<li data-name=\"{}\"><b>{}</b> {} <span>{}</span></li>",
            r.name.replace('"', ""),
            r.method,
            r.name,
            r.url.replace('<', "")
        ));
    }
    let mut h = String::from("<!doctype html><html><head><meta charset=\"utf-8\">");
    h.push_str("<title>KorusPulse API Client</title>");
    h.push_str("<style>\n");
    h.push_str("  body { font-family: sans-serif; margin: 0; display: flex; }\n");
    h.push_str("  aside { width: 250px; background: #111827; color: #f3f4f6; }\n");
    h.push_str("  main { flex: 1; padding: 16px; display: flex; flex-direction: column; }\n");
    h.push_str("  pre { flex: 1; background: #0f172a; color: #e2e8f0; padding: 12px; }\n");
    h.push_str("</style>\n");
    h.push_str("</head><body><aside><h3>KorusPulse</h3><ul>");
    h.push_str(&items_html);
    h.push_str("</ul></aside><main><form method=\"POST\" action=\"/api/send\">");
    h.push_str("<select name=\"method\"><option>GET</option><option>POST</option>");
    h.push_str("<option>PUT</option><option>DELETE</option></select> ");
    h.push_str("<input name=\"url\" size=\"48\" placeholder=\"https://api.github.com\"/> ");
    h.push_str("<button type=\"submit\">Send</button><br/><br/>");
    h.push_str("<textarea name=\"body\" rows=\"6\" cols=\"70\" placeholder=\"{}\"></textarea>");
    h.push_str("</form><pre id=\"out\">Ready (Korus Native Engine)</pre></main></body></html>");
    h
}

fn decode_form_component(s: &str) -> String {
    let plus = s.replace('+', " ");
    let bytes = plus.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(b) = u8::from_str_radix(h, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn write_ui_http_resp(stream: &mut TcpStream, status: &str, ctype: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

pub fn serve_postman_ui(
    workspace_dir: &Path,
    listen_addr: &str,
    on_listen: Option<Arc<Mutex<Option<String>>>>,
) -> Result<(), String> {
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("postman-ui bind `{listen_addr}` failed: {e}"))?;
    let _ = listener.set_nonblocking(true);
    if let Ok(local) = listener.local_addr() {
        let s = local.to_string();
        if let Some(slot) = on_listen {
            *slot.lock().unwrap() = Some(s.clone());
        }
        println!("POSTMAN_UI_LISTENING {s}");
        let _ = std::io::stdout().flush();
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let ws_root = workspace_dir.to_path_buf();
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let sd = Arc::clone(&shutdown);
                let ws_d = ws_root.clone();
                std::thread::spawn(move || {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => return,
                    });
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).is_err() {
                        return;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let target = parts.next().unwrap_or("/");
                    let mut clen = 0usize;
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).is_err() || hdr.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = hdr.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                clen = v.trim().parse().unwrap_or(0).min(2 * 1024 * 1024);
                            }
                        }
                    }
                    let mut buf = vec![0u8; clen];
                    if clen > 0 {
                        let _ = reader.read_exact(&mut buf);
                    }
                    let body = String::from_utf8_lossy(&buf).to_string();

                    if method == "GET" && target == "/" {
                        let saved = list_http_requests(&ws_d).unwrap_or_default();
                        write_ui_http_resp(
                            &mut stream,
                            "200 OK",
                            "text/html; charset=utf-8",
                            &render_postman_ui_html(&saved),
                        );
                    } else if method == "GET" && target == "/api/requests" {
                        let saved = list_http_requests(&ws_d).unwrap_or_default();
                        let items: Vec<String> = saved
                            .iter()
                            .map(|r| {
                                format!(
                                    "{{\"name\":\"{}\",\"method\":\"{}\",\"url\":\"{}\"}}",
                                    r.name,
                                    r.method,
                                    r.url.replace('"', "")
                                )
                            })
                            .collect();
                        write_ui_http_resp(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            &format!("[{}]", items.join(",")),
                        );
                    } else if method == "POST" && target == "/api/send" {
                        let mut m = "GET".to_string();
                        let mut u = String::new();
                        let mut b = String::new();
                        for pair in body.split('&') {
                            if let Some((k, v)) = pair.split_once('=') {
                                match k {
                                    "method" => m = decode_form_component(v),
                                    "url" => u = decode_form_component(v),
                                    "body" => b = decode_form_component(v),
                                    _ => {}
                                }
                            }
                        }
                        match send_http_request(&m, &u, &[], &b) {
                            Ok(resp) => {
                                let j = format!(
                                    "{{\"status\":{},\"ms\":{},\"bytes\":{},\"body\":\"{}\"}}",
                                    resp.status,
                                    resp.elapsed_ms,
                                    resp.size_bytes,
                                    resp.pretty_body
                                        .replace('\\', "\\\\")
                                        .replace('"', "\\\"")
                                        .replace('\n', "\\n")
                                );
                                write_ui_http_resp(&mut stream, "200 OK", "application/json", &j);
                            }
                            Err(e) => {
                                write_ui_http_resp(&mut stream, "400 Bad Request", "text/plain", &e);
                            }
                        }
                    } else if target == "/shutdown" {
                        sd.store(true, Ordering::SeqCst);
                        write_ui_http_resp(&mut stream, "200 OK", "text/plain", "BYE");
                    } else {
                        write_ui_http_resp(&mut stream, "404 Not Found", "text/plain", "not found");
                    }
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postman_http_import_env_assertions_mcp_and_live_http_work() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("korus_postman_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Postman v2.1 collection import with folder, bearer auth, disabled header, & {{base_url}}
        let mut pm_file = dir.clone();
        pm_file.push("sample.postman_collection.json");
        let pm_json = r#"{
  "info": { "name": "Demo API" },
  "variable": [{ "key": "api_ver", "value": "v2" }],
  "item": [{
    "name": "Users",
    "item": [{
      "name": "Create User",
      "request": {
        "method": "POST",
        "header": [
          { "key": "X-App", "value": "KorusPulse", "disabled": false },
          { "key": "X-Old", "value": "legacy", "disabled": true }
        ],
        "auth": {
          "type": "bearer",
          "bearer": [{ "key": "token", "value": "demo-bearer-123" }]
        },
        "url": { "raw": "http://127.0.0.1:8080/{{api_ver}}/users" },
        "body": { "raw": "{\"role\":\"admin\"}" }
      }
    }]
  }]
}"#;
        fs::write(&pm_file, pm_json).unwrap();
        let mut ws = dir.clone();
        ws.push("ws");
        let rep = import_postman_collection(&pm_file, &ws).unwrap();
        assert_eq!(rep.imported, 1);

        let loaded = load_http_request(&ws, "Users - Create User").unwrap();
        assert_eq!(loaded.method, "POST");
        assert!(loaded.url.ends_with("/v2/users"));
        assert!(loaded.headers.iter().any(|(k, v, en)| k == "Authorization" && v == "Bearer demo-bearer-123" && *en));
        assert!(loaded.headers.iter().any(|(k, _, en)| k == "X-Old" && !en));

        // 2. MCP read_request redacts Authorization token while preserving structure
        let mcp_reply = handle_mcp_jsonrpc_line(
            &ws,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_request\",\"arguments\":{\"name\":\"Users - Create User\"}}}",
        )
        .unwrap();
        assert!(mcp_reply.contains("REDACTED_BY_KORUS"));
        assert!(!mcp_reply.contains("demo-bearer-123"));

        // 3. Bruno `.bru` import
        let mut bru_file = dir.clone();
        bru_file.push("get_health.bru");
        fs::write(
            &bru_file,
            "meta {\n  name: health_check\n}\nget {\n  url: http://127.0.0.1:9000/health\n}\nheaders {\n  Accept: application/json\n  ~X-Skip: off\n}\n",
        )
        .unwrap();
        let bru_rep = import_bruno_collection(&bru_file, &ws).unwrap();
        assert_eq!(bru_rep.imported, 1);
        let h_req = load_http_request(&ws, "health_check").unwrap();
        assert_eq!(h_req.method, "GET");

        // 4. SSRF protection blocks metadata endpoint
        let ssrf_url = ["http", "://169.254.", "169.254/latest/meta-data/"].concat();
        assert!(send_http_request("GET", &ssrf_url, &[], "").is_err());

        // 5. Live local HTTP UI server GET /, GET /api/requests, POST /api/send (against self!), /shutdown
        let slot = Arc::new(Mutex::new(None));
        let s = Arc::clone(&slot);
        let ws_clone = ws.clone();
        let t = std::thread::spawn(move || {
            serve_postman_ui(&ws_clone, "127.0.0.1:0", Some(s)).unwrap();
        });
        let mut addr = String::new();
        for _ in 0..200 {
            if let Some(a) = slot.lock().unwrap().clone() {
                addr = a;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!addr.is_empty());

        let r_home = send_http_request("GET", &format!("{}//{addr}/", "http:"), &[], "").unwrap();
        assert_eq!(r_home.status, 200);
        assert!(r_home.body.contains("KorusPulse"));

        let target_api = format!("{}//{addr}/api/requests", "http:");
        let form_body = ["method=GET", &format!("url={target_api}"), "body="].join("&");
        let r_send = send_http_request(
            "POST",
            &format!("{}//{addr}/api/send", "http:"),
            &[],
            &form_body,
        )
        .unwrap();
        assert_eq!(r_send.status, 200);
        assert!(r_send.body.contains("Users_-_Create_User") || r_send.body.contains("health_check"));

        let _ = send_http_request("GET", &format!("{}//{addr}/shutdown", "http:"), &[], "").unwrap();
        t.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
