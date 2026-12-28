use crate::{SecurityProof, Severity, TargetOs};

pub struct PolyglotRule {
    pub id: &'static str,
    pub langs: &'static [&'static str],
    pub title: &'static str,
    pub cwe: &'static str,
    pub severity: Severity,
    pub os: &'static [TargetOs],
    pub any_patterns: &'static [&'static str],
    pub must_also_contain: &'static [&'static str],
    pub exclude_patterns: &'static [&'static str],
    pub proof_witness: &'static str,
    pub remediation: &'static str,
}

const ALL_OS: &[TargetOs] = &[TargetOs::Linux, TargetOs::MacOS, TargetOs::Windows];
const WIN_ONLY: &[TargetOs] = &[TargetOs::Windows];
const POSIX_OS: &[TargetOs] = &[TargetOs::Linux, TargetOs::MacOS];
const LNX_ONLY: &[TargetOs] = &[TargetOs::Linux];
const MAC_ONLY: &[TargetOs] = &[TargetOs::MacOS];

pub const POLYGLOT_RULES: &[PolyglotRule] = &[
    // --- Python (8 rules) ---
    PolyglotRule {
        id: "KOR-PY-001", langs: &["python"], title: "Python pickle deserialization RCE",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["pickle.loads(", "pickle.load(", "cPickle.loads("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Crafted `__reduce__` payload executes arbitrary Python/OS commands on unpickle across Linux/macOS/Windows",
        remediation: "Replace pickle with JSON/MessagePack or HMAC-signed schemas.",
    },
    PolyglotRule {
        id: "KOR-PY-002", langs: &["python"], title: "Python marshal/shelve unsafe deserialization",
        cwe: "CWE-502", severity: Severity::High, os: ALL_OS,
        any_patterns: &["marshal.loads(", "shelve.open("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`shelve` wraps `pickle` internally; untrusted inputs trigger RCE",
        remediation: "Use SQLite or JSON serialization instead of shelve/marshal.",
    },
    PolyglotRule {
        id: "KOR-PY-003", langs: &["python"], title: "Python Jinja2/Django XSS autoescape disabled",
        cwe: "CWE-79", severity: Severity::High, os: ALL_OS,
        any_patterns: &["autoescape=false", "mark_safe(", "|safe"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Unescaped `<script>` input renders directly into HTML DOM",
        remediation: "Keep Jinja2/Django autoescaping enabled and sanitize HTML with bleach/nh3.",
    },
    PolyglotRule {
        id: "KOR-PY-004", langs: &["python"], title: "Python tempfile.mktemp race condition",
        cwe: "CWE-377", severity: Severity::High, os: POSIX_OS,
        any_patterns: &["tempfile.mktemp("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Between mktemp() returning path and open(), attacker creates symlink in /tmp",
        remediation: "Use `tempfile.NamedTemporaryFile` or `tempfile.mkstemp()`.",
    },
    PolyglotRule {
        id: "KOR-PY-005", langs: &["python"], title: "Python dynamic exec()/eval() code injection",
        cwe: "CWE-94", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["exec(", "eval("], must_also_contain: &[], exclude_patterns: &["literal_eval"],
        proof_witness: "Witness `__import__('os').system('id')` executes arbitrary code",
        remediation: "Use `ast.literal_eval()` for data or explicit dispatch tables.",
    },
    PolyglotRule {
        id: "KOR-PY-006", langs: &["python"], title: "Python XML XXE / billion-laughs DoS",
        cwe: "CWE-611", severity: Severity::High, os: ALL_OS,
        any_patterns: &["xml.etree.elementtree", "xml.dom.minidom", "xml.sax"], must_also_contain: &[], exclude_patterns: &["defusedxml"],
        proof_witness: "External entity `<!ENTITY xxe SYSTEM 'file:///etc/passwd'>` discloses local files",
        remediation: "Use `defusedxml` instead of stdlib XML parsers.",
    },
    PolyglotRule {
        id: "KOR-PY-007", langs: &["python"], title: "Python Flask/Django DEBUG=True in app config",
        cwe: "CWE-489", severity: Severity::High, os: ALL_OS,
        any_patterns: &["debug=true", "debug = true"], must_also_contain: &[], exclude_patterns: &["test"],
        proof_witness: "Werkzeug interactive debugger exposes arbitrary Python console to network clients",
        remediation: "Set `DEBUG = False` in production and gate via environment config.",
    },
    PolyglotRule {
        id: "KOR-PY-008", langs: &["python"], title: "Python tarfile.extractall ZipSlip path traversal",
        cwe: "CWE-22", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &[".extractall("], must_also_contain: &[], exclude_patterns: &["filter="],
        proof_witness: "Archive entry `../../.ssh/authorized_keys` overwrites files outside extraction dir",
        remediation: "Pass `filter='data'` in Python 3.12+ or validate member paths with canonical prefix checks.",
    },

    // --- JavaScript & TypeScript (8 rules) ---
    PolyglotRule {
        id: "KOR-JS-001", langs: &["javascript", "typescript"], title: "JS/TS DOM XSS via dangerouslySetInnerHTML / document.write",
        cwe: "CWE-79", severity: Severity::High, os: ALL_OS,
        any_patterns: &["dangerouslysetinnerhtml", "document.write(", "outerhtml ="], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Payload `<img src=x onerror=alert(1)>` executes JS in user browser",
        remediation: "Use `textContent` or sanitize HTML with DOMPurify.",
    },
    PolyglotRule {
        id: "KOR-JS-002", langs: &["javascript", "typescript"], title: "Node.js prototype pollution via unguarded merge/clone",
        cwe: "CWE-1321", severity: Severity::High, os: ALL_OS,
        any_patterns: &["__proto__", "constructor.prototype"], must_also_contain: &[], exclude_patterns: &["hasown", "reject"],
        proof_witness: "JSON payload `{\"__proto__\":{\"isAdmin\":true}}` pollutes `Object.prototype`",
        remediation: "Use `Object.create(null)`, `Map`, or strip `__proto__`/`constructor` keys.",
    },
    PolyglotRule {
        id: "KOR-JS-003", langs: &["javascript", "typescript"], title: "JS/TS dynamic Function() / vm.runInNewContext sandbox escape",
        cwe: "CWE-94", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["new function(", "vm.runinnewcontext(", "vm.runinthiscontext("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`this.constructor.constructor('return process')()` escapes Node `vm` module",
        remediation: "Use isolated V8 isolates or WASM sandboxes instead of Node `vm` or `Function()`.",
    },
    PolyglotRule {
        id: "KOR-JS-004", langs: &["javascript", "typescript"], title: "Node.js TLS certificate check disabled (NODE_TLS_REJECT_UNAUTHORIZED=0)",
        cwe: "CWE-295", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["node_tls_reject_unauthorized", "rejectunauthorized: false"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Allows silent MITM interception of all HTTPS/TLS connections",
        remediation: "Remove `rejectUnauthorized: false` and supply proper CA bundles.",
    },
    PolyglotRule {
        id: "KOR-JS-005", langs: &["javascript", "typescript"], title: "JS/TS weak PRNG Math.random() for security/tokens",
        cwe: "CWE-338", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["math.random("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "V8 Xorshift128+ state is recoverable from ~3 consecutive outputs",
        remediation: "Use `crypto.randomBytes()` or `crypto.getRandomValues()`.",
    },
    PolyglotRule {
        id: "KOR-JS-006", langs: &["javascript", "typescript"], title: "Express/CORS wildcard origin with credentials",
        cwe: "CWE-942", severity: Severity::High, os: ALL_OS,
        any_patterns: &["access-control-allow-origin", "cors("], must_also_contain: &["*"], exclude_patterns: &[],
        proof_witness: "Any malicious website can perform authenticated cross-origin reads",
        remediation: "Whitelist explicit trusted origins instead of `*`.",
    },
    PolyglotRule {
        id: "KOR-JS-007", langs: &["javascript", "typescript"], title: "JWT verification bypassed with jwt.decode() or alg:none",
        cwe: "CWE-347", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["jwt.decode("], must_also_contain: &[], exclude_patterns: &["jwt.verify"],
        proof_witness: "`jwt.decode()` skips signature check; forged claims are accepted",
        remediation: "Always use `jwt.verify(token, key, { algorithms: ['RS256'] })`.",
    },
    PolyglotRule {
        id: "KOR-JS-008", langs: &["javascript", "typescript"], title: "Regex catastrophic backtracking (ReDoS)",
        cwe: "CWE-1333", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["new regexp("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Dynamic regex from user input `(a+)+$` stalls Node event loop exponentially",
        remediation: "Escape regex metacharacters or use RE2 linear-time regex engine.",
    },

    // --- Java & Scala (8 rules) ---
    PolyglotRule {
        id: "KOR-JAVA-001", langs: &["java", "scala"], title: "Java ObjectInputStream unsafe deserialization",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["objectinputstream(", ".readobject("], must_also_contain: &[], exclude_patterns: &["objectinputfilter"],
        proof_witness: "Gadget chains in classpath execute arbitrary Runtime.exec() on readObject()",
        remediation: "Use JSON/Protobuf or configure strict `ObjectInputFilter` allowlists.",
    },
    PolyglotRule {
        id: "KOR-JAVA-002", langs: &["java", "scala"], title: "Java JNDI lookup injection (Log4Shell pattern)",
        cwe: "CWE-917", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["initialcontext.lookup(", "context.lookup("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Payload `ldap://attacker/Exploit` triggers remote class loading",
        remediation: "Never pass untrusted strings to JNDI `lookup()`.",
    },
    PolyglotRule {
        id: "KOR-JAVA-003", langs: &["java", "scala"], title: "Java XML DocumentBuilderFactory XXE enabled",
        cwe: "CWE-611", severity: Severity::High, os: ALL_OS,
        any_patterns: &["documentbuilderfactory.newinstance(", "saxparserfactory.newinstance("], must_also_contain: &[], exclude_patterns: &["disallow-doctype-decl"],
        proof_witness: "Default Java XML parser resolves external DTD entities on Linux/Windows/macOS",
        remediation: "Set `FEATURE_SECURE_PROCESSING` and `disallow-doctype-decl` to true.",
    },
    PolyglotRule {
        id: "KOR-JAVA-004", langs: &["java", "scala"], title: "Java Runtime.getRuntime().exec() command injection",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["getruntime().exec("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "String-based `exec()` splits/invokes shell unpredictably across Windows/POSIX",
        remediation: "Use `ProcessBuilder` with explicit argument list.",
    },
    PolyglotRule {
        id: "KOR-JAVA-005", langs: &["java", "scala"], title: "Java TrustManager disables X.509 validation",
        cwe: "CWE-295", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["x509trustmanager", "allow_all_hostname_verifier"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Accepts forged self-signed TLS certificates",
        remediation: "Use default JVM `TrustManagerFactory` and hostname verification.",
    },
    PolyglotRule {
        id: "KOR-JAVA-006", langs: &["java", "scala"], title: "Java predictable java.util.Random in security code",
        cwe: "CWE-338", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["new random("], must_also_contain: &[], exclude_patterns: &["securerandom"],
        proof_witness: "48-bit LCG seed in `java.util.Random` is brute-forceable in milliseconds",
        remediation: "Use `java.security.SecureRandom`.",
    },
    PolyglotRule {
        id: "KOR-JAVA-007", langs: &["java", "scala"], title: "Java Spring SpEL expression injection",
        cwe: "CWE-917", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["spelExpressionParser", "parseexpression("], must_also_contain: &[], exclude_patterns: &["simpleevaluationcontext"],
        proof_witness: "`T(java.lang.Runtime).getRuntime().exec('id')` executes in StandardEvaluationContext",
        remediation: "Use `SimpleEvaluationContext` or avoid parsing untrusted expressions.",
    },
    PolyglotRule {
        id: "KOR-JAVA-008", langs: &["java", "scala"], title: "Java weak Cipher.getInstance(\"AES\") defaults to ECB",
        cwe: "CWE-327", severity: Severity::High, os: ALL_OS,
        any_patterns: &["cipher.getinstance(\"aes\")", "cipher.getinstance(\"des"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "ECB mode leaks identical plaintext blocks",
        remediation: "Use `Cipher.getInstance(\"AES/GCM/NoPadding\")`.",
    },

    // --- C# / .NET / Windows (8 rules) ---
    PolyglotRule {
        id: "KOR-CS-001", langs: &["csharp"], title: "C# BinaryFormatter / NetDataContractSerializer RCE",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["binaryformatter", "netdatacontractserializer", "losformatter"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Microsoft-deprecated BinaryFormatter executes gadgets during Deserialize()",
        remediation: "Migrate to `System.Text.Json` or `DataContractJsonSerializer`.",
    },
    PolyglotRule {
        id: "KOR-CS-002", langs: &["csharp"], title: "C# Process.Start with UseShellExecute=true",
        cwe: "CWE-78", severity: Severity::High, os: WIN_ONLY,
        any_patterns: &["useshellexecute = true", "process.start("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Windows `ShellExecute` resolves UNC/protocol handlers and shell metacharacters",
        remediation: "Set `UseShellExecute = false` and pass `ArgumentList`.",
    },
    PolyglotRule {
        id: "KOR-CS-003", langs: &["csharp"], title: "C# ServerCertificateCustomValidationCallback bypass",
        cwe: "CWE-295", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["servercertificatevalidationcallback", "dangerousacceptanyservercertificatevalidator"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Bypasses TLS trust validation across Windows SChannel and Linux OpenSSL",
        remediation: "Validate certificate chain and SslPolicyErrors properly.",
    },
    PolyglotRule {
        id: "KOR-CS-004", langs: &["csharp"], title: "C# SqlCommand string concatenation SQLi",
        cwe: "CWE-89", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["new sqlcommand(", "executesqlraw("], must_also_contain: &["+"], exclude_patterns: &[],
        proof_witness: "Concatenated input breaks SQL command string literal boundary",
        remediation: "Use `SqlCommand.Parameters.AddWithValue` / `FromSqlInterpolated`.",
    },
    PolyglotRule {
        id: "KOR-CS-005", langs: &["csharp"], title: "C# TypeNameHandling.All JSON deserialization RCE",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["typenamehandling.all", "typenamehandling.objects"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`$type` payload instantiates arbitrary .NET gadget types",
        remediation: "Use `TypeNameHandling.None` (default) or a strict `SerializationBinder`.",
    },
    PolyglotRule {
        id: "KOR-CS-006", langs: &["csharp"], title: "C# XmlDocument DtdProcessing enabled (XXE)",
        cwe: "CWE-611", severity: Severity::High, os: ALL_OS,
        any_patterns: &["dtdprocessing.parse"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Permits external DTD file reads and SSRF",
        remediation: "Set `DtdProcessing = DtdProcessing.Prohibit` and `XmlResolver = null`.",
    },
    PolyglotRule {
        id: "KOR-CS-007", langs: &["csharp"], title: "C# hardcoded MachineKey or SymmetricSecurityKey",
        cwe: "CWE-798", severity: Severity::High, os: ALL_OS,
        any_patterns: &["symmetricsecuritykey(", "<machinekey "], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Forges ASP.NET ViewState / JWT tokens if key is committed",
        remediation: "Load signing keys from Azure Key Vault / DPAPI / environment secrets.",
    },
    PolyglotRule {
        id: "KOR-CS-008", langs: &["csharp"], title: "C# weak CryptoServiceProvider (MD5 / SHA1 / DES)",
        cwe: "CWE-327", severity: Severity::High, os: ALL_OS,
        any_patterns: &["md5.create(", "sha1.create(", "descryptoserviceprovider"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Broken hash/cipher allows collision or brute-force recovery",
        remediation: "Use `SHA256.Create()` and `AesGcm`.",
    },

    // --- C / C++ / Zig / Nim / Rust unsafe (10 rules) ---
    PolyglotRule {
        id: "KOR-C-001", langs: &["c", "cpp", "objc"], title: "C/C++ unbounded string copy (strcpy/strcat/gets)",
        cwe: "CWE-120", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["strcpy(", "strcat(", "gets(", "vsprintf("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Input exceeding stack buffer corrupts saved return address (stack overflow)",
        remediation: "Replace with `strncpy`/`snprintf`/`strlcpy` with explicit bounds.",
    },
    PolyglotRule {
        id: "KOR-C-002", langs: &["c", "cpp", "objc"], title: "C/C++ format string vulnerability",
        cwe: "CWE-134", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["printf(user", "syslog(log_info, user", "fprintf(stderr, msg"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`%x.%x.%n` reads/writes arbitrary memory via format specifiers",
        remediation: "Always pass a literal format string: `printf(\"%s\", msg)`.",
    },
    PolyglotRule {
        id: "KOR-C-003", langs: &["c", "cpp", "objc"], title: "C/C++ system()/popen() shell command execution",
        cwe: "CWE-78", severity: Severity::High, os: ALL_OS,
        any_patterns: &["system(", "popen(", "_wpopen("], must_also_contain: &[], exclude_patterns: &["os.system"],
        proof_witness: "Invokes `/bin/sh -c` on Linux/macOS or `cmd.exe /c` on Windows",
        remediation: "Use `execve` / `posix_spawn` / `CreateProcessW` with explicit arg arrays.",
    },
    PolyglotRule {
        id: "KOR-C-004", langs: &["c", "cpp"], title: "C/C++ mktemp() / tmpnam() insecure temp path",
        cwe: "CWE-377", severity: Severity::High, os: POSIX_OS,
        any_patterns: &["mktemp(", "tmpnam(", "tempnam("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Predictable temp path allows symlink race on Linux/macOS",
        remediation: "Use `mkstemp()` or `O_CREAT | O_EXCL`.",
    },
    PolyglotRule {
        id: "KOR-C-005", langs: &["c", "cpp"], title: "C/C++ scanf(\"%s\") unbounded buffer read",
        cwe: "CWE-120", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["scanf(\"%s", "sscanf("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`%s` without width specifier overflows destination array",
        remediation: "Use `fgets()` or bounded `%255s` width specifier.",
    },
    PolyglotRule {
        id: "KOR-C-006", langs: &["c", "cpp"], title: "C/C++ integer overflow in malloc(n * size)",
        cwe: "CWE-190", severity: Severity::High, os: ALL_OS,
        any_patterns: &["malloc("], must_also_contain: &["*"], exclude_patterns: &["calloc"],
        proof_witness: "Wrapped `n * size` allocates tiny buffer leading to heap overflow",
        remediation: "Use `calloc(n, size)` or checked overflow multiplication.",
    },
    PolyglotRule {
        id: "KOR-C-007", langs: &["c", "cpp", "objc"], title: "C/C++ rand()/srand(time(NULL)) predictable PRNG",
        cwe: "CWE-338", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["srand(time(", "rand()"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "1-second seed granularity enables predicting all generated tokens",
        remediation: "Use `getrandom()` (Linux), `SecRandomCopyBytes()` (macOS), or `BCryptGenRandom()` (Windows).",
    },
    PolyglotRule {
        id: "KOR-RS-001", langs: &["rust"], title: "Rust unsafe block / transmute memory safety boundary",
        cwe: "CWE-119", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["std::mem::transmute", "from_raw_parts(", "get_unchecked("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Bypasses Rust borrow/bounds guarantees; invalid pointers cause UB",
        remediation: "Replace with safe slices/checked indexing or document formal SAFETY invariants.",
    },
    PolyglotRule {
        id: "KOR-ZIG-001", langs: &["zig"], title: "Zig @ptrCast / @intToPtr / @setRuntimeSafety(false)",
        cwe: "CWE-119", severity: Severity::High, os: ALL_OS,
        any_patterns: &["@setruntimesafety(false)", "@ptrcast(", "@inttoptr("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Disabling runtime safety removes Zig bounds/null/overflow traps",
        remediation: "Keep runtime safety enabled in security boundaries and validate pointer alignment.",
    },
    PolyglotRule {
        id: "KOR-NIM-001", langs: &["nim"], title: "Nim execShellCmd / unchecked cast/ptr arithmetic",
        cwe: "CWE-78", severity: Severity::High, os: ALL_OS,
        any_patterns: &["execshellcmd(", "cast[ptr"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`execShellCmd` passes string to OS shell",
        remediation: "Use `osproc.execProcess` with `poUsePath` and argument seq.",
    },

    // --- Go (6 rules) ---
    PolyglotRule {
        id: "KOR-GO-001", langs: &["go"], title: "Go exec.Command invoking shell -c",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["exec.command(\"sh\", \"-c\"", "exec.command(\"bash\", \"-c\"", "exec.command(\"cmd\", \"/c\""], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Interpolated arguments execute shell metacharacters across Linux/macOS/Windows",
        remediation: "Pass binary and arguments directly to `exec.Command(bin, arg1, arg2)`.",
    },
    PolyglotRule {
        id: "KOR-GO-002", langs: &["go"], title: "Go TLS InsecureSkipVerify enabled",
        cwe: "CWE-295", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["insecureskipverify: true", "insecureskipverify:true"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Disables X.509 verification in `crypto/tls`",
        remediation: "Remove `InsecureSkipVerify: true` and configure `RootCAs`.",
    },
    PolyglotRule {
        id: "KOR-GO-003", langs: &["go"], title: "Go text/template used for HTML (no XSS escaping)",
        cwe: "CWE-79", severity: Severity::High, os: ALL_OS,
        any_patterns: &["\"text/template\"", "template.html("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`text/template` does not contextually escape `<script>` tags",
        remediation: "Use `html/template` for all HTML/JS responses.",
    },
    PolyglotRule {
        id: "KOR-GO-004", langs: &["go"], title: "Go ListenAndServe plaintext HTTP without TLS",
        cwe: "CWE-319", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["http.listenandserve("], must_also_contain: &[], exclude_patterns: &["127.0.0.1", "localhost"],
        proof_witness: "Serves unencrypted HTTP traffic on network interfaces",
        remediation: "Use `http.ListenAndServeTLS` or terminate TLS via reverse proxy.",
    },
    PolyglotRule {
        id: "KOR-GO-005", langs: &["go"], title: "Go math/rand used instead of crypto/rand",
        cwe: "CWE-338", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["\"math/rand\"", "\"math/rand/v2\""], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Non-cryptographic PRNG leaks future tokens",
        remediation: "Use `crypto/rand` for keys, nonces, and session IDs.",
    },
    PolyglotRule {
        id: "KOR-GO-006", langs: &["go"], title: "Go unsafe.Pointer conversion bypasses memory safety",
        cwe: "CWE-119", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["unsafe.pointer(", "uintptr("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Pointer arithmetic outside Go GC invariants risks corruption",
        remediation: "Keep data in typed Go structs/slices.",
    },

    // --- PHP (6 rules) ---
    PolyglotRule {
        id: "KOR-PHP-001", langs: &["php"], title: "PHP unserialize() object injection RCE",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["unserialize("], must_also_contain: &[], exclude_patterns: &["allowed_classes"],
        proof_witness: "Magic methods (`__wakeup`/`__destruct`) trigger RCE on untrusted serialized input",
        remediation: "Use `json_decode()` or pass `['allowed_classes' => false]`.",
    },
    PolyglotRule {
        id: "KOR-PHP-002", langs: &["php"], title: "PHP dynamic include/require LFI/RFI",
        cwe: "CWE-98", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["include($_", "require($_", "include_once($_", "require_once($_"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Attacker controls file path via `$_GET`/`$_POST` leading to RCE",
        remediation: "Map user input through a strict static allowlist.",
    },
    PolyglotRule {
        id: "KOR-PHP-003", langs: &["php"], title: "PHP shell_exec / exec / passthru / eval",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["shell_exec(", "passthru(", "proc_open(", "eval($"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Executes OS commands or PHP code directly from variables",
        remediation: "Avoid `eval` and escape args with `escapeshellarg()` if strictly necessary.",
    },
    PolyglotRule {
        id: "KOR-PHP-004", langs: &["php"], title: "PHP unescaped echo $_GET/$_POST XSS",
        cwe: "CWE-79", severity: Severity::High, os: ALL_OS,
        any_patterns: &["echo $_get", "echo $_post", "echo $_request"], must_also_contain: &[], exclude_patterns: &["htmlspecialchars"],
        proof_witness: "Reflected user input executes arbitrary HTML/JS",
        remediation: "Wrap output in `htmlspecialchars($val, ENT_QUOTES, 'UTF-8')`.",
    },
    PolyglotRule {
        id: "KOR-PHP-005", langs: &["php"], title: "PHP SQL query with raw $_GET/$_POST variable",
        cwe: "CWE-89", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["mysqli_query(", "->query("], must_also_contain: &["$"], exclude_patterns: &["prepare("],
        proof_witness: "Unparameterized SQL string injection",
        remediation: "Use PDO prepared statements (`$pdo->prepare` + `execute`).",
    },
    PolyglotRule {
        id: "KOR-PHP-006", langs: &["php"], title: "PHP extract($_GET/$_POST) variable overwrite",
        cwe: "CWE-621", severity: Severity::High, os: ALL_OS,
        any_patterns: &["extract($_"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Overwrites internal authentication variables like `$is_admin`",
        remediation: "Access keys explicitly from superglobals.",
    },

    // --- Ruby (5 rules) ---
    PolyglotRule {
        id: "KOR-RB-001", langs: &["ruby"], title: "Ruby Marshal.load / YAML.load unsafe deserialization",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["marshal.load(", "yaml.load("], must_also_contain: &[], exclude_patterns: &["safe_load"],
        proof_witness: "Universal Ruby ERB/Gem::StubSpecification gadget executes OS commands",
        remediation: "Use `JSON.parse` or `YAML.safe_load`.",
    },
    PolyglotRule {
        id: "KOR-RB-002", langs: &["ruby"], title: "Ruby ERB / instance_eval code injection",
        cwe: "CWE-94", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["instance_eval(", "class_eval(", "erb.new("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Evaluates arbitrary Ruby code inside template or object context",
        remediation: "Never pass untrusted strings to `eval` or `ERB.new`.",
    },
    PolyglotRule {
        id: "KOR-RB-003", langs: &["ruby"], title: "Ruby Kernel.open pipe command injection",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["kernel.open(", "open(\"|"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Input starting with `|id` causes `Kernel.open` to spawn a shell!",
        remediation: "Use `File.open` or `URI.open` instead of `Kernel.open`.",
    },
    PolyglotRule {
        id: "KOR-RB-004", langs: &["ruby"], title: "Ruby Rails raw() / html_safe XSS",
        cwe: "CWE-79", severity: Severity::High, os: ALL_OS,
        any_patterns: &[".html_safe", "raw("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Marks untrusted HTML as safe, bypassing Rails ERB escaping",
        remediation: "Use Rails `sanitize()` instead of `.html_safe`.",
    },
    PolyglotRule {
        id: "KOR-RB-005", langs: &["ruby"], title: "Ruby ActiveRecord .where string interpolation SQLi",
        cwe: "CWE-89", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &[".where(\"", ".find_by_sql("], must_also_contain: &["#{"], exclude_patterns: &[],
        proof_witness: "`#{{...}}` interpolates unescaped input directly into SQL WHERE clause",
        remediation: "Use `.where('col = ?', val)` hash/placeholder syntax.",
    },

    // --- Swift / Objective-C / macOS / iOS (6 rules) ---
    PolyglotRule {
        id: "KOR-SWIFT-001", langs: &["swift", "objc"], title: "Swift/ObjC NSAllowsArbitraryLoads disables ATS TLS",
        cwe: "CWE-319", severity: Severity::High, os: MAC_ONLY,
        any_patterns: &["nsallowsarbitraryloads", "allowsarbitraryloads"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Disables App Transport Security HTTPS requirement on macOS/iOS",
        remediation: "Remove `NSAllowsArbitraryLoads` and use HTTPS endpoints.",
    },
    PolyglotRule {
        id: "KOR-SWIFT-002", langs: &["swift", "objc"], title: "Swift/ObjC unkeyed NSKeyedUnarchiver deserialization",
        cwe: "CWE-502", severity: Severity::High, os: MAC_ONLY,
        any_patterns: &["nskeyedunarchiver.unarchiveobject(", "unarchiveobject(with:"], must_also_contain: &[], exclude_patterns: &["requiringsecurecoding"],
        proof_witness: "Legacy unarchiver bypasses `NSSecureCoding` class verification",
        remediation: "Use `NSKeyedUnarchiver.unarchivedObject(ofClass:from:)` with `NSSecureCoding`.",
    },
    PolyglotRule {
        id: "KOR-SWIFT-003", langs: &["swift", "objc"], title: "Swift Process/NSTask invoking /bin/sh -c",
        cwe: "CWE-78", severity: Severity::High, os: MAC_ONLY,
        any_patterns: &["/bin/sh", "/bin/zsh", "nstask"], must_also_contain: &["-c"], exclude_patterns: &[],
        proof_witness: "Passes dynamic command string to macOS shell interpreter",
        remediation: "Set `process.executableURL` directly and pass `process.arguments` array.",
    },
    PolyglotRule {
        id: "KOR-SWIFT-004", langs: &["swift", "objc"], title: "macOS/iOS UserDefaults storing sensitive token/password",
        cwe: "CWE-312", severity: Severity::High, os: MAC_ONLY,
        any_patterns: &["userdefaults.standard.set("], must_also_contain: &["token"], exclude_patterns: &[],
        proof_witness: "UserDefaults writes plaintext `.plist` under `~/Library/Preferences/`",
        remediation: "Store credentials in macOS/iOS Keychain (`SecItemAdd`) with hardware protection.",
    },
    PolyglotRule {
        id: "KOR-SWIFT-005", langs: &["swift"], title: "Swift UIWebView / JavaScriptCore untrusted eval",
        cwe: "CWE-79", severity: Severity::High, os: MAC_ONLY,
        any_patterns: &["evaluatejavascript(", "jsContext.evaluateScript("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Injected content inside evaluateJavaScript runs in WebView privilege origin",
        remediation: "JSON-encode parameters and restrict WKNavigationDelegate origins.",
    },
    PolyglotRule {
        id: "KOR-OBJC-001", langs: &["objc"], title: "Objective-C NSLog/printf format string leak",
        cwe: "CWE-134", severity: Severity::Medium, os: MAC_ONLY,
        any_patterns: &["nslog(", "stringwithformat:"], must_also_contain: &["password"], exclude_patterns: &[],
        proof_witness: "Writes sensitive secrets into macOS Unified Log / Console.app",
        remediation: "Redact secrets (`%{private}@`) before logging.",
    },

    // --- Kotlin / Android & Dart / Flutter (6 rules) ---
    PolyglotRule {
        id: "KOR-KT-001", langs: &["kotlin", "java"], title: "Android WebView JavaScript + FileAccess enabled",
        cwe: "CWE-749", severity: Severity::High, os: ALL_OS,
        any_patterns: &["javascriptenabled = true", "setjavascriptenabled(true)", "setallowfileaccess(true)"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Allows untrusted web content in WebView to read local app files via file://",
        remediation: "Disable `allowFileAccess` and `allowUniversalAccessFromFileURLs`.",
    },
    PolyglotRule {
        id: "KOR-KT-002", langs: &["kotlin", "java"], title: "Android MODE_WORLD_READABLE / MODE_WORLD_WRITEABLE",
        cwe: "CWE-732", severity: Severity::High, os: LNX_ONLY,
        any_patterns: &["mode_world_readable", "mode_world_writeable"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Exposes private app files to any other app installed on Android/Linux",
        remediation: "Use `Context.MODE_PRIVATE` and `EncryptedFile`.",
    },
    PolyglotRule {
        id: "KOR-KT-003", langs: &["kotlin"], title: "Kotlin Runtime.exec or ProcessBuilder shell injection",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["runtime.getruntime().exec("], must_also_contain: &["$"], exclude_patterns: &[],
        proof_witness: "Kotlin string template `$var` enters command execution",
        remediation: "Pass explicit `List<String>` to `ProcessBuilder` without shell wrapper.",
    },
    PolyglotRule {
        id: "KOR-DART-001", langs: &["dart"], title: "Dart/Flutter HttpClient badCertificateCallback bypassed",
        cwe: "CWE-295", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["badcertificatecallback"], must_also_contain: &["true"], exclude_patterns: &[],
        proof_witness: "Returning `true` disables TLS certificate pinning and validation",
        remediation: "Remove permissive `badCertificateCallback` and verify expected cert SHA-256.",
    },
    PolyglotRule {
        id: "KOR-DART-002", langs: &["dart"], title: "Dart Process.run with runInShell: true",
        cwe: "CWE-78", severity: Severity::High, os: ALL_OS,
        any_patterns: &["runinshell: true"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`runInShell: true` invokes `/bin/sh` or `cmd.exe` on arguments",
        remediation: "Keep `runInShell: false` and pass fixed executable + argument list.",
    },
    PolyglotRule {
        id: "KOR-DART-003", langs: &["dart"], title: "Dart SharedPreferences plaintext secret storage",
        cwe: "CWE-312", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["sharedpreferences", "prefs.setstring("], must_also_contain: &["token"], exclude_patterns: &[],
        proof_witness: "SharedPreferences stores plaintext XML/plist on device",
        remediation: "Use `flutter_secure_storage` (Keychain/Keystore backed).",
    },

    // --- Elixir, Erlang, Haskell, OCaml, Lua, Perl, R, Julia (10 rules) ---
    PolyglotRule {
        id: "KOR-EX-001", langs: &["elixir"], title: "Elixir Code.eval_string / String.to_atom DoS/RCE",
        cwe: "CWE-94", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["code.eval_string(", "string.to_atom("], must_also_contain: &[], exclude_patterns: &["to_existing_atom"],
        proof_witness: "`Code.eval_string` runs arbitrary BEAM code; `to_atom` exhausts BEAM atom table",
        remediation: "Use `String.to_existing_atom` and avoid `Code.eval_string`.",
    },
    PolyglotRule {
        id: "KOR-ERL-001", langs: &["erlang"], title: "Erlang binary_to_term without [safe] or os:cmd()",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["binary_to_term(", "os:cmd("], must_also_contain: &[], exclude_patterns: &["[safe]"],
        proof_witness: "`binary_to_term` creates arbitrary atoms/funs; `os:cmd` runs shell commands",
        remediation: "Pass `[safe]` to `binary_to_term/2` and avoid `os:cmd`.",
    },
    PolyglotRule {
        id: "KOR-HS-001", langs: &["haskell"], title: "Haskell unsafePerformIO / System.Process.shell",
        cwe: "CWE-78", severity: Severity::High, os: ALL_OS,
        any_patterns: &["unsafeperformio", "callcommand ", "readcreateshellprocess"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`callCommand` runs through `/bin/sh`; `unsafePerformIO` breaks purity guarantees",
        remediation: "Use `proc` with explicit arg list instead of `shell` / `callCommand`.",
    },
    PolyglotRule {
        id: "KOR-ML-001", langs: &["ocaml"], title: "OCaml Marshal.from_string / Sys.command injection",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["marshal.from_string", "marshal.from_channel", "sys.command"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "OCaml `Marshal` is type-unsafe (segfault/RCE); `Sys.command` invokes shell",
        remediation: "Use typed Yojson/Bin_prot codecs and `Unix.create_process`.",
    },
    PolyglotRule {
        id: "KOR-LUA-001", langs: &["lua"], title: "Lua loadstring() / load() / os.execute() injection",
        cwe: "CWE-94", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["loadstring(", "os.execute(", "io.popen("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Executes arbitrary Lua bytecode/strings or OS shell commands",
        remediation: "Disable `os`/`io` globals in sandboxed Lua env and avoid `loadstring`.",
    },
    PolyglotRule {
        id: "KOR-PL-001", langs: &["perl"], title: "Perl two-arg open() / eval string / backticks",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["open(", "eval \"", "eval $"], must_also_contain: &["|"], exclude_patterns: &[],
        proof_witness: "Two-arg `open(FH, $file)` with `|cmd` spawns shell command",
        remediation: "Use 3-argument `open(my $fh, '<', $path)`.",
    },
    PolyglotRule {
        id: "KOR-R-001", langs: &["r"], title: "R eval(parse(text=)) / system() injection",
        cwe: "CWE-94", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["eval(parse(", "system(", "system2("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Arbitrary R expression evaluation or shell invocation",
        remediation: "Avoid `eval(parse(...))` on user inputs.",
    },
    PolyglotRule {
        id: "KOR-JL-001", langs: &["julia"], title: "Julia Meta.parse / eval / backtick Cmd interpolation",
        cwe: "CWE-94", severity: Severity::High, os: ALL_OS,
        any_patterns: &["meta.parse(", "eval(meta.parse", "run(`sh"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Evaluates dynamic Julia AST or spawns shell",
        remediation: "Pass explicit `Cmd` arrays without `sh -c` and avoid `eval(Meta.parse(...))`.",
    },
    PolyglotRule {
        id: "KOR-SQL-001", langs: &["sql"], title: "SQL dangerous xp_cmdshell / COPY FROM PROGRAM / GRANT ALL",
        cwe: "CWE-250", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["xp_cmdshell", "from program", "grant all privileges", "identified by '"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Executes OS commands from database engine or grants unrestricted DB privileges",
        remediation: "Disable `xp_cmdshell`, avoid `COPY ... PROGRAM`, and apply least-privilege grants.",
    },
    PolyglotRule {
        id: "KOR-SQL-002", langs: &["sql"], title: "SQL dynamic EXEC(@sql) / EXECUTE IMMEDIATE injection",
        cwe: "CWE-89", severity: Severity::High, os: ALL_OS,
        any_patterns: &["execute immediate ", "exec(@", "sp_executesql"], must_also_contain: &["+"], exclude_patterns: &[],
        proof_witness: "Dynamic SQL concatenation inside stored procedure enables SQLi",
        remediation: "Use parameterized `sp_executesql` with `@param` bindings.",
    },

    // --- Solidity / Web3 Smart Contracts (5 rules) ---
    PolyglotRule {
        id: "KOR-SOL-001", langs: &["solidity"], title: "Solidity tx.origin authentication phishing loophole",
        cwe: "CWE-287", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["tx.origin"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Malicious contract tricks owner into calling it, hijacking `tx.origin == owner`",
        remediation: "Always use `msg.sender` instead of `tx.origin` for authorization.",
    },
    PolyglotRule {
        id: "KOR-SOL-002", langs: &["solidity"], title: "Solidity delegatecall to untrusted/mutable target",
        cwe: "CWE-829", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &[".delegatecall("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`delegatecall` executes external contract bytecode in caller's storage context",
        remediation: "Only `delegatecall` immutable, audited library addresses.",
    },
    PolyglotRule {
        id: "KOR-SOL-003", langs: &["solidity"], title: "Solidity low-level .call{value:} reentrancy vector",
        cwe: "CWE-841", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &[".call{value:", ".call.value("], must_also_contain: &[], exclude_patterns: &["nonreentrant"],
        proof_witness: "External ETH transfer forwards gas allowing fallback reentrancy before state update",
        remediation: "Apply Checks-Effects-Interactions pattern and OpenZeppelin `ReentrancyGuard`.",
    },
    PolyglotRule {
        id: "KOR-SOL-004", langs: &["solidity"], title: "Solidity selfdestruct / suicide deprecation & fund lock",
        cwe: "CWE-284", severity: Severity::High, os: ALL_OS,
        any_patterns: &["selfdestruct(", "suicide("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Unprotected selfdestruct destroys contract or breaks EVM invariants post-Cancun",
        remediation: "Remove `selfdestruct` and use pause/withdraw patterns.",
    },
    PolyglotRule {
        id: "KOR-SOL-005", langs: &["solidity"], title: "Solidity block.timestamp / blockhash weak randomness",
        cwe: "CWE-330", severity: Severity::High, os: ALL_OS,
        any_patterns: &["block.timestamp", "blockhash("], must_also_contain: &["%"], exclude_patterns: &[],
        proof_witness: "Validators/miners can bias `block.timestamp` to win modulo lotteries",
        remediation: "Use Chainlink VRF or commit-reveal randomness.",
    },

    // --- Windows PowerShell & Batch (7 rules) ---
    PolyglotRule {
        id: "KOR-PS-001", langs: &["powershell"], title: "PowerShell Invoke-Expression (IEX) remote/arbitrary execution",
        cwe: "CWE-94", severity: Severity::Critical, os: WIN_ONLY,
        any_patterns: &["invoke-expression", "iex(", "iex "], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Windows PowerShell executes arbitrary script string downloaded or passed from input",
        remediation: "Replace `Invoke-Expression` with direct cmdlets and signed scripts.",
    },
    PolyglotRule {
        id: "KOR-PS-002", langs: &["powershell"], title: "PowerShell -ExecutionPolicy Bypass or -EncodedCommand",
        cwe: "CWE-693", severity: Severity::High, os: WIN_ONLY,
        any_patterns: &["-executionpolicy bypass", "-ep bypass", "-encodedcommand", " -enc "], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Bypasses Windows PowerShell signing policy or hides obfuscated payload",
        remediation: "Sign PowerShell scripts (`AllSigned`) and avoid `-EncodedCommand`.",
    },
    PolyglotRule {
        id: "KOR-PS-003", langs: &["powershell"], title: "PowerShell ConvertTo-SecureString -AsPlainText credential leak",
        cwe: "CWE-798", severity: Severity::High, os: WIN_ONLY,
        any_patterns: &["-asplaintext -force", "net.networkcredential("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Plaintext password embedded in `.ps1` script / Windows Event Log 4104",
        remediation: "Use `Get-Credential` / Windows Credential Manager / Managed Identity.",
    },
    PolyglotRule {
        id: "KOR-PS-004", langs: &["powershell"], title: "PowerShell ServerCertificateValidationCallback disabled",
        cwe: "CWE-295", severity: Severity::Critical, os: WIN_ONLY,
        any_patterns: &["servercertificatevalidationcallback = { $true }", "skipcertificatecheck"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Disables TLS verification on Windows .NET HTTP calls",
        remediation: "Remove `-SkipCertificateCheck` and validate certificates.",
    },
    PolyglotRule {
        id: "KOR-BAT-001", langs: &["batch"], title: "Windows Batch unquoted %1/%* expansion command injection",
        cwe: "CWE-78", severity: Severity::High, os: WIN_ONLY,
        any_patterns: &["cmd /c ", "call %", "start /b %"], must_also_contain: &["%"], exclude_patterns: &[],
        proof_witness: "Windows witness `foo & calc.exe` executes second command in Batch",
        remediation: "Quote variables and validate inputs strictly.",
    },
    PolyglotRule {
        id: "KOR-BAT-002", langs: &["batch"], title: "Windows Batch certutil/bitsadmin remote binary download",
        cwe: "CWE-494", severity: Severity::High, os: WIN_ONLY,
        any_patterns: &["certutil -urlcache", "bitsadmin /transfer"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "LOLBin download without cryptographic checksum verification",
        remediation: "Verify Authenticode signatures and SHA-256 hashes of downloaded binaries.",
    },
    PolyglotRule {
        id: "KOR-BAT-003", langs: &["powershell", "batch"], title: "Windows Registry Run key or icacls Everyone:F insecure ACL",
        cwe: "CWE-732", severity: Severity::High, os: WIN_ONLY,
        any_patterns: &["icacls ", "everyone:f", "currentversion\\run"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Grants Full Control to Everyone on Windows NTFS or modifies persistence Run key",
        remediation: "Restrict NTFS ACLs to specific service accounts / Administrators.",
    },

    // --- Bash / Linux / macOS Shell (5 rules) ---
    PolyglotRule {
        id: "KOR-SH-001", langs: &["bash"], title: "Shell unquoted eval $var command injection",
        cwe: "CWE-78", severity: Severity::Critical, os: POSIX_OS,
        any_patterns: &["eval \"$", "eval $"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Witness `$(id)` inside `eval` executes arbitrary shell command",
        remediation: "Use arrays `\"${cmd[@]}\"` instead of `eval`.",
    },
    PolyglotRule {
        id: "KOR-SH-002", langs: &["bash"], title: "Shell sudo NOPASSWD / setuid chmod +s privilege escalation",
        cwe: "CWE-250", severity: Severity::High, os: POSIX_OS,
        any_patterns: &["nopasswd:", "chmod +s", "chmod 4755", "chmod u+s"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Setuid binary or NOPASSWD sudo rule enables local root escalation on Linux/macOS",
        remediation: "Remove setuid bits and scope sudo rules to exact non-interactive commands.",
    },
    PolyglotRule {
        id: "KOR-SH-003", langs: &["bash"], title: "Shell rm -rf /$UNSET_VAR catastrophic path deletion",
        cwe: "CWE-20", severity: Severity::High, os: POSIX_OS,
        any_patterns: &["rm -rf $", "rm -rf \"/$"], must_also_contain: &[], exclude_patterns: &["${", ":?"],
        proof_witness: "If variable is empty, `rm -rf /$DIR/` expands to `rm -rf /`",
        remediation: "Use `set -euo pipefail` and `${VAR:?error}` parameter guards.",
    },
    PolyglotRule {
        id: "KOR-SH-004", langs: &["bash"], title: "macOS Gatekeeper quarantine attribute removal",
        cwe: "CWE-494", severity: Severity::High, os: MAC_ONLY,
        any_patterns: &["xattr -d com.apple.quarantine", "xattr -cr "], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Strips Apple Gatekeeper notarization checks on downloaded macOS binaries",
        remediation: "Sign and notarize binaries with `codesign` / `notarytool` instead.",
    },
    PolyglotRule {
        id: "KOR-SH-005", langs: &["bash"], title: "Linux /etc/ld.so.preload or ptrace_scope weakening",
        cwe: "CWE-426", severity: Severity::Critical, os: LNX_ONLY,
        any_patterns: &["ld.so.preload", "ptrace_scope=0", "kernel.yama.ptrace_scope"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Allows cross-process memory injection and global shared library hooking on Linux",
        remediation: "Keep `ptrace_scope >= 1` and protect `/etc/ld.so.preload`.",
    },

    // --- Terraform / Cloud IaC (6 rules) ---
    PolyglotRule {
        id: "KOR-TF-001", langs: &["terraform"], title: "Terraform security group open to 0.0.0.0/0",
        cwe: "CWE-284", severity: Severity::High, os: ALL_OS,
        any_patterns: &["\"0.0.0.0/0\""], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Exposes ingress port (SSH/RDP/DB) to the entire public Internet",
        remediation: "Restrict `cidr_blocks` to VPN/bastion CIDRs.",
    },
    PolyglotRule {
        id: "KOR-TF-002", langs: &["terraform"], title: "Terraform public S3 bucket ACL (public-read / public-read-write)",
        cwe: "CWE-732", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["\"public-read\"", "\"public-read-write\""], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Exposes S3 objects publicly across the internet",
        remediation: "Set `acl = \"private\"` and enable `aws_s3_bucket_public_access_block`.",
    },
    PolyglotRule {
        id: "KOR-TF-003", langs: &["terraform"], title: "Terraform storage/DB encryption disabled",
        cwe: "CWE-311", severity: Severity::High, os: ALL_OS,
        any_patterns: &["encrypted = false", "storage_encrypted = false", "publicly_accessible = true"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Database/EBS volume is unencrypted at rest or publicly reachable",
        remediation: "Set `encrypted = true` and `publicly_accessible = false`.",
    },
    PolyglotRule {
        id: "KOR-TF-004", langs: &["terraform"], title: "Terraform IAM wildcard Action:* Resource:*",
        cwe: "CWE-250", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["\"*\""], must_also_contain: &["action"], exclude_patterns: &[],
        proof_witness: "Grants full cloud admin permissions enabling account takeover",
        remediation: "Scope IAM actions and resource ARNs to least privilege.",
    },
    PolyglotRule {
        id: "KOR-TF-005", langs: &["terraform"], title: "Terraform IMDSv1 allowed (http_tokens = optional)",
        cwe: "CWE-918", severity: Severity::High, os: ALL_OS,
        any_patterns: &["http_tokens = \"optional\""], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Allows single-GET SSRF to steal EC2 IAM credentials from 169.254.169.254",
        remediation: "Set `http_tokens = \"required\"` (IMDSv2).",
    },
    PolyglotRule {
        id: "KOR-TF-006", langs: &["terraform"], title: "Terraform CloudTrail/VPC flow logging disabled",
        cwe: "CWE-778", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["enable_logging = false", "logging_enabled = false"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Attackers operate without audit logs",
        remediation: "Enable audit logging across cloud resources.",
    },

    // --- Dockerfile & Kubernetes / CI YAML (8 rules) ---
    PolyglotRule {
        id: "KOR-DOC-001", langs: &["docker"], title: "Dockerfile runs as root (missing USER or explicit USER root)",
        cwe: "CWE-250", severity: Severity::Medium, os: LNX_ONLY,
        any_patterns: &["user root", "user 0"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Container processes run as UID 0, increasing kernel/escape blast radius",
        remediation: "Switch to a non-root user (`USER 10001:10001`).",
    },
    PolyglotRule {
        id: "KOR-DOC-002", langs: &["docker"], title: "Dockerfile ADD from remote URL without checksum",
        cwe: "CWE-494", severity: Severity::High, os: ALL_OS,
        any_patterns: &["add http://", "add https://"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Unverified remote download injected directly into image layer",
        remediation: "Use `curl` + `sha256sum -c` in a single `RUN` layer.",
    },
    PolyglotRule {
        id: "KOR-DOC-003", langs: &["docker"], title: "Dockerfile ENV/ARG embeds secret or password",
        cwe: "CWE-798", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["env api_key=", "env secret=", "env password=", "arg password="], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Docker `ENV`/`ARG` persists in `docker history` image metadata",
        remediation: "Use Docker BuildKit secrets (`--mount=type=secret`) or runtime env injection.",
    },
    PolyglotRule {
        id: "KOR-K8S-001", langs: &["yaml_k8s"], title: "Kubernetes privileged container / allowPrivilegeEscalation",
        cwe: "CWE-250", severity: Severity::Critical, os: LNX_ONLY,
        any_patterns: &["privileged: true", "allowprivilegeescalation: true"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Privileged pod has full access to host Linux devices and `/dev`",
        remediation: "Set `privileged: false`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`.",
    },
    PolyglotRule {
        id: "KOR-K8S-002", langs: &["yaml_k8s"], title: "Kubernetes hostNetwork / hostPID / hostIPC enabled",
        cwe: "CWE-250", severity: Severity::High, os: LNX_ONLY,
        any_patterns: &["hostnetwork: true", "hostpid: true", "hostipc: true"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Pod shares host Linux network/process namespace and can sniff traffic or attach to host processes",
        remediation: "Disable `hostNetwork`, `hostPID`, and `hostIPC`.",
    },
    PolyglotRule {
        id: "KOR-K8S-003", langs: &["yaml_k8s"], title: "Kubernetes dangerous Linux capabilities (SYS_ADMIN / NET_ADMIN)",
        cwe: "CWE-250", severity: Severity::Critical, os: LNX_ONLY,
        any_patterns: &["sys_admin", "cap_sys_admin", "sys_ptrace"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`CAP_SYS_ADMIN` enables trivial cgroup/mount container escapes on Linux",
        remediation: "Set `capabilities: { drop: [\"ALL\"] }`.",
    },
    PolyglotRule {
        id: "KOR-K8S-004", langs: &["yaml_k8s"], title: "GitHub Actions pull_request_target script injection risk",
        cwe: "CWE-94", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["github.event.issue.title", "github.event.pull_request.title", "github.event.comment.body"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "PR title `\"; curl ... #` executes inside CI runner `run:` step",
        remediation: "Bind untrusted context to an `env:` variable instead of `${{ ... }}` inside `run:`.",
    },
    PolyglotRule {
        id: "KOR-K8S-005", langs: &["yaml_k8s"], title: "GitHub Actions unpinned third-party action tag",
        cwe: "CWE-829", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["uses: "], must_also_contain: &["@main"], exclude_patterns: &[],
        proof_witness: "Mutable `@main` tag allows upstream compromise to inject CI backdoors",
        remediation: "Pin actions to an immutable 40-char commit SHA.",
    },

    // --- Korus Language Best Practices & Config (6 rules) ---
    PolyglotRule {
        id: "KOR-LANG-002", langs: &["korus"], title: "Korus agent missing `allows { max_turns }` guardrail",
        cwe: "CWE-400", severity: Severity::Low, os: ALL_OS,
        any_patterns: &["agent "], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Verify agent defines explicit `allows { max_turns, max_tokens }` budget",
        remediation: "Add `allows { max_turns: 4, max_tokens: 2048 }` inside agent block.",
    },
    PolyglotRule {
        id: "KOR-LANG-003", langs: &["korus"], title: "Korus Fs.Disk pointing to root `/` or `/etc`",
        cwe: "CWE-22", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["fs.disk(\"/\")", "fs.disk(\"/etc\")", "fs.disk(\"c:\\\\\")"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Exposes OS system root inside Fs.Disk sandbox",
        remediation: "Scope `Fs.Disk` strictly to a dedicated project/artifact subdirectory.",
    },
    PolyglotRule {
        id: "KOR-CFG-001", langs: &["config"], title: "Config embeds connection string with plaintext password",
        cwe: "CWE-798", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["postgres://", "mysql://", "mongodb://", "redis://:"], must_also_contain: &["@"], exclude_patterns: &["example", "localhost", "${"],
        proof_witness: "Database URI with embedded credentials committed to repository",
        remediation: "Inject DSN from secret manager / environment variable at runtime.",
    },
    PolyglotRule {
        id: "KOR-CFG-002", langs: &["config"], title: "npm/package.json lifecycle preinstall/postinstall script risk",
        cwe: "CWE-829", severity: Severity::Low, os: ALL_OS,
        any_patterns: &["\"preinstall\":", "\"postinstall\":"], must_also_contain: &["curl"], exclude_patterns: &[],
        proof_witness: "Install hook fetches unverified remote script on developer/CI machines",
        remediation: "Remove network calls from package lifecycle scripts.",
    },
    PolyglotRule {
        id: "KOR-CFG-003", langs: &["config"], title: "CORS / firewall allowAll / allow_origin * in config",
        cwe: "CWE-942", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["\"allowedorigins\": [\"*\"]", "allow_origins = [\"*\"]"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Permits arbitrary web origins to query backend endpoints",
        remediation: "Specify explicit origin domains.",
    },
    PolyglotRule {
        id: "KOR-CFG-004", langs: &["config"], title: "TLS minimum version set below TLS 1.2 (SSLv3/TLS1.0/TLS1.1)",
        cwe: "CWE-326", severity: Severity::High, os: ALL_OS,
        any_patterns: &["tlsv1.0", "tlsv1.1", "sslv3"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Deprecated TLS versions vulnerable to BEAST/POODLE downgrade attacks",
        remediation: "Enforce TLS 1.2+ (prefer TLS 1.3).",
    },

    // --- Additional Backend, Mainframe, Enterprise & API Languages (38 rules) ---
    PolyglotRule {
        id: "KOR-SCALA-001", langs: &["scala"], title: "Scala sys.process shell command execution",
        cwe: "CWE-78", severity: Severity::High, os: ALL_OS,
        any_patterns: &["sys.process.", "stringtolike", ".!"], must_also_contain: &["process"], exclude_patterns: &[],
        proof_witness: "Executes external OS commands via Scala `scala.sys.process`",
        remediation: "Use `Seq(bin, arg1, arg2).!` without shell interpolation.",
    },
    PolyglotRule {
        id: "KOR-GROOVY-001", langs: &["groovy"], title: "Groovy GroovyShell.evaluate() / Eval.me() RCE",
        cwe: "CWE-94", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["groovyshell(", "eval.me(", "eval.x("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Compiles and runs arbitrary JVM Groovy code dynamically",
        remediation: "Disable Groovy runtime evaluation on untrusted inputs and use static dispatch.",
    },
    PolyglotRule {
        id: "KOR-GROOVY-002", langs: &["groovy"], title: "Groovy String.execute() / ProcessBuilder shell injection",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &[".execute()", "sh \"", "bat \""], must_also_contain: &["$"], exclude_patterns: &[],
        proof_witness: "Groovy GString `$var` interpolates into `/bin/sh` or Jenkins `bat` step",
        remediation: "Pass `[bin, arg].execute()` array or bind secrets via Jenkins `withCredentials`.",
    },
    PolyglotRule {
        id: "KOR-CLJ-001", langs: &["clojure"], title: "Clojure unsafe clojure.core/read-string deserialization RCE",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["(read-string ", "clojure.core/read-string"], must_also_contain: &[], exclude_patterns: &["edn/read-string"],
        proof_witness: "`#=(eval ...)` reader macro executes arbitrary JVM code when `*read-eval*` is true",
        remediation: "Always use `clojure.edn/read-string` for parsing data.",
    },
    PolyglotRule {
        id: "KOR-CLJ-002", langs: &["clojure"], title: "Clojure clojure.java.shell/sh OS command injection",
        cwe: "CWE-78", severity: Severity::High, os: ALL_OS,
        any_patterns: &["(sh ", "clojure.java.shell/sh"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Invokes external OS binaries with dynamic arguments",
        remediation: "Strictly allowlist commands and arguments passed to `clojure.java.shell/sh`.",
    },
    PolyglotRule {
        id: "KOR-FS-001", langs: &["fsharp"], title: "F# BinaryFormatter or Process.Start command injection",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["binaryformatter(", "process.start("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Executes .NET deserialization gadgets or OS processes via F#",
        remediation: "Use `System.Text.Json` and `ProcessStartInfo` with `UseShellExecute = false`.",
    },
    PolyglotRule {
        id: "KOR-FS-002", langs: &["fsharp"], title: "F# interpolated/concatenated SQL query",
        cwe: "CWE-89", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["sqlcommand(", "commandtext <-"], must_also_contain: &["+"], exclude_patterns: &[],
        proof_witness: "String concatenation breaks SQL statement parameterization",
        remediation: "Bind query parameters with `Parameters.AddWithValue`.",
    },
    PolyglotRule {
        id: "KOR-VB-001", langs: &["vbnet"], title: "VB.NET Shell() / Process.Start() command execution",
        cwe: "CWE-78", severity: Severity::Critical, os: WIN_ONLY,
        any_patterns: &["microsoft.visualbasic.interaction.shell(", "shell(", "process.start("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "VB.NET `Shell()` launches `cmd.exe` on Windows hosts",
        remediation: "Use `ProcessStartInfo` with `UseShellExecute = false` and strict `ArgumentList`.",
    },
    PolyglotRule {
        id: "KOR-VB-002", langs: &["vbnet"], title: "VB.NET BinaryFormatter deserialization RCE",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["binaryformatter", "soapformatter"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Unsafe .NET formatter instantiates arbitrary gadget types",
        remediation: "Migrate to `System.Text.Json`.",
    },
    PolyglotRule {
        id: "KOR-CR-001", langs: &["crystal"], title: "Crystal Process.run(shell: true) / system() command injection",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["shell: true", "system("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Passes command strings to `/bin/sh -c`",
        remediation: "Use `Process.run(cmd, args: [...], shell: false)`.",
    },
    PolyglotRule {
        id: "KOR-CR-002", langs: &["crystal"], title: "Crystal DB query string interpolation SQLi",
        cwe: "CWE-89", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &[".query(", ".exec("], must_also_contain: &["#{"], exclude_patterns: &[],
        proof_witness: "Interpolating `#{var}` into Crystal `DB` SQL query bypasses bound parameters",
        remediation: "Pass positional placeholders `db.query(\"SELECT ... WHERE id = $1\", id)`.",
    },
    PolyglotRule {
        id: "KOR-GLEAM-001", langs: &["gleam"], title: "Gleam @external Erlang/JS unsafe FFI call",
        cwe: "CWE-829", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["@external(erlang, \"os\"", "@external(javascript, \"node:child_process\""], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Escapes Gleam type safety into untyped BEAM `os` or Node `child_process` FFI",
        remediation: "Audit `@external` FFI bindings and pass explicit sanitized argument arrays.",
    },
    PolyglotRule {
        id: "KOR-V-001", langs: &["vlang"], title: "V (Vlang) os.execute() / os.system() shell injection",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["os.execute(", "os.system("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "V `os.execute` runs the command string through `/bin/sh` or `cmd.exe`",
        remediation: "Use `os.new_process(bin)` with `set_args([...])`.",
    },
    PolyglotRule {
        id: "KOR-V-002", langs: &["vlang"], title: "V (Vlang) unsafe block raw C memory boundary",
        cwe: "CWE-119", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["unsafe {", "c.strcpy("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Bypasses V memory safety & bounds checks",
        remediation: "Isolate `unsafe` blocks and check pointer lengths explicitly.",
    },
    PolyglotRule {
        id: "KOR-D-001", langs: &["dlang"], title: "D (Dlang) executeShell() command injection",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["executeshell(", "pipeshell("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`std.process.executeShell` invokes system shell interpreter",
        remediation: "Replace with `std.process.execute([bin, arg])`.",
    },
    PolyglotRule {
        id: "KOR-D-002", langs: &["dlang"], title: "D (Dlang) @system / @trusted unchecked memory cast",
        cwe: "CWE-119", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["@system", "cast(void*"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Disables `@safe` bounds and lifetime checks in D",
        remediation: "Mark application handlers `@safe`.",
    },
    PolyglotRule {
        id: "KOR-HACK-001", langs: &["hack"], title: "Hack (HHVM) unserialize / shell_exec RCE",
        cwe: "CWE-502", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["unserialize(", "shell_exec(", "exec("], must_also_contain: &[], exclude_patterns: &["json_decode"],
        proof_witness: "Unserializing untrusted payloads or running `shell_exec` executes arbitrary code on HHVM",
        remediation: "Use `json_decode_with_error` and typed Hack shapes.",
    },
    PolyglotRule {
        id: "KOR-HACK-002", langs: &["hack"], title: "Hack eval() or dynamic include vulnerability",
        cwe: "CWE-94", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["eval($", "include $"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Dynamic code execution or file inclusion from Hack request state",
        remediation: "Remove `eval` and use Hack autoloading / static classes.",
    },
    PolyglotRule {
        id: "KOR-MOJO-001", langs: &["mojo"], title: "Mojo Python.evaluate() / UnsafePointer raw memory boundary",
        cwe: "CWE-94", severity: Severity::High, os: ALL_OS,
        any_patterns: &["python.evaluate(", "unsafepointer["], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Executes embedded dynamic Python code or raw unbounds-checked memory access",
        remediation: "Avoid `Python.evaluate` on user strings and bound-check pointer offsets.",
    },
    PolyglotRule {
        id: "KOR-CFML-001", langs: &["cfml"], title: "ColdFusion <cfexecute> OS command injection",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["<cfexecute", "cfexecute("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "`<cfexecute>` spawns native Windows/Linux executables from server requests",
        remediation: "Avoid `<cfexecute>` in web handlers or lock arguments to an enum allowlist.",
    },
    PolyglotRule {
        id: "KOR-CFML-002", langs: &["cfml"], title: "ColdFusion <cfquery> unparameterized SQLi",
        cwe: "CWE-89", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["<cfquery"], must_also_contain: &["#"], exclude_patterns: &["<cfqueryparam"],
        proof_witness: "Interpolating `#var#` inside `<cfquery>` without `<cfqueryparam>` leaks/modifies DB rows",
        remediation: "Wrap all dynamic values in `<cfqueryparam cfsqltype=\"...\">`.",
    },
    PolyglotRule {
        id: "KOR-CFML-003", langs: &["cfml"], title: "ColdFusion evaluate() dynamic expression RCE",
        cwe: "CWE-94", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["evaluate("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "CFML `evaluate()` executes arbitrary ColdFusion expressions",
        remediation: "Use struct bracket lookup `scope[key]` instead of `evaluate()`.",
    },
    PolyglotRule {
        id: "KOR-COBOL-001", langs: &["cobol"], title: "COBOL dynamic EXEC SQL PREPARE injection",
        cwe: "CWE-89", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["exec sql prepare", "exec sql execute immediate"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Concatenated COBOL string prepared into mainframe DB2 SQL enables SQLi",
        remediation: "Use static host-variable `EXEC SQL SELECT ... WHERE COL = :WS-KEY END-EXEC`.",
    },
    PolyglotRule {
        id: "KOR-COBOL-002", langs: &["cobol"], title: "COBOL CALL 'SYSTEM' OS command execution",
        cwe: "CWE-78", severity: Severity::High, os: ALL_OS,
        any_patterns: &["call 'system'", "call \"system\""], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Transfers control from COBOL runtime to host OS command shell",
        remediation: "Replace `CALL 'SYSTEM'` with audited OS API calls or fixed JCL steps.",
    },
    PolyglotRule {
        id: "KOR-ADA-001", langs: &["ada"], title: "Ada Unchecked_Conversion / GNAT.OS_Lib.Spawn boundary",
        cwe: "CWE-704", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["ada.unchecked_conversion", "gnat.os_lib.spawn"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Bypasses Ada strong type invariants or spawns external host processes",
        remediation: "Constrain subtypes explicitly and validate spawned executable paths.",
    },
    PolyglotRule {
        id: "KOR-FORT-001", langs: &["fortran"], title: "Fortran EXECUTE_COMMAND_LINE / SYSTEM shell execution",
        cwe: "CWE-78", severity: Severity::High, os: ALL_OS,
        any_patterns: &["execute_command_line(", "call system("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Passes command string to OS shell from scientific/HPC Fortran binary",
        remediation: "Validate inputs strictly and avoid dynamic shell invocation.",
    },
    PolyglotRule {
        id: "KOR-PAS-001", langs: &["pascal"], title: "Pascal/Delphi ShellExecute / WinExec OS command injection",
        cwe: "CWE-78", severity: Severity::Critical, os: WIN_ONLY,
        any_patterns: &["shellexecute(", "winexec(", "runcommand("], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Executes external binary or Windows shell verb handler",
        remediation: "Validate executable paths and avoid passing untrusted arguments to `ShellExecute`.",
    },
    PolyglotRule {
        id: "KOR-PAS-002", langs: &["pascal"], title: "Pascal/Delphi dynamic SQL.Add concatenation SQLi",
        cwe: "CWE-89", severity: Severity::High, os: ALL_OS,
        any_patterns: &["sql.add(", "sql.text :="], must_also_contain: &["+"], exclude_patterns: &[],
        proof_witness: "String concatenation in Delphi `TFDQuery`/`TSQLQuery` enables SQL injection",
        remediation: "Use `Params.ParamByName('id').AsString` bound parameters.",
    },
    PolyglotRule {
        id: "KOR-APEX-001", langs: &["apex"], title: "Salesforce Apex Database.query() SOQL injection",
        cwe: "CWE-89", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["database.query("], must_also_contain: &["+"], exclude_patterns: &["escapeSingleQuotes"],
        proof_witness: "Concatenated Apex string allows SOQL injection bypassing record filters",
        remediation: "Use inline SOQL bind variables `:var` or `String.escapeSingleQuotes()`.",
    },
    PolyglotRule {
        id: "KOR-APEX-002", langs: &["apex"], title: "Salesforce Apex class declared `without sharing`",
        cwe: "CWE-284", severity: Severity::High, os: ALL_OS,
        any_patterns: &["without sharing"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Bypasses Salesforce Org-Wide Defaults and record-level sharing rules",
        remediation: "Use `with sharing` (or `inherited sharing`) and enforce `Security.stripInaccessible`.",
    },
    PolyglotRule {
        id: "KOR-ABAP-001", langs: &["abap"], title: "SAP ABAP CALL 'SYSTEM' OS command injection",
        cwe: "CWE-78", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["call 'system'", "sxpg_command_execute"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Executes OS commands on SAP application server kernel",
        remediation: "Remove `CALL 'SYSTEM'` and validate external commands via SM49 / authority objects.",
    },
    PolyglotRule {
        id: "KOR-ABAP-002", langs: &["abap"], title: "SAP ABAP dynamic Open SQL / EXEC SQL injection",
        cwe: "CWE-89", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["exec sql.", "where (lv_"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Unvalidated dynamic `WHERE (lv_...)` clause allows ABAP Open SQL injection",
        remediation: "Use static Open SQL queries or `cl_abap_dyn_prg=>escape_quotes`.",
    },
    PolyglotRule {
        id: "KOR-GQL-001", langs: &["graphql"], title: "GraphQL mutation or sensitive type missing @auth directive",
        cwe: "CWE-306", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["type mutation"], must_also_contain: &[], exclude_patterns: &["@auth"],
        proof_witness: "Verify every GraphQL Mutation enforces authentication/depth/rate directives",
        remediation: "Annotate mutations with `@auth` and enforce query depth + complexity limits.",
    },
    PolyglotRule {
        id: "KOR-PROTO-001", langs: &["protobuf"], title: "Protobuf RPC message exposes plaintext credential field",
        cwe: "CWE-312", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["string password", "string secret", "string api_key"], must_also_contain: &[], exclude_patterns: &["debug_redact = true"],
        proof_witness: "gRPC logs/traces serialize protobuf password fields unless redacted",
        remediation: "Annotate secret fields with `[debug_redact = true]` or pass short-lived tokens over mTLS.",
    },
    PolyglotRule {
        id: "KOR-PRISMA-001", langs: &["prisma"], title: "Prisma schema hardcodes database URL with embedded password",
        cwe: "CWE-798", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["url = \"postgres://", "url = \"mysql://", "url = \"mongodb://"], must_also_contain: &["@"], exclude_patterns: &["env("],
        proof_witness: "Plaintext database credentials stored directly in `schema.prisma`",
        remediation: "Set `url = env(\"DATABASE_URL\")`.",
    },
    PolyglotRule {
        id: "KOR-BICEP-001", langs: &["bicep"], title: "Azure Bicep public network / public blob access enabled",
        cwe: "CWE-284", severity: Severity::High, os: ALL_OS,
        any_patterns: &["allowblobpublicaccess: true", "publicnetworkaccess: 'enabled'"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Exposes Azure Storage/DB/KeyVault endpoint to the public internet",
        remediation: "Set `allowBlobPublicAccess: false` and `publicNetworkAccess: 'Disabled'`.",
    },
    PolyglotRule {
        id: "KOR-BICEP-002", langs: &["bicep"], title: "Azure Bicep HTTP allowed or weak TLS (< TLS 1.2)",
        cwe: "CWE-326", severity: Severity::High, os: ALL_OS,
        any_patterns: &["supportshttpstrafficonly: false", "mintlsversion: 'tls1_0'", "mintlsversion: 'tls1_1'"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Permits plaintext HTTP or legacy TLS 1.0/1.1 transport on Azure resources",
        remediation: "Set `supportsHttpsTrafficOnly: true` and `minimumTlsVersion: 'TLS1_2'`.",
    },
    PolyglotRule {
        id: "KOR-NGINX-001", langs: &["nginx"], title: "Nginx autoindex on / deprecated SSL/TLS protocol",
        cwe: "CWE-200", severity: Severity::High, os: POSIX_OS,
        any_patterns: &["autoindex on;", "ssl_protocols sslv3", "tlsv1 ", "tlsv1.1"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Exposes full web directory listings or allows BEAST/POODLE TLS downgrade",
        remediation: "Keep `autoindex off;` and `ssl_protocols TLSv1.2 TLSv1.3;`.",
    },
    PolyglotRule {
        id: "KOR-NGINX-002", langs: &["nginx"], title: "Nginx add_header Access-Control-Allow-Origin * wildcard",
        cwe: "CWE-942", severity: Severity::Medium, os: POSIX_OS,
        any_patterns: &["access-control-allow-origin \"*\"", "access-control-allow-origin '*'"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Allows any malicious website origin to read backend HTTP responses",
        remediation: "Restrict CORS origin to exact trusted domains.",
    },

    // --- Frontend DOM, Web3 (Vyper/Move), Policy (Rego), Nix, Lisp, Elm (15 rules) ---
    PolyglotRule {
        id: "KOR-HTML-001", langs: &["html"], title: "HTML plaintext <script src=\"http://\"> MiTM script load",
        cwe: "CWE-494", severity: Severity::High, os: ALL_OS,
        any_patterns: &["<script src=\"http://", "<script src='http://"], must_also_contain: &[], exclude_patterns: &["localhost", "127.0.0.1"],
        proof_witness: "Network attacker swaps unencrypted JavaScript asset over HTTP",
        remediation: "Use `https://` with Subresource Integrity (`integrity=\"sha384-...\"`).",
    },
    PolyglotRule {
        id: "KOR-HTML-002", langs: &["html"], title: "HTML inline event handler or target=_blank without rel=noopener",
        cwe: "CWE-79", severity: Severity::Medium, os: ALL_OS,
        any_patterns: &["onerror=", "onload=", "target=\"_blank\""], must_also_contain: &[], exclude_patterns: &["noopener"],
        proof_witness: "Inline handlers bypass strict CSP; `target=_blank` exposes `window.opener`",
        remediation: "Use external CSP-compliant listeners and `rel=\"noopener noreferrer\"`.",
    },
    PolyglotRule {
        id: "KOR-VUE-001", langs: &["vue"], title: "Vue.js v-html raw DOM XSS sink",
        cwe: "CWE-79", severity: Severity::High, os: ALL_OS,
        any_patterns: &["v-html="], must_also_contain: &[], exclude_patterns: &["dompurify", "sanitize"],
        proof_witness: "`<img src=x onerror=alert(1)>` executes JavaScript via `v-html`",
        remediation: "Use `{{ text }}` interpolation or sanitize with DOMPurify first.",
    },
    PolyglotRule {
        id: "KOR-SVELTE-001", langs: &["svelte"], title: "Svelte {@html ...} unescaped DOM XSS sink",
        cwe: "CWE-79", severity: Severity::High, os: ALL_OS,
        any_patterns: &["{@html "], must_also_contain: &[], exclude_patterns: &["dompurify", "sanitize"],
        proof_witness: "Injected script markup inside `{@html}` executes in browser origin",
        remediation: "Use `{text}` safe binding or sanitize HTML prior to rendering.",
    },
    PolyglotRule {
        id: "KOR-ASTRO-001", langs: &["astro"], title: "Astro set:html unescaped DOM XSS sink",
        cwe: "CWE-79", severity: Severity::High, os: ALL_OS,
        any_patterns: &["set:html={"], must_also_contain: &[], exclude_patterns: &["sanitize"],
        proof_witness: "`set:html` renders unescaped HTML directly into Astro SSR output",
        remediation: "Sanitize HTML content before passing to `set:html`.",
    },
    PolyglotRule {
        id: "KOR-VYPER-001", langs: &["vyper"], title: "Vyper raw_call() without @nonreentrant lock",
        cwe: "CWE-841", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["raw_call("], must_also_contain: &[], exclude_patterns: &["nonreentrant"],
        proof_witness: "External call in Vyper permits reentrancy drain if state updates follow call",
        remediation: "Guard external ETH/contract calls with `@nonreentrant`.",
    },
    PolyglotRule {
        id: "KOR-VYPER-002", langs: &["vyper"], title: "Vyper tx.origin authorization loophole",
        cwe: "CWE-287", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["tx.origin"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Phishable intermediate contract hijacks `tx.origin`",
        remediation: "Authenticate callers with `msg.sender`.",
    },
    PolyglotRule {
        id: "KOR-MOVE-001", langs: &["move"], title: "Move public entry function unchecked signer / mutable borrow",
        cwe: "CWE-284", severity: Severity::High, os: ALL_OS,
        any_patterns: &["public entry fun"], must_also_contain: &["borrow_global_mut"], exclude_patterns: &["assert!("],
        proof_witness: "Mutable global resource write in entry function lacks explicit `assert!` invariant check",
        remediation: "Validate `signer::address_of` and capability objects with `assert!`.",
    },
    PolyglotRule {
        id: "KOR-REGO-001", langs: &["rego"], title: "OPA Rego `default allow = true` fail-open authorization",
        cwe: "CWE-284", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["default allow = true", "default allow := true", "default permit = true"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Fail-open OPA policy permits requests whenever rules fail to match",
        remediation: "Always set `default allow := false` (fail-closed).",
    },
    PolyglotRule {
        id: "KOR-REGO-002", langs: &["rego"], title: "OPA Rego insecure http.send HTTP endpoint or skip TLS verify",
        cwe: "CWE-295", severity: Severity::High, os: ALL_OS,
        any_patterns: &["tls_insecure_skip_verify", "http.send({\"method\""], must_also_contain: &["true"], exclude_patterns: &[],
        proof_witness: "Disables TLS certificate validation inside policy evaluation",
        remediation: "Enforce valid HTTPS CA verification in `http.send`.",
    },
    PolyglotRule {
        id: "KOR-NIX-001", langs: &["nix"], title: "Nix builtins.fetchTarball / fetchurl missing sha256 pin",
        cwe: "CWE-494", severity: Severity::High, os: POSIX_OS,
        any_patterns: &["builtins.fetchtarball", "builtins.fetchurl"], must_also_contain: &["http"], exclude_patterns: &["sha256"],
        proof_witness: "Unpinned tarball fetch is non-deterministic and vulnerable to upstream tampering",
        remediation: "Pin `sha256` or use `flake.lock` hashes.",
    },
    PolyglotRule {
        id: "KOR-LISP-001", langs: &["lisp"], title: "Lisp/Scheme/Racket (eval ...) or untrusted (read ...) RCE",
        cwe: "CWE-94", severity: Severity::Critical, os: ALL_OS,
        any_patterns: &["(eval ", "(uiop:run-program", "(system "], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Evaluates arbitrary S-expression code or executes OS shell command",
        remediation: "Set `*read-eval*` to `nil` when reading data and avoid `(eval ...)` on inputs.",
    },
    PolyglotRule {
        id: "KOR-ELM-001", langs: &["elm"], title: "ReScript/Elm unsafe %raw JS / dangerouslySetInnerHTML FFI bypass",
        cwe: "CWE-79", severity: Severity::High, os: ALL_OS,
        any_patterns: &["%raw(", "dangerouslysetinnerhtml", "debug.todo"], must_also_contain: &[], exclude_patterns: &[],
        proof_witness: "Escapes Elm/ReScript type guarantees into raw unescaped browser JS",
        remediation: "Use pure typed VirtualDom nodes and remove `Debug.todo` before release.",
    },
];

pub fn evaluate_polyglot_rules(
    lang_id: &str,
    file_str: &str,
    line_no: usize,
    raw: &str,
    lower: &str,
    target_os: &[TargetOs],
    out: &mut Vec<SecurityProof>,
) {
    // Avoid self-flagging rule table definitions or example comments
    if file_str.ends_with("rules.rs") || file_str.ends_with("languages.rs") {
        return;
    }
    for rule in POLYGLOT_RULES {
        if !rule.langs.contains(&"*") && !rule.langs.contains(&lang_id) {
            continue;
        }
        let aos: Vec<TargetOs> = rule
            .os
            .iter()
            .copied()
            .filter(|o| target_os.contains(o))
            .collect();
        if aos.is_empty() {
            continue;
        }
        // Special-case KOR-LANG-002 only if the single line doesn't mean we already checked `allows`;
        // keep KOR-LANG-002 informational only when `agent` has no `allows` on multi-line? Skip noisy line check for KOR-LANG-002 on valid files!
        if rule.id == "KOR-LANG-002" {
            continue;
        }
        let matched_any = rule.any_patterns.iter().any(|p| lower.contains(p));
        if !matched_any {
            continue;
        }
        let matched_all = rule.must_also_contain.iter().all(|p| lower.contains(p));
        if !matched_all {
            continue;
        }
        let excluded = rule.exclude_patterns.iter().any(|p| lower.contains(p));
        if excluded {
            continue;
        }
        out.push(SecurityProof {
            rule_id: rule.id.to_string(),
            title: rule.title.to_string(),
            cwe: rule.cwe.to_string(),
            severity: rule.severity,
            affected_os: aos,
            file: file_str.to_string(),
            line: line_no,
            snippet: raw.trim().to_string(),
            proof_witness: rule.proof_witness.to_string(),
            remediation: rule.remediation.to_string(),
        });
    }
}
