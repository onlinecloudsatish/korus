# Korus (`.kor`) — Pure-Rust Agent Language & 80-Language Security Platform

**Korus** is a pure-Rust (`std`-only, zero external crate dependencies) programming language and security verification platform built from scratch for **multi-agent orchestration**, **zero-leak secret protection**, **cross-OS loophole proofing (Linux, macOS, Windows)** across **80 languages**, and **Post-Quantum cryptography verification**.

---

## Simple Installation

### Prerequisites
Only the standard Rust toolchain (`rustc` & `cargo` 1.75+) is required — Korus has **zero external Cargo dependencies**.
- Install Rust if you don't have it yet: <https://rustup.rs>

### Install from Source (Linux / macOS / Windows)

```bash
# 1. Clone the repository
git clone https://github.com/onlinecloudsatish/korus.git
cd korus

# 2. Build and install the `korus` CLI into your PATH (~/.cargo/bin)
cargo install --path crates/korus-cli --locked

# 3. Verify the installation and run self-diagnostics
korus doctor
```

Or install directly via Cargo once published:

```bash
cargo install --git https://github.com/onlinecloudsatish/korus.git korus-cli --locked
```

> Make sure `~/.cargo/bin` (on Linux/macOS) or `%USERPROFILE%\.cargo\bin` (on Windows) is on your `PATH`.

---

## Quick Start

```bash
# Create a new Korus agent project
korus new my-agent
cd my-agent
korus check src/main.kor
korus test src/main.kor

# Run an example multi-agent swarm with SHA-256 causal trace & OpenTelemetry OTLP span export
korus run examples/code_review_swarm.kor --trace /tmp/trace.json --otel /tmp/otel.json
korus trace-view /tmp/trace.json

# Evaluate workflows and report Key Success Metrics (success rate, latency, escalation, tool accuracy)
korus eval examples/

# Compile a .kor workflow (C99 native binary or standalone PQC/agentic executable bundle)
korus compile examples/inventions_showcase.kor --out ./korus_app

# Audit any project across Linux, macOS, and Windows (80 languages, 290 CWE rules + CFG + Dataflow)
korus audit . --os all --strict

# Audit codebase for Post-Quantum cryptography readiness (RSA/ECDSA/MD5 -> FIPS 203 ML-KEM / FIPS 204 ML-DSA)
korus pq-audit . --strict

# Audit MCP configs & servers against OWASP MCP Top-10 (tool poisoning, shadowing, RCE, cleartext)
korus mcp-audit . --strict

# Generate Linux seccomp, macOS Seatbelt & Windows AppContainer sandbox profiles
korus sandbox examples/inventions_showcase.kor

# Lock & verify dependencies with stateful XMSS-WOTS Post-Quantum signatures
korus pkg init .
korus pkg lock .
korus pkg verify .

# Run KCP/2.0+fips203+fips204 ML-KEM-768 + ML-DSA-65 + XMSS zero-trust capability server (stdio or TCP + WAL)
korus kcp-serve --issuer-seed my-issuer --kem-seed my-kem --listen 127.0.0.1:9443 --state-dir ./kcp-state

# Run the permanent N+1 continuous feature discovery loop (or fixed capacity) & list 80 languages
korus features
korus features --target 500
korus languages
```

---

## Core Capabilities

1. **First-Class Multi-Agent Syntax (`agent`, `workflow`, `protocol`, `spawn`, `ask`, `tell`, `parallel`, `race`, `consensus`, `retry`)**
   Enforces turn/token budgets (`max_turns`, `max_tokens`), capability effects (`needs` / `provide`), refinement types (`where`), protocol FSM transitions, and SMT-free symbolic interval & overflow proofs (`Verify.prove`, `Verify.interval_safe`) at compile time and runtime.
2. **Complete Durable Agentic AI Harness (`ToT`, `Vector`, `AgentMemory`, `HumanGate`, `Mcp`, `A2A`, `Skill`, `Rag`, `Eval`, `Metrics`, `Llm.Local`, `Receipt`)**
   * **Architectures & Search:** Tree of Thoughts (`ToT` branch/prune/best_path), Plan-and-Execute (`Dag`), ReAct, Reflexion, Supervisor, Hierarchical, Swarm/Handoffs, and Group Chat (`Blackboard`).
   * **Crash-Safe Fsync WAL Persistence (`WalLog` & `bind_wal`):** 4-tier `AgentMemory`, 64-dim `Vector` store, `HumanGate` checkpoints, and `korus kcp-serve --state-dir` persist across OS restarts via SHA-256 checksummed `fsync` Write-Ahead Logs.
   * **Pure-Rust `Llm.Local` Loopback Inference & PQ Receipts:** Zero-subprocess `std::net::TcpStream` HTTP/1.1 client for local Ollama/vLLM endpoints alongside hardened TLS 1.2 `Llm.Http`, plus **FIPS 204 `Receipt.issue`/`verify`** cryptographic receipts per model call.
   * **Native Protocols & Skills (Beyond MCP):** Security-pinned JSON-RPC 2.0 `Mcp` envelopes + `korus mcp-audit` (OWASP MCP Top-10 scanner), **Next-Gen `Kcp` (`kcp/2.0+fips203+fips204`)** over stdio or TCP (`--listen` / `Kcp.tcp_call`) with ML-DSA-65 attested handshakes, ML-KEM-768 key encapsulation + bidirectional ChaCha20-Poly1305 AEAD (`CALL_ENC`/`RESP_ENC`), XMSS-signed scoped capability tokens, replay/budget limits, confused-deputy intent checks, toxic tool-output quarantine, Byzantine quorum, `A2A` AgentCard/tasks, and lazy `Skill` loading.
   * **Agentic RAG & LLMOps:** `Rag` query routing + Corrective RAG fallback, `Eval` faithfulness/rubric scoring, `Metrics` KPIs (task success rate, latency/tokens, escalation rate, tool accuracy), `korus eval`, and OpenTelemetry `--otel` span export.
3. **Compile-Time Zero-Leak Information Flow, Relational Difference Solver & Interval Verification (`Secret<T>`, `Tainted<T>`, `Verify.prove`)**
   Prevents secrets from reaching logs, LLM prompts, vectors, receipts, or MCP/A2A/KCP envelopes, blocks unsanitized tainted data from SQL/command/path/URL sinks, proves numeric interval bounds, relational inequalities (`a < b && b < c => a < c`), non-negativity (`x * x >= 0`), and division-by-zero safety statically.
4. **80-Language Polyglot Cross-OS Loophole, CFG, Cross-File Taint & MCP Scanner (`korus audit`, `korus mcp-audit`)**
   Scans 80 languages (Rust, Python, JS/TS, Go, Java, C/C++, C#, PHP, Ruby, Swift, Kotlin, COBOL, ABAP, Apex, Solidity, Vyper, Cairo, Rego, Terraform, Docker, Kubernetes, PowerShell, Bash, etc.) with 290 CWE rules, intra-file & whole-program cross-file taint dataflow (`KOR-DF-001..006`, `KOR-DF-CROSS-001`), multi-branch CFG sanitization-dominance analysis (`KOR-CFG-001..002`), OWASP MCP Top-10 scanning (`KOR-MCP-001..005`), and SARIF 2.1.0 / Markdown / JSON proof exports.
5. **Standards-Grade Post-Quantum Cryptography Suite (`MlDsa65`, `MlKem768`, `PqMerkle`, `Aead`, `Crypto.sha3_256`, `korus pq-audit`)**
   * `MlDsa65` — NIST FIPS 204 **ML-DSA-65** (`Dilithium3`) stateless lattice signatures (`1952`B PK / `4032`B SK / `3309`B sig, NTT $\zeta=1753 \bmod 8380417$, Algorithm 2/3 context separation, verified byte-for-byte against NIST ACVP Table 1 KeyGen + Sign_internal KATs).
   * `MlKem768` — NIST FIPS 203 **ML-KEM-768** (`k=3`, NTT, `1184`B EK / `2400`B DK / `1088`B CT, §7.2/§7.3 key validation, branchless Fujisaki-Okamoto CCA2 implicit rejection, verified byte-for-byte against IETF HPKE-PQ Appendix A.2 vectors).
   * `PqMerkle` — Stateful multi-time 16-leaf XMSS-WOTS-SHA256 Merkle signatures with runtime leaf-reuse blocking.
   * `Aead` — RFC 8439 **ChaCha20-Poly1305** authenticated encryption alongside `Crypto.sha3_256` (NIST FIPS 202), `Crypto.sha256`, HMAC-SHA256, HKDF-SHA256, `Vault`, `ZkProof`, `Totp`, and `korus pq-audit`.

---

## Workspace Architecture

* [`crates/korus-lexer`](crates/korus-lexer) — Span-tracked lexer & string interpolation
* [`crates/korus-ast`](crates/korus-ast) — Full AST definitions
* [`crates/korus-parser`](crates/korus-parser) — Recursive-descent + Pratt parser
* [`crates/korus-sema`](crates/korus-sema) — Type, effect, protocol FSM, taint, refinement, relational difference graph & symbolic interval (`Verify.prove`) verifier
* [`crates/korus-bytecode`](crates/korus-bytecode) — Stack-based VM instruction set & compiler
* [`crates/korus-runtime`](crates/korus-runtime) — Cooperative actor VM, WAL persistence, `Llm.Local`, encrypted bidirectional FIPS 203+204 `Kcp.tcp_call`, `Postman`, `Ann`, `Boost`, `Neural` (pretrained Nano-LM + 8-wide unrolled kernels), `Shadow`, `Prophecy`, `Enterprise`, `Attest`, `Cluster` (`pqc_rpc`), `Billing` (`http_request`), `Receipt`, `Verify`, SHA-256 trace ledger & 59+ security modules
* [`crates/korus-security`](crates/korus-security) — Cross-OS auditor, 80-language registry, 290 CWE rules, intra- & cross-file taint dataflow, multi-branch CFG analyzer, OWASP MCP Top-10 auditor, ACVP/HPKE-verified FIPS 202/203/204 PQC primitives, HTTP/Postman/Bruno/MCP engine, IVF-ANN RAG, GBDT, BPE/Transformer LM training, Shadow-FS, Pre-Cognitive Prophecy, TPM Quote, P2P PQ Raft, HTTP Billing & 541+1 feature matrix
* [`crates/korus-cli`](crates/korus-cli) — `korus` CLI, expanded C99 + standalone binary compiler (`compile`), `postman` client (`send`, `run`, `list`, `import-postman`, `import-bruno`, `mcp`, `ui`), `enterprise` suite (`keygen`, `license-mint`, `license-verify`, `index`, `prophecy`, `shadow-run`, `attest`, `cluster-serve`, `raft-peer`, `raft-rpc`, `billing-checkout`, `billing-serve`), JSON-RPC 2.0 LSP (`lsp`), PQ package manager (`pkg`), FIPS 203+204 stdio/TCP WAL KCP server (`kcp-serve`), `mcp-audit`, `sandbox`, and `pq-audit`

See [`docs/SPEC.md`](docs/SPEC.md), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/ROADMAP.md`](docs/ROADMAP.md), and [`CHANGELOG.md`](CHANGELOG.md) for details.

---

## Applications Built with Korus

Standalone applications built using Korus live in their own repositories:

| Application | Repository | Description |
| :--- | :--- | :--- |
| **KorPost** | [onlinecloudsatish/korpost](https://github.com/onlinecloudsatish/korpost) | Enterprise Post-Quantum API client in Korus + pure-Rust (**648 KB** binary, **1.28 MiB** idle RSS Web UI, batch `run-all` chaining, multipart `-F`, binary `--out`, WebSocket `ws`, FIPS 204 `ML-DSA-65` PQ-JWT & Receipts, OAuth2, mTLS, JWT HS256, HMAC signing, ChaCha20-Poly1305 Vault, Audit Chain, Redacted MCP) |
| **KorBoard** | [onlinecloudsatish/korboard](https://github.com/onlinecloudsatish/korboard) | WOW Slack + `msgboard` alternative in Korus + pure-Rust (**612 KB** Linux / **571 KB** `.exe`, **1.32 MiB** idle RSS 3-pane Web UI + live SSE, reactions, threads, pins, polls, canvas, Kanban, `Ctrl+K`, presence, slash commands, automations, Python/Node SDKs, `desktop/` Electron, FIPS 204 PQC decisions, SHA-256 WAL, MCP) |
| **KorDB** | [onlinecloudsatish/kordb](https://github.com/onlinecloudsatish/kordb) | Production-grade ACID WAL database engine & DBeaver-surpassing universal SQL IDE in Korus + pure-Rust (**752 KB** Linux / **708 KB** `.exe`, zero crates, fsync SHA-256 WAL + `VACUUM`, B-Tree indexes, `BEGIN/COMMIT/ROLLBACK`, `JOIN`/`GROUP BY`/`EXPLAIN`, PostgreSQL v3 + SQLite + CSV connectors, live SVG ER Diagram, FIPS 204 DDL receipts, MCP) |
| **KorWave** | [onlinecloudsatish/korwave](https://github.com/onlinecloudsatish/korwave) | Lossless hi-res audio player & AI DJ in Korus + pure-Rust (**551 KB** Linux / **521 KB** `.exe`, zero crates, 24-bit/192 kHz WAV/FLAC + HTTP `206` range streaming, dynamic Liquid Glass UI, WebAudio 10-band EQ, Slowed+Reverb, `.lrc` animated lyrics, ChaCha20-Poly1305 encrypted session vault, FIPS 204 provenance, MCP) |
| **KorTube** | [onlinecloudsatish/kortube](https://github.com/onlinecloudsatish/kortube) | Full Obsidian + Crimson Liquid Glass YouTube-alternative & Music platform in Korus + pure-Rust + Native Android Multi-ABI APK (**844 KB** Linux / **813 KB** `.exe` / **5.43 MB** APK `v0.3.0` bundling compiled `libkortube.so` for `arm64-v8a`, `armeabi-v7a`, `x86_64`, zero crates, **4,531-line** UI, **unlimited InnerTube scroll continuation & fresh Refresh seed rotation**, Music Hub + Spinning Vinyl Visualizer + Synced LRC Lyrics, Native Android PiP + Background Playback, Offline Video/Audio Downloads, `Ctrl+K` Command Palette, Multi-user isolated WAL DB + Sign-In, Telugu/language + genre personalized recommendations & autocomplete, **6"–6.7" Phones / 24"–75" TVs / Projector 10ft D-Pad & Leanback**, Shorts, Mini-Player, `206` streaming, FIPS 204 `ML-DSA-65` signed comments, MCP) |

---

## Run Full Test Suite

```bash
cargo test --workspace
```
