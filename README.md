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

# Compile a .kor workflow ahead-of-time to a native C99 binary
korus compile examples/inventions_showcase.kor --out ./korus_app

# Audit any project across Linux, macOS, and Windows (80 languages, 290 CWE rules)
korus audit . --os all --strict

# Audit codebase for Post-Quantum cryptography readiness (RSA/ECDSA/MD5 -> XMSS/Ring-LWE)
korus pq-audit . --strict

# Generate Linux seccomp, macOS Seatbelt & Windows AppContainer sandbox profiles
korus sandbox examples/inventions_showcase.kor

# Lock & verify dependencies with stateful XMSS-WOTS Post-Quantum signatures
korus pkg init .
korus pkg lock .
korus pkg verify .

# Run KCP/2.0 Ring-LWE + XMSS + Macaroon zero-trust capability wire server
korus kcp-serve --issuer-seed my-issuer --kem-seed my-kem

# Run the permanent N+1 continuous feature discovery loop (or fixed capacity) & list 80 languages
korus features
korus features --target 500
korus languages
```

---

## Core Capabilities

1. **First-Class Multi-Agent Syntax (`agent`, `workflow`, `protocol`, `spawn`, `ask`, `tell`, `parallel`, `race`, `consensus`, `retry`)**
   Enforces turn/token budgets (`max_turns`, `max_tokens`), capability effects (`needs` / `provide`), refinement types (`where`), and protocol FSM transitions at compile time and runtime.
2. **Complete Agentic AI Harness (`ToT`, `Vector`, `AgentMemory`, `HumanGate`, `Mcp`, `A2A`, `Skill`, `Rag`, `Eval`, `Metrics`)**
   * **Architectures & Search:** Tree of Thoughts (`ToT` branch/prune/best_path), Plan-and-Execute (`Dag`), ReAct, Reflexion, Supervisor, Hierarchical, Swarm/Handoffs, and Group Chat (`Blackboard`).
   * **4-Tier Memory & Pure-Rust Vector Store:** Short-Term, Episodic, Semantic, and Procedural memory (`AgentMemory`) + embedded 64-dim trigram/BM25 `Vector` search & reranking.
   * **Human-in-the-Loop (`HumanGate`):** Explicit approval gates plus persisted `interrupt` / `resume` state checkpoints.
   * **Native Protocols & Skills (Beyond MCP):** Security-pinned JSON-RPC 2.0 `Mcp` envelopes, **Next-Gen `Kcp` (Korus Capability Protocol)** with XMSS-signed scoped capability tokens, replay/budget limits, confused-deputy intent checks, toxic tool-output quarantine, Byzantine quorum & Ring-LWE PQ sessions, `A2A` AgentCard/tasks, and lazy `Skill` loading.
   * **Agentic RAG & LLMOps:** `Rag` query routing + Corrective RAG fallback, `Eval` faithfulness/rubric scoring, `Metrics` KPIs (task success rate, latency/tokens, escalation rate, tool accuracy), `korus eval`, and OpenTelemetry `--otel` span export.
3. **Compile-Time Zero-Leak Information Flow (`Secret<T>`, `Tainted<T>`)**
   Prevents secrets from reaching logs, LLM prompts, vectors, or MCP/A2A envelopes and blocks unsanitized tainted data from SQL, OS command, path, and URL sinks.
4. **80-Language Polyglot Cross-OS Loophole Scanner (`korus audit`)**
   Scans 80 languages (Rust, Python, JS/TS, Go, Java, C/C++, C#, PHP, Ruby, Swift, Kotlin, COBOL, ABAP, Apex, Solidity, Vyper, Cairo, Rego, Terraform, Docker, Kubernetes, PowerShell, Bash, etc.) with 290 CWE rules, multi-line taint dataflow (`KOR-DF-001..006`), and SARIF 2.1.0 / Markdown / JSON proof exports.
5. **Standards-Grade Post-Quantum Cryptography Suite (`MlKem768`, `PqMerkle`, `Aead`, `Crypto.sha3_256`, `korus pq-audit`)**
   * `MlKem768` — NIST FIPS 203 ML-KEM-768 (`k=3`, NTT, `1184`B EK / `2400`B DK / `1088`B CT, Fujisaki-Okamoto CCA2 implicit rejection).
   * `PqMerkle` — Stateful multi-time 16-leaf XMSS-WOTS-SHA256 Merkle signatures with runtime leaf-reuse blocking.
   * `Aead` — RFC 8439 **ChaCha20-Poly1305** authenticated encryption alongside `Crypto.sha3_256` (NIST FIPS 202), `Crypto.sha256`, HMAC-SHA256, HKDF-SHA256, `Vault`, `ZkProof`, `Totp`, and `korus pq-audit`.

---

## Workspace Architecture

* [`crates/korus-lexer`](crates/korus-lexer) — Span-tracked lexer & string interpolation
* [`crates/korus-ast`](crates/korus-ast) — Full AST definitions
* [`crates/korus-parser`](crates/korus-parser) — Recursive-descent + Pratt parser
* [`crates/korus-sema`](crates/korus-sema) — Type, effect, protocol FSM, taint & contract verifier
* [`crates/korus-bytecode`](crates/korus-bytecode) — Stack-based VM instruction set & compiler
* [`crates/korus-runtime`](crates/korus-runtime) — Cooperative actor VM, SHA-256 trace ledger, sandboxing & 50+ security modules
* [`crates/korus-security`](crates/korus-security) — Cross-OS auditor, 80-language registry, 290 CWE rules, taint dataflow, PQC primitives & 503-feature verification matrix
* [`crates/korus-cli`](crates/korus-cli) — `korus` CLI, C99 AOT compiler (`compile`), JSON-RPC 2.0 LSP (`lsp`), PQ package manager (`pkg`), sandbox generator (`sandbox`), and `pq-audit`

See [`docs/SPEC.md`](docs/SPEC.md), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/ROADMAP.md`](docs/ROADMAP.md), and [`CHANGELOG.md`](CHANGELOG.md) for details.

## Run Full Test Suite

```bash
cargo test --workspace
```
