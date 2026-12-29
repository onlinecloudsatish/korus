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

# Run an example multi-agent swarm with SHA-256 causal trace output
korus run examples/code_review_swarm.kor --trace /tmp/trace.json
korus trace-view /tmp/trace.json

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

# Run the 500-capacity feature verification matrix & list all 80 supported languages
korus features --target 500
korus languages
```

---

## Core Capabilities

1. **First-Class Multi-Agent Syntax (`agent`, `workflow`, `protocol`, `spawn`, `ask`, `tell`, `parallel`, `race`, `consensus`, `retry`)**
   Enforces turn/token budgets (`max_turns`, `max_tokens`), capability effects (`needs` / `provide`), refinement types (`where`), and protocol FSM transitions at compile time and runtime.
2. **Compile-Time Zero-Leak Information Flow (`Secret<T>`, `Tainted<T>`)**
   Prevents secrets from reaching logs or LLM prompts and blocks unsanitized tainted data from SQL, OS command, path, and URL sinks.
3. **80-Language Polyglot Cross-OS Loophole Scanner (`korus audit`)**
   Scans 80 languages (Rust, Python, JS/TS, Go, Java, C/C++, C#, PHP, Ruby, Swift, Kotlin, COBOL, ABAP, Apex, Solidity, Vyper, Cairo, Rego, Terraform, Docker, Kubernetes, PowerShell, Bash, etc.) with 290 CWE rules, multi-line taint dataflow (`KOR-DF-001..006`), and SARIF 2.1.0 / Markdown / JSON proof exports.
4. **Post-Quantum Cryptography Suite (`PqMerkle`, `PqKem`, `PqSig`, `korus pq-audit`)**
   * `PqMerkle` — Stateful multi-time 16-leaf XMSS-WOTS-SHA256 Merkle signatures with runtime leaf-reuse blocking.
   * `PqKem` — Pure-Rust Ring-LWE lattice Key Encapsulation Mechanism over $\mathbb{Z}_{3329}[x]/(x^{256}+1)$.
   * `PqSig`, `Crypto` (SHA-256, HMAC-SHA256, HKDF-SHA256, Merkle root), `Aead`, `Vault`, `ZkProof`, `Totp`, and `korus pq-audit`.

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
