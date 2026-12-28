# Changelog

## [0.1.0] - 2026-12-28
- Initialized Korus (`.kor`) language repository from scratch.
- Created language specification, architecture blueprint, roadmap, and tracking harness.
- Implemented `korus-lexer`, `korus-ast`, `korus-parser`, `korus-sema`, `korus-bytecode`, `korus-runtime`, and `korus-cli`.
- Added multi-agent orchestration (`spawn`, `ask`, `tell`, `parallel`, `race`, `retry`, `protocol`), capability/effect checking (`needs` / `provide`), refinement types (`where`), and JSON causal trace export (`--trace`).
- Added end-to-end Rust + `.kor` test suites and example workflows.
- Added `korus-security` cross-OS loophole scanner (`korus audit --os linux,macos,windows --proof`) and `Security.audit` capability.
- Added compile-time + runtime `Secret<T>` and `Tainted<T>` zero-leak information-flow analysis (`Secret.wrap`, `Secret.redact`, `Security.taint`, `Security.sanitize_path`, `Security.sanitize_url`).
- Hardened `Llm.Http` (stdin `--config -` header passing + SSRF blocklist), `Fs.Disk` (symlink + Windows reserved device + UNC blocking), and VM execution limits (`max_steps`, `max_call_depth`, `max_agents`, `max_trace_events`).
- Added 24 original inventions: FIPS 180-4 pure-Rust SHA-256 hash-chained trace ledger (`Trace.verify_chain`, `Trace.root_hash`, `korus trace-view`), `consensus(k)` quorum voting, `require`/`ensure` contracts, `fuzz` property tests with seed shrinking (`Tape`, `korus fuzz`), `Protocol` FSM enforcement & DFS cycle check, `max_tokens` metering, `Memory` checkpoint/rollback, `Blackboard` topic bus, `Trust` scoring, `Circuit` breakers, `Snapshot.capture`/`diff`, `Policy.lock`/`verify`, `Security.attest`/`scrub_pii`/`guard_prompt`, `Fs.SimOs`/`korus simulate`, incremental `korus check --cache`, and Shannon entropy / supply-chain / weak-crypto / TOCTOU rules with SARIF 2.1.0 & Markdown proof exports.
- Added Polyglot Universe Scanner supporting 36 languages (`SUPPORTED_LANGUAGES`: Korus, Rust, Python, JS/TS, Java, C#, C/C++, Go, PHP, Ruby, Swift, Kotlin, Dart, Scala, Elixir, Erlang, Haskell, OCaml, Lua, Perl, R, Julia, SQL, Bash, PowerShell, Batch, Solidity, Zig, Nim, Obj-C, Terraform/HCL, Dockerfile, YAML/K8s, Config) with 88 cross-OS loophole rules (`POLYGLOT_RULES`).
- Added RFC 2104/4231 `Crypto.hmac_sha256`, `Crypto.constant_time_eq`, `RateLimit`, `Lock`, `Budget`, `Diff.text`, `Json`, `Polyglot`, and `Matrix.run_loop_check` modules.
- Added 500-feature coverage tracker & bounded `while` loop verifier (`korus features --target 500`, `korus languages`), verifying 227 implemented features with 273 open roadmap slots and guaranteed termination.
