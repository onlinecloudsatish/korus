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
- Added Polyglot Universe Scanner supporting 68 languages (`SUPPORTED_LANGUAGES`: all systems, backend, enterprise JVM/.NET, BEAM, mainframe COBOL/ABAP, Apex, CFML, HTML/Vue/Svelte/Astro frontend XSS, Solidity/Vyper/Move Web3, OPA Rego, Nix, Lisp, Elm, APIs GraphQL/Protobuf/Prisma, and Cloud IaC Terraform/Bicep/Docker/K8s/Nginx) with 170 cross-OS CWE loophole rules (`POLYGLOT_RULES`).
- Added RFC 2104/4231 `Crypto`, RFC 4648 `Base64`, HS256 `Token` (rejecting `alg=none`), authenticated `Vault`, SSRF `Egress` firewall, `Schema`, `RateLimit`, `Lock`, `Budget`, `Diff`, `Json`, `Polyglot`, `Matrix`, `Guard`, `Canary`, `Quorum`, `Sanitize`, `Entropy`, `Lease`, `Quarantine` (dispatch-enforced containment), and `RedTeam`, plus `korus fmt`, `korus doc`, `korus bench`, and `korus doctor`.
- Added 500-feature coverage tracker & bounded `while` loop verifier (`korus features --target 500`, `korus languages`), verifying 330 implemented features with 170 open roadmap slots and guaranteed termination.
