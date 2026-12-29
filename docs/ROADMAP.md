# Korus Roadmap & Scale Tracker

## Milestone 0: Bootstrap & Tracking
- [x] Git repository initialized from commit 0
- [x] Cargo multi-crate workspace + spec + architecture docs
- [x] Live line/crate/test tracker script (`scripts/track.sh`)

## Milestone 1: Front-End (Lexer, AST, Parser)
- [x] Span-tracked lexer with string interpolation
- [x] Full AST for functions, structs, enums, protocols, agents, workflows, tests
- [x] Recoverable recursive-descent + Pratt parser

## Milestone 2: Static Semantics & Verification
- [x] Scope & type checker (`Int`, `Float`, `Bool`, `Str`, `List`, `Map`, `Agent<T>`)
- [x] Refinement type bounds (`type X = Int where ...`)
- [x] Algebraic capability/effect checker (`needs` / `provide`)
- [x] Protocol & budget guardrail validation

## Milestone 3: Bytecode Compiler & VM
- [x] Stack-based bytecode instruction set & constant pool
- [x] Compiler lowering for expressions, closures/functions, match, loops, effects
- [x] Disassembler (`korus disasm`)

## Milestone 4: Agent Runtime & Effect Providers
- [x] Multi-agent actor registry & cooperative parallel/race scheduler
- [x] Deterministic `Llm.Scripted`, `Llm.Echo`, `Fs.Memory`, `Clock.Fixed`
- [x] Causal Trace Ledger (`--trace`)
- [x] Live HTTP LLM bridge provider (`Llm.Http`)

## Milestone 5: CLI, REPL, Examples & End-to-End Suite
- [x] `korus new`, `check`, `run`, `test`, `disasm`, `repl`, `stats`
- [x] End-to-end orchestration examples & automated test suite
- [ ] Scale path toward 100k -> 1M+ LOC (stdlib, package registry, native LLVM/C backend, LSP, property fuzzer)

## Milestone 6: Polyglot Security, Future Cyber Defenses & `N + 1` Continuous Feature Matrix (539 Implemented + Slot #540 Open)
- [x] 80-language polyglot detector, 290 CWE rules, intra- & cross-file taint `dataflow.rs` (`KOR-DF-001..006`, `KOR-DF-CROSS-001`), multi-branch CFG analyzer `cfg.rs` (`KOR-CFG-001..002`), OWASP MCP Top-10 auditor `mcp_audit.rs` (`KOR-MCP-001..005`), and `KOR-FUT-001..006`
- [x] Always-open `N + 1` feature verification & discovery loop (`korus features` -> `539 + 1` open search frontier slot `KOR-NEXT-540`, `korus features --target 500` -> `539/500`)
- [x] Expanded Native C99 + Standalone Executable Compiler (`korus compile`), Relational/Square + Symbolic Interval Solver (`Verify.prove`, `Verify.interval_safe`), JSON-RPC 2.0 IDE LSP (`korus lsp`), XMSS-WOTS PQ-Signed Packages (`korus pkg`), Bidirectional AEAD FIPS 203+204 WAL stdio/TCP KCP Server (`korus kcp-serve --listen --state-dir`), `korus mcp-audit`, Cross-OS Kernel Sandbox (`korus sandbox`), Pure-Rust `std::net::TcpStream` `Llm.Local`, `fmt` / `doc` / `bench` / `doctor` / `pq-audit` / `eval` / `--otel`
- [x] Standards-Grade PQC & Durable Agentic Runtime (`MlDsa65` NIST FIPS 204 w/ context separation + ACVP Table 1 KeyGen/Sign_internal KATs, `MlKem768` NIST FIPS 203 w/ §7.2/§7.3 validation, branchless FO & HPKE-PQ A.2 KAT parity, `SHA3-256`/`SHA3-512`/`SHAKE` NIST FIPS 202, `ChaCha20-Poly1305` RFC 8439 `Aead`, `PqMerkle` XMSS-WOTS, `Receipt` signed model call receipts, `WalLog` crash-safe `fsync` disk persistence for `Vector`/`AgentMemory`/`HumanGate`, `Kcp.tcp_call`, `ToT`, `Mcp`, `A2A`, `Skill`, `Rag`, `Eval`, `Metrics`, `Matrix.next_frontier`)
- [x] Enterprise Agentic Governance & Pre-Cognitive AI Suite (`Ann` IVF-ANN vector RAG + `korus enterprise index`, `Boost` GBDT, `Neural` BPE + Int8 Transformer + `train_lm` + `KORNLM1!` + 8-wide kernel + Pretrained Nano-LM, `Shadow` speculative Shadow-FS pre-commit gate, `Prophecy` 30/90/365d cascade simulator + FIPS 204 cert, `Attest` TPM/vTPM FIPS 204 quotes, `Cluster` Multi-Process PQ-Encrypted Raft `raft-peer`, `Billing` Live HTTP/1.1 Server `billing-serve` + HMAC webhook + CRL, and `Enterprise` offline ML-DSA-65 licensing CLI `korus enterprise`)
