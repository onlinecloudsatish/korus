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

## Milestone 6: Polyglot Security, Future Cyber Defenses & `N + 1` Continuous Feature Matrix (512 Implemented + Slot #513 Open)
- [x] 80-language polyglot detector, 290 CWE rules, multi-line taint `dataflow.rs` (`KOR-DF-001..006`), and `KOR-FUT-001..006`
- [x] Always-open `N + 1` feature verification & discovery loop (`korus features` -> `512 + 1` open search frontier slot `KOR-NEXT-513`, `korus features --target 500` -> `512/500`)
- [x] Native C99 AOT Compiler (`korus compile`), JSON-RPC 2.0 IDE LSP (`korus lsp`), XMSS-WOTS PQ-Signed Packages (`korus pkg`), KCP Wire Server (`korus kcp-serve`), Cross-OS Kernel Sandbox (`korus sandbox`), `fmt` / `doc` / `bench` / `doctor` / `pq-audit` / `eval` / `--otel`
- [x] 60+ Pure-Rust Security, PQC & Agentic AI Modules (`Kcp`, `ToT`, `Vector`, `AgentMemory`, `HumanGate`, `Mcp`, `A2A`, `Skill`, `Rag`, `Eval`, `Metrics`, `Matrix.next_frontier`, `PqMerkle` XMSS-WOTS, `PqKem` Ring-LWE, `PqSig`, `Aead`, `ZkProof`, `Totp`, `Dlp`, `Stego`, `Dag`, `Escrow`, `Slashing`, `Firewall`, `Syscall`, `Sbom`, `Drift`, `Watermark`, `Defense`, `Nonce`, `Anomaly`, `Vault`, `Token`, `Egress`, `Quarantine`, `Canary`, `Quorum`, `Guard`, etc.)
