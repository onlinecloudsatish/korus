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

## Milestone 6: Polyglot Security, Future Cyber Defenses & 500-Feature Matrix (342 / 500 Covered)
- [x] 68-language polyglot detector & 170 CWE-tagged cross-OS loophole rules + `KOR-FUT-001..006` (Quantum HNDL, Trojan Source, MCP poisoning, timing leaks, slopsquatting, prototype pollution)
- [x] Bounded 500-iteration feature verification loop (`korus features --target 500`) & `korus fmt` / `doc` / `bench` / `doctor`
- [x] Post-Quantum `PqSig` (WOTS-SHA256) + `HKDF`, `Defense` (MCP rug-pull pin), `Nonce`, `Anomaly`, `Crypto`, `Base64`, `Token`, `Vault`, `Egress`, `Schema`, `Guard`, `Canary`, `Quorum`, `Sanitize`, `Entropy`, `Lease`, `Quarantine`, `RedTeam`
- [ ] Expand from 342 implemented features to 500 across native LLVM/C codegen, LSP, package manager, OS kernel sandboxing (seccomp/Landlock), and deep AST dataflow graphs (158 slots open)
