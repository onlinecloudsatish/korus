# Korus Roadmap & Scale Tracker

## Milestone 0: Bootstrap & Tracking
- [x] Git repository initialized from commit 0
- [x] Cargo multi-crate workspace + spec + architecture docs
- [x] Live line/crate/test tracker script (`scripts/track.sh`)

## Milestone 1: Front-End (Lexer, AST, Parser)
- [ ] Span-tracked lexer with string interpolation
- [ ] Full AST for functions, structs, enums, protocols, agents, workflows, tests
- [ ] Recoverable recursive-descent + Pratt parser

## Milestone 2: Static Semantics & Verification
- [ ] Scope & type checker (`Int`, `Float`, `Bool`, `Str`, `List`, `Map`, `Agent<T>`)
- [ ] Refinement type bounds (`type X = Int where ...`)
- [ ] Algebraic capability/effect checker (`needs` / `provide`)
- [ ] Protocol & budget guardrail validation

## Milestone 3: Bytecode Compiler & VM
- [ ] Stack-based bytecode instruction set & constant pool
- [ ] Compiler lowering for expressions, closures/functions, match, loops, effects
- [ ] Disassembler (`korus disasm`)

## Milestone 4: Agent Runtime & Effect Providers
- [ ] Multi-agent actor registry & cooperative parallel/race scheduler
- [ ] Deterministic `Llm.Scripted`, `Llm.Echo`, `Fs.Memory`, `Clock.Fixed`
- [ ] Causal Trace Ledger (`--trace`)
- [ ] Live HTTP LLM bridge provider (`Llm.Http`)

## Milestone 5: CLI, REPL, Examples & End-to-End Suite
- [ ] `korus new`, `check`, `run`, `test`, `disasm`, `repl`, `stats`
- [ ] End-to-end orchestration examples & automated test suite
- [ ] Scale path toward 100k -> 1M+ LOC (stdlib, package registry, native LLVM/C backend, LSP, property fuzzer)
