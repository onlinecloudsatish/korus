# Korus (`kor`) — Typed Effect & Protocol Language for Agent Orchestration

**Korus** is a brand-new programming language built from scratch for **communicating with AI agents and orchestrating multi-agent workflows** with compile-time safety, explicit capability effects, structured message protocols, and deterministic execution tracing.

## Core Design Pillars

1. **First-Class Agents & Typed Capabilities (`agent`, `needs`, `allows`)**
   Agents declare their model binding, required capabilities (`Llm`, `Fs`, `Clock`, `Net`, `Tool`), and budget/guardrail limits (`max_turns`, `max_tokens`).
2. **Algebraic Effect Injection (`provide { ... }`)**
   Swap real LLM/Filesystem/Clock backends with deterministic scripted/in-memory providers during testing—zero external flakiness.
3. **Structured Orchestration Combinators (`spawn`, `ask`, `tell`, `parallel`, `race`, `retry`, `|>`)**
   Express fan-out/fan-in workflows, typed agent handoffs, pipelines, and resilient retries directly in language syntax.
4. **Refinement Constraints & Causal Trace Ledger**
   Every prompt, agent reply, tool call, handoff, and state transition is recorded in a structured causal trace (`--trace`), verifiable in built-in `test` blocks.
5. **Zero-Dependency Rust Compiler & Bytecode VM**
   Modular multi-crate workspace (`korus-lexer` -> `korus-ast` -> `korus-parser` -> `korus-sema` -> `korus-bytecode` -> `korus-runtime` -> `korus-cli`).

## Quick Start

```bash
cargo run --bin korus -- check examples/hello_agent.kor
cargo run --bin korus -- run examples/code_review_swarm.kor --trace /tmp/trace.json
cargo run --bin korus -- test examples/
./scripts/track.sh
```
