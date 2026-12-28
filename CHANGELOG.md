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
