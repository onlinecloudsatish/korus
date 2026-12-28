# Changelog

## [0.1.0] - 2026-12-28
- Initialized Korus (`.kor`) language repository from scratch.
- Created language specification, architecture blueprint, roadmap, and tracking harness.
- Implemented `korus-lexer`, `korus-ast`, `korus-parser`, `korus-sema`, `korus-bytecode`, `korus-runtime`, and `korus-cli`.
- Added multi-agent orchestration (`spawn`, `ask`, `tell`, `parallel`, `race`, `retry`, `protocol`), capability/effect checking (`needs` / `provide`), refinement types (`where`), and JSON causal trace export (`--trace`).
- Added end-to-end Rust + `.kor` test suites and example workflows.
