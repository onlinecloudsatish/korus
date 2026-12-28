# Korus Architecture

```
Source (.kor)
   │
   ▼
[korus-lexer]      Tokens + exact line/col spans
   │
   ▼
[korus-ast]        Typed/untyped AST definitions
   │
   ▼
[korus-parser]     Recursive descent + Pratt expression parser
   │
   ▼
[korus-sema]       Name resolution, type inference, refinement checks,
   │               capability/effect checking (needs/provide), protocol validation
   ▼
[korus-bytecode]   Compiler lowering + register/stack VM bytecode + disassembler
   │
   ▼
[korus-runtime]    Bytecode VM + Multi-Agent Actor Scheduler + Effect Providers
   │               (Llm.Scripted, Llm.RuleBased, Llm.Http, Fs.Memory, Fs.Disk, Clock, Trace)
   ▼
[korus-cli]        check / run / test / disasm / repl / new / stats
```
