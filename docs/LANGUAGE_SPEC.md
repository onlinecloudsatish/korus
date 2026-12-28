# Korus Language Specification (v0.1 Draft)

File extension: `.kor`

## 1. Lexical Structure

- Comments: `// line comment`, `/* block comment */`
- Identifiers: `[A-Za-z_][A-Za-z0-9_]*`
- Literals:
  - Integers: `42`, `1_000`
  - Floats: `3.14`
  - Booleans: `true`, `false`
  - Strings with interpolation: `"hello ${name}"`
- Keywords:
  `fn`, `let`, `mut`, `if`, `else`, `while`, `for`, `in`, `return`, `match`,
  `struct`, `enum`, `type`, `where`, `protocol`, `agent`, `workflow`, `tool`,
  `spawn`, `ask`, `tell`, `parallel`, `race`, `retry`, `provide`, `needs`,
  `allows`, `on`, `test`, `assert`, `import`, `pub`, `true`, `false`, `self`
- Operators & Punctuation:
  `|>`, `->`, `=>`, `<-`, `==`, `!=`, `<=`, `>=`, `&&`, `||`, `+`, `-`, `*`, `/`, `%`,
  `=`, `!`, `?`, `:`, `;`, `,`, `.`, `(`, `)`, `{`, `}`, `[`, `]`

## 2. Type System & Refinements

- Primitives: `Int`, `Float`, `Bool`, `Str`, `Unit`
- Compound types: `List<T>`, `Map<K, V>`, `Option<T>`, `Result<T, E>`, `Agent<A>`, `Task<T>`
- User types:
  - `struct TaskSpec { title: Str, priority: Int }`
  - `enum Verdict { Approved, NeedsWork(Str) }`
  - Refinement types: `type Confidence = Int where self >= 0 && self <= 100`

## 3. Capabilities & Effects (`needs` / `provide`)

Functions and agents declare side effects:
```kor
fn save_report(path: Str, body: Str) -> Bool needs { Fs, Clock } {
    let ts = Clock.now()
    Fs.write(path, "[${ts}] ${body}")
}
```
Callers must either also declare `needs { Fs, Clock }` or bind deterministic/concrete implementations via:
```kor
provide { Fs: Fs.Memory, Clock: Clock.Fixed(1000) } {
    save_report("/out.txt", "ok")
}
```

## 4. Agents, Protocols & Orchestration

```kor
protocol ReviewProtocol {
    Planner -> Coder : Str
    Coder -> Reviewer : Str
}

agent Planner {
    model: "deterministic"
    needs { Llm }
    allows { max_turns: 4 }
    system: "Break tasks into concise implementation steps."
    on ask(goal: Str) -> Str {
        Llm.complete("Planner", goal)
    }
}

workflow orchestrate(goal: Str) -> Str needs { Llm, Trace } {
    let p = spawn Planner
    let plan = ask p <- goal
    plan
}
```
