use korus_bytecode::{compile_program, CompiledModule};
use korus_parser::Parser;
use korus_runtime::{Value, Vm};
use korus_sema::check_program;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_help();
        process::exit(1);
    }

    let exit_code = match args[1].as_str() {
        "check" => cmd_check(&args[2..]),
        "run" => cmd_run(&args[2..]),
        "test" => cmd_test(&args[2..]),
        "audit" => cmd_audit(&args[2..]),
        "disasm" => cmd_disasm(&args[2..]),
        "new" => cmd_new(&args[2..]),
        "repl" => cmd_repl(),
        "stats" => cmd_stats(&args[2..]),
        "help" | "--help" | "-h" => {
            print_help();
            0
        }
        other => {
            eprintln!("unknown subcommand `{other}`");
            print_help();
            1
        }
    };

    process::exit(exit_code);
}

fn print_help() {
    println!(
        "korus 0.1.0 — Typed Effect & Protocol Language for Agent Orchestration\n\
         \n\
         USAGE:\n\
           korus check <file_or_dir>              Type, capability, and protocol check\n\
           korus run <file.kor> [--fn NAME] [--trace OUT.json]\n\
                                                  Compile and execute workflow/main\n\
           korus test <file_or_dir>               Run all Korus `test` blocks\n\
           korus audit <path> [--os linux,macos,windows|all] [--proof OUT.json] [--strict]\n\
                                                  Scan project for cross-OS loopholes & generate proofs\n\
           korus disasm <file.kor>                Print compiled VM bytecode\n\
           korus new <project_dir>                Scaffold a new Korus project\n\
           korus repl                             Interactive Korus agent shell\n\
           korus stats [dir]                      Count .kor files and lines"
    );
}

fn collect_kor_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if path.is_dir() {
        let mut files = Vec::new();
        visit_dir(path, &mut files)?;
        files.sort();
        return Ok(files);
    }
    Err(format!("path not found: {}", path.display()))
}

fn visit_dir(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        if p.is_dir() {
            visit_dir(&p, out)?;
        } else if p.extension().and_then(|s| s.to_str()) == Some("kor") {
            out.push(p);
        }
    }
    Ok(())
}

fn compile_file(path: &Path) -> Result<CompiledModule, String> {
    let src = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let prog = Parser::from_source(&src).map_err(|e| format!("{}:{e}", path.display()))?;
    check_program(&prog).map_err(|errs| {
        errs.iter()
            .map(|e| format!("{}:{e}", path.display()))
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    compile_program(&prog).map_err(|e| format!("{}:{e}", path.display()))
}

fn cmd_check(args: &[String]) -> i32 {
    let target = args.first().map(Path::new).unwrap_or_else(|| Path::new("."));
    let files = match collect_kor_files(target) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if files.is_empty() {
        eprintln!("no .kor files found in {}", target.display());
        return 1;
    }
    let start = Instant::now();
    let mut failed = false;
    for f in &files {
        match compile_file(f) {
            Ok(module) => {
                println!(
                    "OK   {} (fns={}, agents={}, protocols={}, tests={})",
                    f.display(),
                    module.functions.len(),
                    module.agents.len(),
                    module.protocols.len(),
                    module.tests.len()
                );
            }
            Err(e) => {
                eprintln!("ERR  {e}");
                failed = true;
            }
        }
    }
    println!(
        "Checked {} file(s) in {:.2}ms",
        files.len(),
        start.elapsed().as_secs_f64() * 1000.0
    );
    if failed { 1 } else { 0 }
}

fn cmd_run(args: &[String]) -> i32 {
    let Some(file) = args.first() else {
        eprintln!("usage: korus run <file.kor> [--fn NAME] [--trace OUT.json]");
        return 1;
    };
    let mut entry = "main".to_string();
    let mut trace_out: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--fn" if i + 1 < args.len() => {
                entry = args[i + 1].clone();
                i += 2;
            }
            "--trace" if i + 1 < args.len() => {
                trace_out = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                eprintln!("unknown flag `{other}`");
                return 1;
            }
        }
    }

    let module = match compile_file(Path::new(file)) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    let mut vm = Vm::new(module);
    match vm.run_function(&entry, Vec::new()) {
        Ok(val) => {
            if val != Value::Unit {
                println!("{val}");
            }
            if let Some(tpath) = trace_out {
                let json = vm.engine.export_trace_json();
                if let Err(e) = fs::write(&tpath, json) {
                    eprintln!("failed to write trace to {tpath}: {e}");
                    return 1;
                }
                println!("Trace saved to {tpath}");
            }
            0
        }
        Err(e) => {
            eprintln!("ERR  {e}");
            if let Some(tpath) = trace_out {
                let _ = fs::write(&tpath, vm.engine.export_trace_json());
            }
            1
        }
    }
}

fn cmd_test(args: &[String]) -> i32 {
    let target = args.first().map(Path::new).unwrap_or_else(|| Path::new("."));
    let files = match collect_kor_files(target) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let mut passed = 0usize;
    let mut failed = 0usize;
    let start = Instant::now();

    for f in &files {
        let module = match compile_file(f) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("COMPILE FAIL {}:\n{e}", f.display());
                failed += 1;
                continue;
            }
        };
        if module.tests.is_empty() {
            continue;
        }
        println!("Testing {}", f.display());
        let mut vm = Vm::new(module);
        for (name, res) in vm.run_tests() {
            match res {
                Ok(()) => {
                    println!("  PASS {name}");
                    passed += 1;
                }
                Err(e) => {
                    println!("  FAIL {name}: {e}");
                    failed += 1;
                }
            }
        }
    }

    println!(
        "\nTest summary: {passed} passed, {failed} failed ({:.2}ms)",
        start.elapsed().as_secs_f64() * 1000.0
    );
    if failed > 0 { 1 } else { 0 }
}

fn cmd_disasm(args: &[String]) -> i32 {
    let Some(file) = args.first() else {
        eprintln!("usage: korus disasm <file.kor>");
        return 1;
    };
    match compile_file(Path::new(file)) {
        Ok(m) => {
            println!("{}", m.disassemble());
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn cmd_new(args: &[String]) -> i32 {
    let Some(dir) = args.first() else {
        eprintln!("usage: korus new <project_dir>");
        return 1;
    };
    let root = Path::new(dir);
    if let Err(e) = fs::create_dir_all(root.join("src")) {
        eprintln!("failed to create {}: {e}", root.display());
        return 1;
    }
    let starter = r#"agent Assistant {
    model: "deterministic"
    needs { Llm }
    allows { max_turns: 4 }
    system: "Helpful Korus orchestration agent."
}

workflow main() -> Str needs { Llm } {
    let bot = spawn Assistant
    let reply = ask bot <- "plan onboarding steps"
    println(reply)
    reply
}

test "assistant responds deterministically" {
    provide { Llm: Llm.Scripted(["1) init 2) test"]) } {
        let out = main()
        assert out == "1) init 2) test"
    }
}
"#;
    if let Err(e) = fs::write(root.join("src/main.kor"), starter) {
        eprintln!("failed to write starter file: {e}");
        return 1;
    }
    println!("Created Korus project at {}", root.display());
    println!("Run: korus test {}", root.join("src/main.kor").display());
    0
}

fn cmd_stats(args: &[String]) -> i32 {
    let target = args.first().map(Path::new).unwrap_or_else(|| Path::new("."));
    let files = match collect_kor_files(target) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let mut total_lines = 0usize;
    for f in &files {
        let lines = fs::read_to_string(f)
            .map(|s| s.lines().count())
            .unwrap_or(0);
        total_lines += lines;
        println!("{:>6} lines  {}", lines, f.display());
    }
    println!("Total: {} file(s), {} lines", files.len(), total_lines);
    0
}

fn cmd_repl() -> i32 {
    println!("Korus REPL v0.1.0 (type `:quit` to exit, or enter Korus expressions/statements)");
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut history_stmts = String::new();

    loop {
        print!("korus> ");
        let _ = stdout.flush();
        let mut line = String::new();
        if stdin.lock().read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == ":quit" || trimmed == ":exit" {
            break;
        }

        let program_src = format!(
            "agent ReplAgent {{ model: \"deterministic\" needs {{ Llm }} }}\n\
             fn __repl_main() -> Any needs {{ Llm, Fs, Clock, Trace }} {{\n\
             {history_stmts}\n{trimmed}\n}}"
        );
        match Parser::from_source(&program_src) {
            Ok(prog) => match check_program(&prog) {
                Ok(_) => match compile_program(&prog) {
                    Ok(module) => {
                        let mut vm = Vm::new(module);
                        match vm.run_function("__repl_main", Vec::new()) {
                            Ok(val) => {
                                if val != Value::Unit {
                                    println!("=> {val}");
                                }
                                if trimmed.starts_with("let ") {
                                    history_stmts.push_str(trimmed);
                                    history_stmts.push('\n');
                                }
                            }
                            Err(e) => eprintln!("ERR: {e}"),
                        }
                    }
                    Err(e) => eprintln!("ERR: {e}"),
                },
                Err(errs) => {
                    for e in errs {
                        eprintln!("ERR: {e}");
                    }
                }
            },
            Err(e) => eprintln!("ERR: {e}"),
        }
    }
    0
}

fn cmd_audit(args: &[String]) -> i32 {
    let mut target = ".".to_string();
    let mut os_spec = "all".to_string();
    let mut proof_out: Option<String> = None;
    let mut strict = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--os" if i + 1 < args.len() => {
                os_spec = args[i + 1].clone();
                i += 2;
            }
            "--proof" if i + 1 < args.len() => {
                proof_out = Some(args[i + 1].clone());
                i += 2;
            }
            "--strict" => {
                strict = true;
                i += 1;
            }
            flag if flag.starts_with('-') => {
                eprintln!("unknown audit flag `{flag}`");
                return 1;
            }
            path => {
                target = path.to_string();
                i += 1;
            }
        }
    }

    let target_os = match korus_security::TargetOs::parse_list(&os_spec) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ERR: {e}");
            return 1;
        }
    };

    let report = match korus_security::audit_path(Path::new(&target), &target_os) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERR: {e}");
            return 1;
        }
    };

    println!("{}", report.format_human());
    if let Some(p) = proof_out {
        if let Err(e) = fs::write(&p, report.to_json()) {
            eprintln!("failed to write proof JSON to {p}: {e}");
            return 1;
        }
        println!("Proof report saved to {p}");
    }

    if strict && report.has_high_or_critical() {
        1
    } else {
        0
    }
}
