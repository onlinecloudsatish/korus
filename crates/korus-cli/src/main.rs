mod tools;

use korus_bytecode::{compile_program, CompiledModule};
use korus_parser::Parser;
use korus_runtime::{Value, Vm};
use korus_sema::check_program;
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

fn try_run_embedded_binary(cli_args: &[String]) -> Option<i32> {
    let exe_path = env::current_exe().ok()?;
    let mut f = fs::File::open(exe_path).ok()?;
    let total_len = f.metadata().ok()?.len();
    const FOOTER_LEN: u64 = 80; // 8B len + 64B sha256_hex + 8B magic
    if total_len < FOOTER_LEN {
        return None;
    }
    f.seek(SeekFrom::End(-(FOOTER_LEN as i64))).ok()?;
    let mut footer = [0u8; 80];
    f.read_exact(&mut footer).ok()?;
    if &footer[72..80] != b"KORUSB1!" {
        return None;
    }
    let src_len = u64::from_le_bytes(footer[0..8].try_into().ok()?);
    let expected_sha = std::str::from_utf8(&footer[8..72]).ok()?;
    if src_len == 0 || src_len > 64 * 1024 * 1024 || FOOTER_LEN + src_len > total_len {
        eprintln!("corrupted embedded Korus binary payload");
        return Some(1);
    }
    let start_pos = total_len - FOOTER_LEN - src_len;
    f.seek(SeekFrom::Start(start_pos)).ok()?;
    let mut payload = vec![0u8; src_len as usize];
    if f.read_exact(&mut payload).is_err() {
        eprintln!("failed reading embedded Korus payload");
        return Some(1);
    }
    let actual_sha = korus_security::crypto::sha256_hex(&payload);
    if actual_sha != expected_sha {
        eprintln!("security error: embedded Korus binary SHA-256 verification failed");
        return Some(1);
    }
    let src = match String::from_utf8(payload) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("invalid UTF-8 payload in Korus binary: {e}");
            return Some(1);
        }
    };
    let _ = cli_args;
    let prog = match Parser::from_source(&src) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("parse error: {e}");
            return Some(1);
        }
    };
    if let Err(errs) = check_program(&prog) {
        for e in errs {
            eprintln!("{e}");
        }
        return Some(1);
    }
    let module = match compile_program(&prog) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("compile error: {e}");
            return Some(1);
        }
    };
    let mut vm = Vm::new(module);
    match vm.run_function("main", Vec::new()) {
        Ok(val) => {
            if val != Value::Unit {
                println!("{val}");
            }
            Some(0)
        }
        Err(e) => {
            eprintln!("ERR  {e}");
            Some(1)
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if let Some(code) = try_run_embedded_binary(&args) {
        process::exit(code);
    }
    if args.len() < 2 {
        print_help();
        process::exit(1);
    }

    let exit_code = match args[1].as_str() {
        "check" => cmd_check(&args[2..]),
        "run" => cmd_run(&args[2..]),
        "test" => cmd_test(&args[2..]),
        "fuzz" => cmd_fuzz(&args[2..]),
        "audit" => cmd_audit(&args[2..]),
        "simulate" => cmd_simulate(&args[2..]),
        "trace-view" => cmd_trace_view(&args[2..]),
        "disasm" => cmd_disasm(&args[2..]),
        "new" => cmd_new(&args[2..]),
        "repl" => cmd_repl(),
        "stats" => cmd_stats(&args[2..]),
        "features" => cmd_features(&args[2..]),
        "languages" => cmd_languages(),
        "fmt" => cmd_fmt(&args[2..]),
        "doc" => cmd_doc(&args[2..]),
        "bench" => cmd_bench(&args[2..]),
        "doctor" => cmd_doctor(),
        "compile" => tools::cmd_compile(&args[2..]),
        "lsp" => tools::cmd_lsp(),
        "pkg" => tools::cmd_pkg(&args[2..]),
        "sandbox" => tools::cmd_sandbox(&args[2..]),
        "pq-audit" => tools::cmd_pq_audit(&args[2..]),
        "mcp-audit" => tools::cmd_mcp_audit(&args[2..]),
        "kcp-serve" => tools::cmd_kcp_serve(&args[2..]),
        "enterprise" => tools::cmd_enterprise(&args[2..]),
        "postman" => tools::cmd_postman(&args[2..]),
        "eval" => cmd_eval(&args[2..]),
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
           korus check <file_or_dir> [--cache]    Type, capability, and protocol check\n\
           korus run <file.kor> [--fn NAME] [--trace OUT.json] [--otel OUT.json]\n\
                                                  Compile and execute workflow/main\n\
           korus compile <file.kor> [--out BIN] [--emit-c FILE.c]\n\
                                                  Compile Korus AST ahead-of-time to native binary via C99\n\
           korus test <file_or_dir>               Run all Korus `test` blocks\n\
           korus eval <file_or_dir>               Run LLMOps eval suites & report Key Success Metrics\n\
           korus fuzz <file_or_dir> [--runs N]    Run property-based fuzz tests with shrinking\n\
           korus audit <path> [--os linux,macos,windows|all] [--format human|json|sarif|md] [--proof OUT] [--strict]\n\
                                                  Scan project for cross-OS loopholes & generate proofs\n\
           korus pq-audit <path> [--strict]       Audit 80-language codebase for Post-Quantum readiness\n\
           korus mcp-audit <path> [--strict]      Audit MCP manifests & servers against OWASP MCP Top 10\n\
           korus simulate <file.kor> --os <linux|macos|windows> [--fn NAME]\n\
                                                  Run workflow inside simulated OS filesystem\n\
           korus sandbox <file.kor> [--out FILE]  Generate Linux seccomp, macOS Seatbelt & Windows ACL profiles\n\
           korus pkg <init|lock|verify> [dir]     Manage SHA-256 + XMSS-WOTS PQC signed package lockfiles\n\
           korus kcp-serve [--issuer-seed S] [--listen HOST:PORT] [--state-dir DIR]\n\
                                                  Start KCP/2.0 Ring-LWE + XMSS capability server (stdio or TCP)\n\
           korus enterprise <keygen|license-mint|license-verify|index|prophecy|shadow-run>\n\
                                                  Enterprise governance, IVF-ANN index, Shadow-FS & Pre-Cognitive Prophecy\n\
           korus postman <send|run|list|import-postman|import-bruno|mcp|ui>\n\
                                                  KorusPulse ultra-light Postman alternative (.http, MCP, Web UI)\n\
           korus lsp                              Start JSON-RPC 2.0 Language Server on stdio\n\
           korus trace-view <trace.json>          Verify SHA-256 trace chain & render sequence diagram\n\
           korus disasm <file.kor>                Print compiled VM bytecode\n\
           korus new <project_dir>                Scaffold a new Korus project\n\
           korus repl                             Interactive Korus agent shell\n\
           korus stats [dir]                      Count .kor files and lines\n\
           korus features [--target N|--frontier] [--list]\n\
                                                  Run N+1 feature discovery & bounded coverage loop\n\
           korus languages                        List all supported programming & infra languages\n\
           korus fmt <file_or_dir> [--check]      Format .kor source indentation deterministically\n\
           korus doc <file.kor> [--out DOC.md]    Generate Markdown API & capability docs from AST\n\
           korus bench <file.kor> [--runs N]      Benchmark VM compilation & execution throughput\n\
           korus doctor                           Run environment, crypto, and security self-check"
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
    let mut target_str = ".".to_string();
    let mut use_cache = false;
    for a in args {
        if a == "--cache" {
            use_cache = true;
        } else if !a.starts_with('-') {
            target_str = a.clone();
        }
    }
    let target = Path::new(&target_str);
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

    let cache_path = env::temp_dir().join("korus_check_cache.tsv");
    let mut cache_map = std::collections::BTreeMap::<String, String>::new();
    if use_cache {
        if let Ok(raw) = fs::read_to_string(&cache_path) {
            for line in raw.lines() {
                if let Some((k, v)) = line.split_once('\t') {
                    cache_map.insert(k.to_string(), v.to_string());
                }
            }
        }
    }

    let start = Instant::now();
    let mut failed = false;
    for f in &files {
        let abs = fs::canonicalize(f).unwrap_or_else(|_| f.clone());
        let key = abs.display().to_string();
        let src_bytes = fs::read(f).unwrap_or_default();
        let hash = korus_security::crypto::sha256_hex(&src_bytes);
        if use_cache && cache_map.get(&key) == Some(&hash) {
            println!("CACHE {} (unchanged)", f.display());
            continue;
        }
        match compile_file(f) {
            Ok(module) => {
                cache_map.insert(key, hash);
                println!(
                    "OK   {} (fns={}, agents={}, protocols={}, tests={}, fuzz={})",
                    f.display(),
                    module.functions.len(),
                    module.agents.len(),
                    module.protocols.len(),
                    module.tests.len(),
                    module.fuzz_tests.len()
                );
            }
            Err(e) => {
                eprintln!("ERR  {e}");
                failed = true;
            }
        }
    }
    if use_cache && !failed {
        let mut out = String::new();
        for (k, v) in &cache_map {
            out.push_str(&format!("{k}\t{v}\n"));
        }
        let _ = fs::write(&cache_path, out);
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
        eprintln!("usage: korus run <file.kor> [--fn NAME] [--trace OUT.json] [--otel OUT.json]");
        return 1;
    };
    let mut entry = "main".to_string();
    let mut trace_out: Option<String> = None;
    let mut otel_out: Option<String> = None;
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
            "--otel" if i + 1 < args.len() => {
                otel_out = Some(args[i + 1].clone());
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
            if let Some(opath) = otel_out {
                let otel = vm.engine.export_otel_json(file);
                if let Err(e) = fs::write(&opath, otel) {
                    eprintln!("failed to write OTLP spans to {opath}: {e}");
                    return 1;
                }
                println!("OTLP spans saved to {opath}");
            }
            0
        }
        Err(e) => {
            eprintln!("ERR  {e}");
            if let Some(tpath) = trace_out {
                let _ = fs::write(&tpath, vm.engine.export_trace_json());
            }
            if let Some(opath) = otel_out {
                let _ = fs::write(&opath, vm.engine.export_otel_json(file));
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

fn cmd_eval(args: &[String]) -> i32 {
    let target = args.first().map(Path::new).unwrap_or_else(|| Path::new("."));
    let files = match collect_kor_files(target) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let mut cases = 0usize;
    let mut passed = 0usize;
    for f in &files {
        let module = match compile_file(f) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("EVAL COMPILE FAIL {}:\n{e}", f.display());
                return 1;
            }
        };
        let mut vm = Vm::new(module.clone());
        if !module.tests.is_empty() {
            for (name, res) in vm.run_tests() {
                cases += 1;
                match res {
                    Ok(()) => {
                        passed += 1;
                        println!("EVAL PASS {}::{name}", f.display());
                    }
                    Err(e) => {
                        println!("EVAL FAIL {}::{name}: {e}", f.display());
                    }
                }
            }
        } else if module.functions.iter().any(|fn_def| fn_def.name == "main") {
            cases += 1;
            match vm.run_function("main", Vec::new()) {
                Ok(_) => {
                    passed += 1;
                    println!("EVAL PASS {}::main", f.display());
                }
                Err(e) => println!("EVAL FAIL {}::main: {e}", f.display()),
            }
        }
        println!("METRICS {} -> {}", f.display(), vm.engine.metrics_summary_json());
    }
    let score = if cases == 0 { 100 } else { (passed * 100) / cases };
    println!("Eval Score: {passed}/{cases} ({score}%)");
    if passed == cases { 0 } else { 1 }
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
    let mut format = "human".to_string();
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
            "--format" if i + 1 < args.len() => {
                format = args[i + 1].to_ascii_lowercase();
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

    let rendered = match format.as_str() {
        "json" => report.to_json(),
        "sarif" => report.to_sarif(),
        "md" | "markdown" => report.to_markdown(),
        _ => report.format_human(),
    };
    println!("{rendered}");

    if let Some(p) = proof_out {
        let out_payload = if p.ends_with(".sarif") || format == "sarif" {
            report.to_sarif()
        } else if p.ends_with(".md") || format == "md" {
            report.to_markdown()
        } else {
            report.to_json()
        };
        if let Err(e) = fs::write(&p, out_payload) {
            eprintln!("failed to write proof to {p}: {e}");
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

fn cmd_fuzz(args: &[String]) -> i32 {
    let mut target = ".".to_string();
    let mut runs = 100usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--runs" if i + 1 < args.len() => {
                runs = args[i + 1].parse().unwrap_or(100);
                i += 2;
            }
            p if !p.starts_with('-') => {
                target = p.to_string();
                i += 1;
            }
            other => {
                eprintln!("unknown fuzz flag `{other}`");
                return 1;
            }
        }
    }
    let files = match collect_kor_files(Path::new(&target)) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let mut passed = 0usize;
    let mut failed = 0usize;
    for f in &files {
        let module = match compile_file(f) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("COMPILE FAIL {}:\n{e}", f.display());
                failed += 1;
                continue;
            }
        };
        if module.fuzz_tests.is_empty() {
            continue;
        }
        println!("Fuzzing {} ({runs} seeds each)", f.display());
        let mut vm = Vm::new(module);
        for (name, res) in vm.run_fuzz_tests(runs) {
            match res {
                Ok(n) => {
                    println!("  PASS {name} ({n} seeds)");
                    passed += 1;
                }
                Err((min_seed, e)) => {
                    println!("  FAIL {name} (shrunk minimal seed={min_seed}): {e}");
                    failed += 1;
                }
            }
        }
    }
    println!("\nFuzz summary: {passed} passed, {failed} failed");
    if failed > 0 { 1 } else { 0 }
}

fn cmd_simulate(args: &[String]) -> i32 {
    let Some(file) = args.first() else {
        eprintln!("usage: korus simulate <file.kor> --os <linux|macos|windows> [--fn NAME]");
        return 1;
    };
    let mut os = "windows".to_string();
    let mut entry = "main".to_string();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--os" if i + 1 < args.len() => {
                os = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--fn" if i + 1 < args.len() => {
                entry = args[i + 1].clone();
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
    if let Some(frame) = vm.cap_stack.last_mut() {
        frame.fs = korus_runtime::ProviderSpec::FsSimOs {
            os: os.clone(),
            files: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        };
    }
    println!("[Simulating OS={os}] running `{entry}` in {file}");
    match vm.run_function(&entry, Vec::new()) {
        Ok(val) => {
            if val != Value::Unit {
                println!("{val}");
            }
            println!(
                "[SimOS={os}] trace chain verified: {}",
                vm.engine.verify_trace_chain()
            );
            0
        }
        Err(e) => {
            eprintln!("SIM FAIL ({os}): {e}");
            1
        }
    }
}

fn cmd_trace_view(args: &[String]) -> i32 {
    let Some(file) = args.first() else {
        eprintln!("usage: korus trace-view <trace.json>");
        return 1;
    };
    let raw = match fs::read_to_string(file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read {file}: {e}");
            return 1;
        }
    };
    println!("=== Korus Causal Trace Visualizer ===");
    let mut expected_prev = "0".repeat(64);
    let mut chain_ok = true;
    let mut mermaid = String::from("```mermaid\nsequenceDiagram\n");
    let mut count = 0usize;

    for line in raw.lines() {
        let t = line.trim();
        if !t.starts_with('{') {
            continue;
        }
        let seq = extract_num_field(t, "seq");
        let ts = extract_num_field(t, "timestamp_ms");
        let kind = extract_str_field(t, "kind");
        let actor = extract_str_field(t, "actor");
        let detail = extract_str_field(t, "detail");
        let prev_hash = extract_str_field(t, "prev_hash");
        let event_hash = extract_str_field(t, "event_hash");

        if !event_hash.is_empty() {
            if count > 0 && prev_hash != expected_prev {
                chain_ok = false;
            }
            let unesc_detail = detail.replace("\\\"", "\"").replace("\\\\", "\\").replace("\\n", "\n");
            let payload = format!("{seq}|{ts}|{kind}|{actor}|{unesc_detail}|{prev_hash}");
            let recomputed = korus_security::crypto::sha256_hex(payload.as_bytes());
            if recomputed != event_hash {
                chain_ok = false;
            }
            expected_prev = event_hash.clone();
        }
        let short_hash = if event_hash.len() >= 10 {
            &event_hash[..10]
        } else {
            &event_hash
        };
        println!("[#{seq:03}] [{short_hash}] {kind:<18} | {actor:<14} | {detail}");
        mermaid.push_str(&format!(
            "  VM->>+{}: {} ({})\n",
            actor.replace(' ', "_"),
            kind,
            detail.chars().take(40).collect::<String>()
        ));
        count += 1;
    }
    mermaid.push_str("```\n");
    println!(
        "\nEvents: {count} | SHA-256 Chain Status: {}",
        if chain_ok { "VERIFIED (TAMPER-FREE)" } else { "TAMPER DETECTED" }
    );
    println!("\n{mermaid}");
    if chain_ok { 0 } else { 1 }
}

fn extract_num_field(json_line: &str, key: &str) -> String {
    let needle = format!("\"{key}\": ");
    json_line
        .split(&needle)
        .nth(1)
        .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
        .unwrap_or("0")
        .to_string()
}

fn extract_str_field(json_line: &str, key: &str) -> String {
    let needle = format!("\"{key}\": \"");
    let Some(rest) = json_line.split(&needle).nth(1) else {
        return String::new();
    };
    let mut out = String::new();
    let mut esc = false;
    for ch in rest.chars() {
        if esc {
            out.push('\\');
            out.push(ch);
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == '"' {
            break;
        } else {
            out.push(ch);
        }
    }
    out
}

fn cmd_features(args: &[String]) -> i32 {
    let mut explicit_target: Option<usize> = None;
    let mut list_all = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                if i + 1 >= args.len() {
                    eprintln!("--target requires an integer count");
                    return 1;
                }
                match args[i + 1].parse::<usize>() {
                    Ok(n) => explicit_target = Some(n),
                    Err(_) => {
                        eprintln!("invalid --target integer `{}`", args[i + 1]);
                        return 1;
                    }
                }
                i += 2;
            }
            "--frontier" => {
                explicit_target = None;
                i += 1;
            }
            "--list" => {
                list_all = true;
                i += 1;
            }
            other => {
                eprintln!("unknown flag `{other}`");
                return 1;
            }
        }
    }

    let report = match explicit_target {
        Some(t) => korus_security::features::verify_feature_loop(t),
        None => korus_security::features::verify_n_plus_1_loop(),
    };
    let frontier = korus_security::features::discover_next_frontier();

    println!("=== Korus Feature & Coverage Loop Audit ===");
    println!("Target Feature Capacity : {}", report.target_capacity);
    println!("Bounded While Iterations: {}", report.loop_iterations);
    println!("Loop Stopped Cleanly    : {}", report.loop_stopped_cleanly);
    println!("Implemented & Verified  : {}", report.implemented_count);
    println!("Open Roadmap Slots      : {}", report.uncovered_slots);
    println!(
        "Coverage Status         : {}",
        if explicit_target.is_none() && report.uncovered_slots == 1 && report.all_implemented_verified {
            "N+1 FRONTIER OPEN (CONTINUOUS FEATURE SEARCH ACTIVE)"
        } else if report.uncovered_slots == 0 && report.all_implemented_verified {
            "FULL CAPACITY COVERED"
        } else if report.all_implemented_verified {
            "ALL IMPLEMENTED FEATURES VERIFIED (BOUNDED LOOP TERMINATED SAFELY)"
        } else {
            "INCOMPLETE"
        }
    );
    println!(
        "N+1 Discovery Frontier  : Slot #{} [{}] ({}) — {}",
        frontier.slot_number, frontier.id, frontier.category, frontier.invention_proposal
    );

    if list_all {
        println!("\n--- Implemented Feature Matrix ({}) ---", report.features.len());
        for (idx, feat) in report.features.iter().enumerate() {
            println!("{:03}. [{}] {}: {}", idx + 1, feat.id, feat.category, feat.title);
        }
        println!(
            "{:03}. [{}] {}: <OPEN N+1 SEARCH SCOPE> {}",
            frontier.slot_number, frontier.id, frontier.category, frontier.invention_proposal
        );
    }
    if report.loop_stopped_cleanly && report.all_implemented_verified { 0 } else { 1 }
}

fn cmd_languages() -> i32 {
    let langs = korus_security::languages::SUPPORTED_LANGUAGES;
    println!("=== Korus Polyglot Security Scanner Languages ({}) ===", langs.len());
    for (idx, lang) in langs.iter().enumerate() {
        let exts = if lang.extensions.is_empty() {
            "-".to_string()
        } else {
            lang.extensions
                .iter()
                .map(|e| format!(".{e}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let files = if lang.filenames.is_empty() {
            String::new()
        } else {
            let mut s = String::from(" | files: ");
            for (fi, f) in lang.filenames.iter().enumerate() {
                if fi > 0 {
                    s.push_str(", ");
                }
                s.push_str(f);
            }
            s
        };
        println!(
            "{:02}. {:<18} [{:<22}] ext: {}{}",
            idx + 1,
            lang.display_name,
            lang.ecosystem,
            exts,
            files
        );
    }
    0
}

fn format_korus_source(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut indent: usize = 0;
    let mut prev_blank = false;

    for raw_line in src.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            if !prev_blank && !out.is_empty() {
                out.push('\n');
                prev_blank = true;
            }
            continue;
        }
        prev_blank = false;

        let leading_closes = trimmed.chars().take_while(|&c| c == '}').count();
        let line_indent = indent.saturating_sub(leading_closes);
        for _ in 0..line_indent {
            out.push_str("    ");
        }
        out.push_str(trimmed);
        out.push('\n');

        // Count braces outside string literals and // comments
        let mut in_str = false;
        let mut escape = false;
        let chars: Vec<char> = trimmed.chars().collect();
        let mut idx = 0;
        let mut delta: isize = 0;
        while idx < chars.len() {
            let c = chars[idx];
            if escape {
                escape = false;
            } else if in_str {
                if c == '\\' {
                    escape = true;
                } else if c == '"' {
                    in_str = false;
                }
            } else if c == '/' && chars.get(idx + 1) == Some(&'/') {
                break;
            } else if c == '"' {
                in_str = true;
            } else if c == '{' {
                delta += 1;
            } else if c == '}' {
                delta -= 1;
            }
            idx += 1;
        }
        indent = ((indent as isize) + delta).max(0) as usize;
    }

    while out.ends_with("\n\n") {
        out.pop();
    }
    if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out
}

fn cmd_fmt(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: korus fmt <file_or_dir> [--check]");
        return 1;
    }
    let path = Path::new(&args[0]);
    let check_only = args.iter().any(|a| a == "--check");
    let files = match collect_kor_files(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let mut dirty = 0usize;
    for file in &files {
        let Ok(src) = fs::read_to_string(file) else {
            eprintln!("error reading {}", file.display());
            return 1;
        };
        let formatted = format_korus_source(&src);
        if formatted != src {
            dirty += 1;
            if check_only {
                println!("NEEDS FMT {}", file.display());
            } else {
                if let Err(e) = fs::write(file, &formatted) {
                    eprintln!("failed writing {}: {e}", file.display());
                    return 1;
                }
                println!("FMT {}", file.display());
            }
        } else {
            println!("OK  {}", file.display());
        }
    }
    if check_only && dirty > 0 { 1 } else { 0 }
}

fn fmt_type_expr(t: &korus_ast::TypeExpr) -> String {
    if t.args.is_empty() {
        t.name.clone()
    } else {
        let mut s = format!("{}<", t.name);
        for (i, a) in t.args.iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            s.push_str(&fmt_type_expr(a));
        }
        s.push('>');
        s
    }
}

fn cmd_doc(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: korus doc <file.kor> [--out DOC.md]");
        return 1;
    }
    let file = Path::new(&args[0]);
    let mut out_path: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--out" && i + 1 < args.len() {
            out_path = Some(args[i + 1].clone());
            i += 2;
        } else {
            eprintln!("unknown option `{}`", args[i]);
            return 1;
        }
    }
    let Ok(src) = fs::read_to_string(file) else {
        eprintln!("error reading {}", file.display());
        return 1;
    };
    let prog = match Parser::from_source(&src) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("parse error: {e}");
            return 1;
        }
    };

    let mut md = format!("# Korus Module Documentation: `{}`\n\n", file.display());
    for item in &prog.items {
        match item {
            korus_ast::Item::Agent(a) => {
                let needs = if a.needs.is_empty() { "none".to_string() } else { a.needs.join(", ") };
                md.push_str(&format!("## Agent `{}`\n- **Needs capabilities:** `{}`\n", a.name, needs));
                if !a.allows.is_empty() {
                    let rules: Vec<String> = a.allows.iter().map(|al| al.key.clone()).collect();
                    md.push_str(&format!("- **Guardrails (`allows`):** `{}`\n", rules.join(", ")));
                }
                md.push_str(&format!("- **Handlers:** {}\n\n", a.handlers.len()));
            }
            korus_ast::Item::Protocol(p) => {
                md.push_str(&format!("## Protocol `{}`\n", p.name));
                for edge in &p.edges {
                    md.push_str(&format!("- `{}` -> `{}` : `{}`\n", edge.from, edge.to, fmt_type_expr(&edge.message_type)));
                }
                md.push('\n');
            }
            korus_ast::Item::Fn(f) | korus_ast::Item::Workflow(f) => {
                let kind = if f.is_workflow { "Workflow" } else { "Function" };
                let params: Vec<String> = f.params.iter().map(|p| format!("{}: {}", p.name, fmt_type_expr(&p.ty))).collect();
                let ret = f.return_type.as_ref().map(fmt_type_expr).unwrap_or_else(|| "Unit".into());
                let needs = if f.needs.is_empty() { "pure".to_string() } else { f.needs.join(", ") };
                md.push_str(&format!("### {} `{}({}) -> {}`\n- **Capabilities:** `{}`\n\n", kind, f.name, params.join(", "), ret, needs));
            }
            korus_ast::Item::Struct(s) => {
                md.push_str(&format!("## Struct `{}` ({} fields)\n\n", s.name, s.fields.len()));
            }
            korus_ast::Item::Enum(e) => {
                md.push_str(&format!("## Enum `{}` ({} variants)\n\n", e.name, e.variants.len()));
            }
            korus_ast::Item::TypeAlias(t) => {
                md.push_str(&format!("## Refinement Type `{}` = `{}`\n\n", t.name, fmt_type_expr(&t.base_type)));
            }
            korus_ast::Item::Tool(t) => {
                md.push_str(&format!("## Tool `{}`\n\n", t.name));
            }
            korus_ast::Item::Test(t) => {
                md.push_str(&format!("- **Test:** `{}`\n", t.name));
            }
            korus_ast::Item::Fuzz(fz) => {
                md.push_str(&format!("- **Fuzz Property:** `{}`\n", fz.name));
            }
        }
    }

    if let Some(p) = out_path {
        if let Err(e) = fs::write(&p, &md) {
            eprintln!("failed writing {p}: {e}");
            return 1;
        }
        println!("DOC WRITTEN {p}");
    } else {
        println!("{md}");
    }
    0
}

fn cmd_bench(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("usage: korus bench <file.kor> [--runs N] [--fn NAME]");
        return 1;
    }
    let file = Path::new(&args[0]);
    let mut runs: usize = 50;
    let mut fn_name = "main".to_string();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--runs" if i + 1 < args.len() => {
                runs = args[i + 1].parse::<usize>().unwrap_or(50).clamp(1, 10_000);
                i += 2;
            }
            "--fn" if i + 1 < args.len() => {
                fn_name = args[i + 1].clone();
                i += 2;
            }
            other => {
                eprintln!("unknown option `{other}`");
                return 1;
            }
        }
    }
    let Ok(src) = fs::read_to_string(file) else {
        eprintln!("error reading {}", file.display());
        return 1;
    };
    let t_compile = Instant::now();
    let prog = match Parser::from_source(&src) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("parse error: {e}");
            return 1;
        }
    };
    if let Err(errs) = check_program(&prog) {
        for e in errs {
            eprintln!("{e}");
        }
        return 1;
    }
    let module = match compile_program(&prog) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("compile error: {e}");
            return 1;
        }
    };
    let compile_us = t_compile.elapsed().as_micros();

    let t_exec = Instant::now();
    for _ in 0..runs {
        let mut vm = Vm::new(module.clone());
        if let Err(e) = vm.run_function(&fn_name, vec![]) {
            eprintln!("bench runtime error: {e}");
            return 1;
        }
    }
    let total_exec = t_exec.elapsed();
    let total_ms = total_exec.as_secs_f64() * 1000.0;
    let ops_per_sec = if total_exec.as_secs_f64() > 0.0 {
        (runs as f64) / total_exec.as_secs_f64()
    } else {
        0.0
    };
    println!("=== Korus VM Benchmark ===");
    println!("Target      : {}::{}", file.display(), fn_name);
    println!("Compile     : {} us", compile_us);
    println!("Runs        : {}", runs);
    println!("Total Time  : {:.2} ms", total_ms);
    println!("Throughput  : {:.1} runs/sec", ops_per_sec);
    0
}

fn cmd_doctor() -> i32 {
    let sha_ok = korus_security::crypto::sha256_hex(b"abc")
        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let hmac_ok = korus_security::crypto::hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?")
        == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
    let b64_ok = korus_security::crypto::base64_decode_bytes(&korus_security::crypto::base64url_encode(b"korus"))
        .map(|v| v == b"korus")
        .unwrap_or(false);
    let feat = korus_security::features::verify_feature_loop(500);
    let lang_count = korus_security::languages::SUPPORTED_LANGUAGES.len();
    let rule_count = korus_security::rules::POLYGLOT_RULES.len();

    println!("=== Korus Doctor Self-Diagnostic ===");
    println!("Host OS / Arch      : {} / {}", std::env::consts::OS, std::env::consts::ARCH);
    println!("NIST SHA-256 Self   : {}", if sha_ok { "PASS" } else { "FAIL" });
    println!("RFC 4231 HMAC Self  : {}", if hmac_ok { "PASS" } else { "FAIL" });
    println!("RFC 4648 Base64 Self: {}", if b64_ok { "PASS" } else { "FAIL" });
    println!("Supported Languages : {}", lang_count);
    println!("Polyglot CWE Rules  : {}", rule_count);
    println!(
        "500-Loop Audit      : {}/{} verified (stopped={})",
        feat.implemented_count, feat.target_capacity, feat.loop_stopped_cleanly
    );

    if sha_ok && hmac_ok && b64_ok && feat.loop_stopped_cleanly && feat.all_implemented_verified {
        println!("STATUS: HEALTHY");
        0
    } else {
        println!("STATUS: DEGRADED");
        1
    }
}


