use korus_bytecode::compile_program;
use korus_parser::Parser;
use korus_runtime::{Value, Vm};
use korus_sema::check_program;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn eval_korus(src: &str, entry: &str) -> Result<(Value, String), String> {
    let prog = Parser::from_source(src).map_err(|e| e.to_string())?;
    check_program(&prog).map_err(|errs| {
        errs.iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    let module = compile_program(&prog).map_err(|e| e.to_string())?;
    let mut vm = Vm::new(module);
    let val = vm.run_function(entry, vec![]).map_err(|e| e.to_string())?;
    let trace = vm.engine.export_trace_json();
    Ok((val, trace))
}

#[test]
fn e2e_cli_checks_and_tests_all_examples() {
    let bin = env!("CARGO_BIN_EXE_korus");
    let root = repo_root();
    let examples = root.join("examples");

    let check_out = Command::new(bin)
        .arg("check")
        .arg(&examples)
        .output()
        .expect("run korus check");
    assert!(
        check_out.status.success(),
        "korus check failed:\n{}",
        String::from_utf8_lossy(&check_out.stderr)
    );

    let test_out = Command::new(bin)
        .arg("test")
        .arg(&examples)
        .output()
        .expect("run korus test");
    assert!(
        test_out.status.success(),
        "korus test failed:\n{}\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&test_out.stdout);
    assert!(stdout.contains("5 passed, 0 failed"));
}

#[test]
fn e2e_cli_run_with_trace_and_disasm() {
    let bin = env!("CARGO_BIN_EXE_korus");
    let root = repo_root();
    let swarm_file = root.join("examples/code_review_swarm.kor");
    let trace_path = std::env::temp_dir().join("korus_e2e_trace.json");
    let _ = fs::remove_file(&trace_path);

    let run_out = Command::new(bin)
        .arg("run")
        .arg(&swarm_file)
        .arg("--trace")
        .arg(&trace_path)
        .output()
        .expect("run korus run");
    assert!(
        run_out.status.success(),
        "korus run failed:\n{}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    let trace_json = fs::read_to_string(&trace_path).expect("trace json exists");
    assert!(trace_json.contains("\"kind\": \"agent_spawn\""));
    assert!(trace_json.contains("\"kind\": \"parallel_start\""));
    assert!(trace_json.contains("\"kind\": \"parallel_join\""));
    assert!(trace_json.contains("\"kind\": \"fs_write\""));
    assert!(trace_json.contains("\"kind\": \"fs_read\""));

    let disasm_out = Command::new(bin)
        .arg("disasm")
        .arg(&swarm_file)
        .output()
        .expect("run korus disasm");
    assert!(disasm_out.status.success());
    let disasm = String::from_utf8_lossy(&disasm_out.stdout);
    assert!(disasm.contains("RunParallel"));
    assert!(disasm.contains("SpawnAgent"));

    let _ = fs::remove_file(&trace_path);
}

#[test]
fn e2e_cli_new_project_passes_tests() {
    let bin = env!("CARGO_BIN_EXE_korus");
    let tmp_proj = std::env::temp_dir().join("korus_e2e_new_proj");
    let _ = fs::remove_dir_all(&tmp_proj);

    let new_out = Command::new(bin)
        .arg("new")
        .arg(&tmp_proj)
        .output()
        .expect("run korus new");
    assert!(new_out.status.success());

    let test_out = Command::new(bin)
        .arg("test")
        .arg(&tmp_proj)
        .output()
        .expect("test generated project");
    assert!(
        test_out.status.success(),
        "generated project test failed:\n{}",
        String::from_utf8_lossy(&test_out.stderr)
    );
    let _ = fs::remove_dir_all(&tmp_proj);
}

#[test]
fn e2e_rejects_missing_capability_and_refinement_and_mutability() {
    let missing_cap = eval_korus(
        r#"
        fn main() -> Str { Llm.complete("A", "hi") }
        "#,
        "main",
    );
    assert!(missing_cap.unwrap_err().contains("missing capability `Llm`"));

    let bad_refine = eval_korus(
        r#"
        type Pct = Int where self >= 0 && self <= 100
        fn main() -> Int { let p: Pct = 101; p }
        "#,
        "main",
    );
    assert!(bad_refine.unwrap_err().contains("refinement `Pct` violated"));

    let bad_mut = eval_korus(
        r#"
        fn main() -> Int { let x = 1; x = 2; x }
        "#,
        "main",
    );
    assert!(bad_mut.unwrap_err().contains("immutable variable"));
}

#[test]
fn e2e_enforces_max_turns_and_path_traversal_and_retry() {
    let over_budget = eval_korus(
        r#"
        agent Tiny {
            needs { Llm }
            allows { max_turns: 1 }
        }
        fn main() -> Str needs { Llm } {
            let a = spawn Tiny
            let _1 = ask a <- "one"
            ask a <- "two"
        }
        "#,
        "main",
    );
    assert!(over_budget.unwrap_err().contains("exceeded max_turns limit"));

    let traversal = eval_korus(
        r#"
        fn main() -> Str needs { Fs } {
            provide { Fs: Fs.Disk("/tmp") } {
                Fs.read("../etc/passwd")
            }
        }
        "#,
        "main",
    );
    assert!(traversal.unwrap_err().contains("unsafe path traversal rejected"));

    let (val, trace) = eval_korus(
        r#"
        fn main() -> Int needs { Fs } {
            let mut sum = 0
            for i in 1..5 {
                sum += i
            }
            provide { Fs: Fs.Memory() } {
                retry(3) {
                    if !Fs.exists("/checkpoint") {
                        Fs.write("/checkpoint", "1")
                        assert false, "transient failure on attempt 1"
                    }
                    sum + 2
                }
            }
        }
        "#,
        "main",
    )
    .unwrap();
    assert_eq!(val, Value::Int(12));
    assert!(trace.contains("retry_attempt"));
}
