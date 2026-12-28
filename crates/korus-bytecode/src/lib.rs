use korus_ast::*;
pub use korus_ast::ProtocolEdge;
use std::collections::{HashMap, HashSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum ConstVal {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Unit,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    LoadConst(usize),
    LoadLocal(usize),
    StoreLocal(usize),
    Pop,
    Dup,

    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Neg,
    Not,

    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,

    ConcatStr(usize),
    MakeList(usize),
    MakeMap(usize),
    MakeStruct(String, Vec<String>),
    MakeEnum(String, String, usize),
    GetField(String),
    GetIndex,
    MakeRange,

    Jump(usize),
    JumpIfFalse(usize),
    JumpIfTrue(usize),
    IsVariant(String, String),
    UnpackVariant(usize),

    CallFn(usize, usize),
    CallBuiltin(String, usize),
    CallModule(String, String, usize),
    Return,
    Assert(bool),
    ContractCheck(String, bool),

    SpawnAgent(String, usize),
    AskAgent,
    TellAgent,
    PushProvide(Vec<String>),
    PopProvide,
    RunParallel {
        branches: Vec<(Option<String>, usize, usize)>,
        is_named: bool,
    },
    RunRace {
        branches: Vec<(Option<String>, usize, usize)>,
    },
    RunConsensus {
        branches: Vec<(Option<String>, usize, usize)>,
    },
    RunRetry {
        body_fn: usize,
        capture_count: usize,
    },
}

#[derive(Debug, Clone)]
pub struct CompiledFn {
    pub name: String,
    pub arity: usize,
    pub locals_count: usize,
    pub code: Vec<Op>,
    pub lines: Vec<usize>,
    pub is_workflow: bool,
}

#[derive(Debug, Clone)]
pub struct CompiledAgent {
    pub name: String,
    pub model: String,
    pub system: String,
    pub needs: Vec<String>,
    pub max_turns: i64,
    pub max_tokens: i64,
    pub ask_fn: Option<usize>,
    pub tell_fn: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct CompiledModule {
    pub constants: Vec<ConstVal>,
    pub functions: Vec<CompiledFn>,
    pub fn_indices: HashMap<String, usize>,
    pub agents: HashMap<String, CompiledAgent>,
    pub protocols: HashMap<String, Vec<ProtocolEdge>>,
    pub tests: Vec<(String, usize)>,
    pub fuzz_tests: Vec<(String, usize)>,
    pub enums: HashSet<String>,
}

impl CompiledModule {
    pub fn disassemble(&self) -> String {
        let mut out = String::new();
        out.push_str("=== Korus Bytecode Disassembly ===\n");
        for (idx, c) in self.constants.iter().enumerate() {
            out.push_str(&format!("  const[{idx}] = {c:?}\n"));
        }
        for (fidx, f) in self.functions.iter().enumerate() {
            out.push_str(&format!(
                "\nfn #{fidx} {} (arity={}, locals={}):\n",
                f.name, f.arity, f.locals_count
            ));
            for (ip, op) in f.code.iter().enumerate() {
                let line = f.lines.get(ip).copied().unwrap_or(0);
                out.push_str(&format!("  {ip:04} [L{line:03}] {op:?}\n"));
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct CompileError {
    pub message: String,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "compile error: {}", self.message)
    }
}

impl std::error::Error for CompileError {}

struct FnBuilder {
    name: String,
    arity: usize,
    locals: Vec<HashMap<String, usize>>,
    next_local: usize,
    max_locals: usize,
    code: Vec<Op>,
    lines: Vec<usize>,
    is_workflow: bool,
}

impl FnBuilder {
    fn new(name: String, arity: usize, is_workflow: bool) -> Self {
        Self {
            name,
            arity,
            locals: vec![HashMap::new()],
            next_local: 0,
            max_locals: 0,
            code: Vec::new(),
            lines: Vec::new(),
            is_workflow,
        }
    }

    fn push_scope(&mut self) {
        self.locals.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.locals.pop();
    }

    fn alloc_local(&mut self, name: String) -> usize {
        let slot = self.next_local;
        self.next_local += 1;
        if self.next_local > self.max_locals {
            self.max_locals = self.next_local;
        }
        if let Some(scope) = self.locals.last_mut() {
            scope.insert(name, slot);
        }
        slot
    }

    fn alloc_temp(&mut self) -> usize {
        let slot = self.next_local;
        self.next_local += 1;
        if self.next_local > self.max_locals {
            self.max_locals = self.next_local;
        }
        slot
    }

    fn lookup_local(&self, name: &str) -> Option<usize> {
        for scope in self.locals.iter().rev() {
            if let Some(&slot) = scope.get(name) {
                return Some(slot);
            }
        }
        None
    }

    fn all_visible_locals(&self) -> Vec<(String, usize)> {
        let mut seen = HashSet::new();
        let mut res = Vec::new();
        for scope in self.locals.iter().rev() {
            for (k, &slot) in scope {
                if seen.insert(k.clone()) {
                    res.push((k.clone(), slot));
                }
            }
        }
        res.sort_by_key(|(_, s)| *s);
        res
    }

    fn emit(&mut self, op: Op, line: usize) -> usize {
        let idx = self.code.len();
        self.code.push(op);
        self.lines.push(line);
        idx
    }

    fn patch_jump(&mut self, idx: usize, target: usize) {
        match &mut self.code[idx] {
            Op::Jump(t) | Op::JumpIfFalse(t) | Op::JumpIfTrue(t) => *t = target,
            _ => panic!("attempted to patch non-jump op at {idx}"),
        }
    }

    fn finish(self) -> CompiledFn {
        CompiledFn {
            name: self.name,
            arity: self.arity,
            locals_count: self.max_locals,
            code: self.code,
            lines: self.lines,
            is_workflow: self.is_workflow,
        }
    }
}

pub fn compile_program(program: &Program) -> Result<CompiledModule, CompileError> {
    let mut compiler = Compiler {
        module: CompiledModule {
            constants: Vec::new(),
            functions: Vec::new(),
            fn_indices: HashMap::new(),
            agents: HashMap::new(),
            protocols: HashMap::new(),
            tests: Vec::new(),
            fuzz_tests: Vec::new(),
            enums: HashSet::new(),
        },
        builtins: HashSet::from([
            "print", "println", "len", "str", "int", "push", "keys", "contains", "split", "join",
            "trim", "json_get", "assert_eq",
        ]
        .map(String::from)),
        synth_counter: 0,
    };

    // Pass 1: reserve function slots & register enums/protocols
    for item in &program.items {
        match item {
            Item::Fn(f) | Item::Workflow(f) => {
                let idx = compiler.module.functions.len();
                compiler.module.fn_indices.insert(f.name.clone(), idx);
                compiler.module.functions.push(CompiledFn {
                    name: f.name.clone(),
                    arity: f.params.len(),
                    locals_count: f.params.len(),
                    code: Vec::new(),
                    lines: Vec::new(),
                    is_workflow: f.is_workflow,
                });
            }
            Item::Tool(t) => {
                let idx = compiler.module.functions.len();
                compiler.module.fn_indices.insert(t.name.clone(), idx);
                compiler.module.functions.push(CompiledFn {
                    name: t.name.clone(),
                    arity: t.params.len(),
                    locals_count: t.params.len(),
                    code: Vec::new(),
                    lines: Vec::new(),
                    is_workflow: false,
                });
            }
            Item::Enum(e) => {
                compiler.module.enums.insert(e.name.clone());
            }
            Item::Protocol(p) => {
                compiler.module.protocols.insert(p.name.clone(), p.edges.clone());
            }
            _ => {}
        }
    }

    // Pass 2: compile functions, workflows, tools, agents, tests, fuzz tests
    for item in &program.items {
        match item {
            Item::Fn(f) | Item::Workflow(f) => {
                let idx = compiler.module.fn_indices[&f.name];
                let compiled = compiler.compile_fn_decl(f)?;
                compiler.module.functions[idx] = compiled;
            }
            Item::Tool(t) => {
                let idx = compiler.module.fn_indices[&t.name];
                let decl = FnDecl {
                    is_pub: t.is_pub,
                    is_workflow: false,
                    name: t.name.clone(),
                    params: t.params.clone(),
                    return_type: t.return_type.clone(),
                    needs: t.needs.clone(),
                    body: t.body.clone(),
                    span: t.span,
                };
                let compiled = compiler.compile_fn_decl(&decl)?;
                compiler.module.functions[idx] = compiled;
            }
            Item::Agent(a) => {
                let compiled_agent = compiler.compile_agent(a)?;
                compiler.module.agents.insert(a.name.clone(), compiled_agent);
            }
            Item::Test(t) => {
                let idx = compiler.compile_test(t)?;
                compiler.module.tests.push((t.name.clone(), idx));
            }
            Item::Fuzz(fz) => {
                let idx = compiler.compile_fuzz(fz)?;
                compiler.module.fuzz_tests.push((fz.name.clone(), idx));
            }
            _ => {}
        }
    }

    Ok(compiler.module)
}

struct Compiler {
    module: CompiledModule,
    builtins: HashSet<String>,
    synth_counter: usize,
}

impl Compiler {
    fn add_const(&mut self, val: ConstVal) -> usize {
        if let Some(pos) = self.module.constants.iter().position(|c| c == &val) {
            return pos;
        }
        let idx = self.module.constants.len();
        self.module.constants.push(val);
        idx
    }

    fn alloc_synth_fn(&mut self, compiled: CompiledFn) -> usize {
        let idx = self.module.functions.len();
        self.module.functions.push(compiled);
        idx
    }

    fn compile_fn_decl(&mut self, f: &FnDecl) -> Result<CompiledFn, CompileError> {
        let mut fb = FnBuilder::new(f.name.clone(), f.params.len(), f.is_workflow);
        for p in &f.params {
            fb.alloc_local(p.name.clone());
        }
        self.compile_block(&mut fb, &f.body, true)?;
        fb.emit(Op::Return, f.span.line);
        Ok(fb.finish())
    }

    fn compile_test(&mut self, t: &TestDecl) -> Result<usize, CompileError> {
        let mut fb = FnBuilder::new(format!("test::{}", t.name), 0, true);
        self.compile_block(&mut fb, &t.body, true)?;
        fb.emit(Op::Return, t.span.line);
        Ok(self.alloc_synth_fn(fb.finish()))
    }

    fn compile_fuzz(&mut self, fz: &FuzzDecl) -> Result<usize, CompileError> {
        let mut fb = FnBuilder::new(format!("fuzz::{}", fz.name), 1, true);
        fb.alloc_local(fz.seed_param.clone());
        self.compile_block(&mut fb, &fz.body, true)?;
        fb.emit(Op::Return, fz.span.line);
        Ok(self.alloc_synth_fn(fb.finish()))
    }

    fn compile_agent(&mut self, a: &AgentDecl) -> Result<CompiledAgent, CompileError> {
        let model = match &a.model {
            Some(Expr {
                kind: ExprKind::Str(s),
                ..
            }) => s.clone(),
            _ => "rule-based".to_string(),
        };
        let system = match &a.system {
            Some(Expr {
                kind: ExprKind::Str(s),
                ..
            }) => s.clone(),
            _ => format!("You are agent {}.", a.name),
        };
        let mut max_turns = 16i64;
        let mut max_tokens = 4096i64;
        for al in &a.allows {
            if let ExprKind::Int(n) = al.value.kind {
                match al.key.as_str() {
                    "max_turns" => max_turns = n,
                    "max_tokens" => max_tokens = n,
                    _ => {}
                }
            }
        }

        let mut ask_fn = None;
        let mut tell_fn = None;
        for h in &a.handlers {
            let mut fb = FnBuilder::new(format!("{}::{}", a.name, h.name), h.params.len(), false);
            for p in &h.params {
                fb.alloc_local(p.name.clone());
            }
            self.compile_block(&mut fb, &h.body, true)?;
            fb.emit(Op::Return, h.span.line);
            let fidx = self.alloc_synth_fn(fb.finish());
            match h.mode {
                MessageMode::Ask => ask_fn = Some(fidx),
                MessageMode::Tell => tell_fn = Some(fidx),
            }
        }

        Ok(CompiledAgent {
            name: a.name.clone(),
            model,
            system,
            needs: a.needs.clone(),
            max_turns,
            max_tokens,
            ask_fn,
            tell_fn,
        })
    }

    fn compile_block(
        &mut self,
        fb: &mut FnBuilder,
        block: &Block,
        produce_value: bool,
    ) -> Result<(), CompileError> {
        fb.push_scope();
        for stmt in &block.stmts {
            self.compile_stmt(fb, stmt)?;
        }
        if let Some(tail) = &block.tail {
            self.compile_expr(fb, tail)?;
            if !produce_value {
                fb.emit(Op::Pop, tail.span.line);
            }
        } else if produce_value {
            let u = self.add_const(ConstVal::Unit);
            fb.emit(Op::LoadConst(u), block.span.line);
        }
        fb.pop_scope();
        Ok(())
    }

    fn compile_stmt(&mut self, fb: &mut FnBuilder, stmt: &Stmt) -> Result<(), CompileError> {
        match stmt {
            Stmt::Let { name, value, span, .. } => {
                self.compile_expr(fb, value)?;
                let slot = fb.alloc_local(name.clone());
                fb.emit(Op::StoreLocal(slot), span.line);
            }
            Stmt::Assign {
                target,
                op,
                value,
                span,
            } => {
                if let ExprKind::Ident(name) = &target.kind {
                    let slot = fb.lookup_local(name).ok_or_else(|| CompileError {
                        message: format!("undefined local `{name}`"),
                    })?;
                    match op {
                        AssignOp::Assign => {
                            self.compile_expr(fb, value)?;
                            fb.emit(Op::StoreLocal(slot), span.line);
                        }
                        AssignOp::AddAssign => {
                            fb.emit(Op::LoadLocal(slot), span.line);
                            self.compile_expr(fb, value)?;
                            fb.emit(Op::Add, span.line);
                            fb.emit(Op::StoreLocal(slot), span.line);
                        }
                        AssignOp::SubAssign => {
                            fb.emit(Op::LoadLocal(slot), span.line);
                            self.compile_expr(fb, value)?;
                            fb.emit(Op::Sub, span.line);
                            fb.emit(Op::StoreLocal(slot), span.line);
                        }
                    }
                }
            }
            Stmt::While { cond, body, span } => {
                let loop_start = fb.code.len();
                self.compile_expr(fb, cond)?;
                let exit_jump = fb.emit(Op::JumpIfFalse(0), span.line);
                self.compile_block(fb, body, false)?;
                fb.emit(Op::Jump(loop_start), span.line);
                let after = fb.code.len();
                fb.patch_jump(exit_jump, after);
            }
            Stmt::For {
                var,
                iter,
                body,
                span,
            } => {
                self.compile_expr(fb, iter)?;
                let iter_slot = fb.alloc_temp();
                fb.emit(Op::StoreLocal(iter_slot), span.line);
                let idx_slot = fb.alloc_temp();
                let zero = self.add_const(ConstVal::Int(0));
                fb.emit(Op::LoadConst(zero), span.line);
                fb.emit(Op::StoreLocal(idx_slot), span.line);

                let loop_start = fb.code.len();
                fb.emit(Op::LoadLocal(idx_slot), span.line);
                fb.emit(Op::LoadLocal(iter_slot), span.line);
                fb.emit(Op::CallBuiltin("len".into(), 1), span.line);
                fb.emit(Op::Lt, span.line);
                let exit_jump = fb.emit(Op::JumpIfFalse(0), span.line);

                fb.push_scope();
                let var_slot = fb.alloc_local(var.clone());
                fb.emit(Op::LoadLocal(iter_slot), span.line);
                fb.emit(Op::LoadLocal(idx_slot), span.line);
                fb.emit(Op::GetIndex, span.line);
                fb.emit(Op::StoreLocal(var_slot), span.line);

                self.compile_block(fb, body, false)?;
                fb.pop_scope();

                // idx += 1
                let one = self.add_const(ConstVal::Int(1));
                fb.emit(Op::LoadLocal(idx_slot), span.line);
                fb.emit(Op::LoadConst(one), span.line);
                fb.emit(Op::Add, span.line);
                fb.emit(Op::StoreLocal(idx_slot), span.line);

                fb.emit(Op::Jump(loop_start), span.line);
                let after = fb.code.len();
                fb.patch_jump(exit_jump, after);
            }
            Stmt::Return { value, span } => {
                if let Some(v) = value {
                    self.compile_expr(fb, v)?;
                } else {
                    let u = self.add_const(ConstVal::Unit);
                    fb.emit(Op::LoadConst(u), span.line);
                }
                fb.emit(Op::Return, span.line);
            }
            Stmt::Assert {
                cond,
                message,
                span,
            } => {
                self.compile_expr(fb, cond)?;
                let has_msg = if let Some(m) = message {
                    self.compile_expr(fb, m)?;
                    true
                } else {
                    false
                };
                fb.emit(Op::Assert(has_msg), span.line);
            }
            Stmt::Require {
                cond,
                message,
                span,
            } => {
                self.compile_expr(fb, cond)?;
                let has_msg = if let Some(m) = message {
                    self.compile_expr(fb, m)?;
                    true
                } else {
                    false
                };
                fb.emit(Op::ContractCheck("require".into(), has_msg), span.line);
            }
            Stmt::Ensure {
                cond,
                message,
                span,
            } => {
                self.compile_expr(fb, cond)?;
                let has_msg = if let Some(m) = message {
                    self.compile_expr(fb, m)?;
                    true
                } else {
                    false
                };
                fb.emit(Op::ContractCheck("ensure".into(), has_msg), span.line);
            }
            Stmt::Expr { expr, span } => {
                self.compile_expr(fb, expr)?;
                fb.emit(Op::Pop, span.line);
            }
        }
        Ok(())
    }

    fn compile_expr(&mut self, fb: &mut FnBuilder, expr: &Expr) -> Result<(), CompileError> {
        let line = expr.span.line;
        match &expr.kind {
            ExprKind::Int(n) => {
                let c = self.add_const(ConstVal::Int(*n));
                fb.emit(Op::LoadConst(c), line);
            }
            ExprKind::Float(f) => {
                let c = self.add_const(ConstVal::Float(*f));
                fb.emit(Op::LoadConst(c), line);
            }
            ExprKind::Bool(b) => {
                let c = self.add_const(ConstVal::Bool(*b));
                fb.emit(Op::LoadConst(c), line);
            }
            ExprKind::Str(s) => {
                let c = self.add_const(ConstVal::Str(s.clone()));
                fb.emit(Op::LoadConst(c), line);
            }
            ExprKind::InterpStr(parts) => {
                for part in parts {
                    match part {
                        StrPart::Literal(s) => {
                            let c = self.add_const(ConstVal::Str(s.clone()));
                            fb.emit(Op::LoadConst(c), line);
                        }
                        StrPart::Expr(e) => self.compile_expr(fb, e)?,
                    }
                }
                fb.emit(Op::ConcatStr(parts.len()), line);
            }
            ExprKind::SelfRef => {
                if let Some(slot) = fb.lookup_local("self") {
                    fb.emit(Op::LoadLocal(slot), line);
                } else {
                    let u = self.add_const(ConstVal::Unit);
                    fb.emit(Op::LoadConst(u), line);
                }
            }
            ExprKind::Ident(name) => {
                let slot = fb.lookup_local(name).ok_or_else(|| CompileError {
                    message: format!("undefined local `{name}`"),
                })?;
                fb.emit(Op::LoadLocal(slot), line);
            }
            ExprKind::List(items) => {
                for item in items {
                    self.compile_expr(fb, item)?;
                }
                fb.emit(Op::MakeList(items.len()), line);
            }
            ExprKind::Map(entries) => {
                for (k, v) in entries {
                    self.compile_expr(fb, k)?;
                    self.compile_expr(fb, v)?;
                }
                fb.emit(Op::MakeMap(entries.len()), line);
            }
            ExprKind::StructInit { name, fields } => {
                let mut fnames = Vec::with_capacity(fields.len());
                for f in fields {
                    self.compile_expr(fb, &f.value)?;
                    fnames.push(f.name.clone());
                }
                fb.emit(Op::MakeStruct(name.clone(), fnames), line);
            }
            ExprKind::Unary { op, expr: inner } => {
                self.compile_expr(fb, inner)?;
                match op {
                    UnaryOp::Neg => fb.emit(Op::Neg, line),
                    UnaryOp::Not => fb.emit(Op::Not, line),
                };
            }
            ExprKind::Binary { op, left, right } => {
                match op {
                    BinOp::Pipe => {
                        match &right.kind {
                            ExprKind::Ident(fn_name) => {
                                self.compile_expr(fb, left)?;
                                self.emit_call_name(fb, fn_name, 1, line)?;
                            }
                            ExprKind::Call { callee, args } => {
                                self.compile_expr(fb, left)?;
                                for a in args {
                                    self.compile_expr(fb, a)?;
                                }
                                if let ExprKind::Ident(fn_name) = &callee.kind {
                                    self.emit_call_name(fb, fn_name, args.len() + 1, line)?;
                                } else {
                                    return Err(CompileError {
                                        message: "unsupported pipe target".into(),
                                    });
                                }
                            }
                            _ => {
                                return Err(CompileError {
                                    message: "right side of `|>` must be a function or call".into(),
                                });
                            }
                        }
                    }
                    BinOp::And => {
                        self.compile_expr(fb, left)?;
                        fb.emit(Op::Dup, line);
                        let j = fb.emit(Op::JumpIfFalse(0), line);
                        fb.emit(Op::Pop, line);
                        self.compile_expr(fb, right)?;
                        let end = fb.code.len();
                        fb.patch_jump(j, end);
                    }
                    BinOp::Or => {
                        self.compile_expr(fb, left)?;
                        fb.emit(Op::Dup, line);
                        let j = fb.emit(Op::JumpIfTrue(0), line);
                        fb.emit(Op::Pop, line);
                        self.compile_expr(fb, right)?;
                        let end = fb.code.len();
                        fb.patch_jump(j, end);
                    }
                    _ => {
                        self.compile_expr(fb, left)?;
                        self.compile_expr(fb, right)?;
                        let op_code = match op {
                            BinOp::Add => Op::Add,
                            BinOp::Sub => Op::Sub,
                            BinOp::Mul => Op::Mul,
                            BinOp::Div => Op::Div,
                            BinOp::Mod => Op::Mod,
                            BinOp::Eq => Op::Eq,
                            BinOp::Ne => Op::Ne,
                            BinOp::Lt => Op::Lt,
                            BinOp::Le => Op::Le,
                            BinOp::Gt => Op::Gt,
                            BinOp::Ge => Op::Ge,
                            BinOp::Range => Op::MakeRange,
                            BinOp::And | BinOp::Or | BinOp::Pipe => unreachable!(),
                        };
                        fb.emit(op_code, line);
                    }
                }
            }
            ExprKind::Call { callee, args } => {
                match &callee.kind {
                    ExprKind::Ident(name) => {
                        for a in args {
                            self.compile_expr(fb, a)?;
                        }
                        self.emit_call_name(fb, name, args.len(), line)?;
                    }
                    ExprKind::Field { object, field } => {
                        if let ExprKind::Ident(mod_name) = &object.kind {
                            if self.module.enums.contains(mod_name) {
                                for a in args {
                                    self.compile_expr(fb, a)?;
                                }
                                fb.emit(
                                    Op::MakeEnum(mod_name.clone(), field.clone(), args.len()),
                                    line,
                                );
                                return Ok(());
                            }
                            for a in args {
                                self.compile_expr(fb, a)?;
                            }
                            fb.emit(
                                Op::CallModule(mod_name.clone(), field.clone(), args.len()),
                                line,
                            );
                        } else {
                            return Err(CompileError {
                                message: "unsupported method call target".into(),
                            });
                        }
                    }
                    _ => {
                        return Err(CompileError {
                            message: "unsupported call target".into(),
                        });
                    }
                }
            }
            ExprKind::Field { object, field } => {
                if let ExprKind::Ident(mod_name) = &object.kind {
                    if self.module.enums.contains(mod_name) {
                        fb.emit(Op::MakeEnum(mod_name.clone(), field.clone(), 0), line);
                        return Ok(());
                    }
                }
                self.compile_expr(fb, object)?;
                fb.emit(Op::GetField(field.clone()), line);
            }
            ExprKind::Index { object, index } => {
                self.compile_expr(fb, object)?;
                self.compile_expr(fb, index)?;
                fb.emit(Op::GetIndex, line);
            }
            ExprKind::If {
                cond,
                then_block,
                else_block,
            } => {
                self.compile_expr(fb, cond)?;
                let j_else = fb.emit(Op::JumpIfFalse(0), line);
                self.compile_block(fb, then_block, true)?;
                let j_end = fb.emit(Op::Jump(0), line);
                let else_start = fb.code.len();
                fb.patch_jump(j_else, else_start);
                if let Some(eb) = else_block {
                    self.compile_block(fb, eb, true)?;
                } else {
                    let u = self.add_const(ConstVal::Unit);
                    fb.emit(Op::LoadConst(u), line);
                }
                let end = fb.code.len();
                fb.patch_jump(j_end, end);
            }
            ExprKind::Match { scrutinee, arms } => {
                self.compile_expr(fb, scrutinee)?;
                let scr_slot = fb.alloc_temp();
                fb.emit(Op::StoreLocal(scr_slot), line);
                let mut end_jumps = Vec::new();
                for arm in arms {
                    let fail_jump = self.compile_pattern_check(fb, scr_slot, &arm.pattern, line)?;
                    fb.push_scope();
                    self.compile_pattern_bind(fb, scr_slot, &arm.pattern, line);
                    self.compile_expr(fb, &arm.body)?;
                    fb.pop_scope();
                    end_jumps.push(fb.emit(Op::Jump(0), line));
                    if let Some(fj) = fail_jump {
                        let next_arm = fb.code.len();
                        fb.patch_jump(fj, next_arm);
                    }
                }
                let u = self.add_const(ConstVal::Unit);
                fb.emit(Op::LoadConst(u), line);
                let end = fb.code.len();
                for ej in end_jumps {
                    fb.patch_jump(ej, end);
                }
            }
            ExprKind::Block(b) => {
                self.compile_block(fb, b, true)?;
            }
            ExprKind::Spawn { agent, init_fields } => {
                for f in init_fields {
                    let kc = self.add_const(ConstVal::Str(f.name.clone()));
                    fb.emit(Op::LoadConst(kc), line);
                    self.compile_expr(fb, &f.value)?;
                }
                fb.emit(Op::SpawnAgent(agent.clone(), init_fields.len()), line);
            }
            ExprKind::Ask { target, payload } => {
                self.compile_expr(fb, target)?;
                self.compile_expr(fb, payload)?;
                fb.emit(Op::AskAgent, line);
            }
            ExprKind::Tell { target, payload } => {
                self.compile_expr(fb, target)?;
                self.compile_expr(fb, payload)?;
                fb.emit(Op::TellAgent, line);
            }
            ExprKind::Parallel { branches } => {
                let is_named = branches.iter().all(|(l, _)| l.is_some());
                let captures = fb.all_visible_locals();
                let cap_count = captures.len();
                let mut compiled_branches = Vec::with_capacity(branches.len());

                for (label, br_expr) in branches {
                    for (_, slot) in &captures {
                        fb.emit(Op::LoadLocal(*slot), line);
                    }
                    let fidx = self.compile_captured_expr(br_expr, &captures)?;
                    compiled_branches.push((label.clone(), fidx, cap_count));
                }
                fb.emit(
                    Op::RunParallel {
                        branches: compiled_branches,
                        is_named,
                    },
                    line,
                );
            }
            ExprKind::Race { branches } => {
                let captures = fb.all_visible_locals();
                let cap_count = captures.len();
                let mut compiled_branches = Vec::with_capacity(branches.len());

                for (label, br_expr) in branches {
                    for (_, slot) in &captures {
                        fb.emit(Op::LoadLocal(*slot), line);
                    }
                    let fidx = self.compile_captured_expr(br_expr, &captures)?;
                    compiled_branches.push((label.clone(), fidx, cap_count));
                }
                fb.emit(
                    Op::RunRace {
                        branches: compiled_branches,
                    },
                    line,
                );
            }
            ExprKind::Retry { attempts, body } => {
                let captures = fb.all_visible_locals();
                let cap_count = captures.len();
                self.compile_expr(fb, attempts)?;
                for (_, slot) in &captures {
                    fb.emit(Op::LoadLocal(*slot), line);
                }
                let fidx = self.compile_captured_block(body, &captures)?;
                fb.emit(
                    Op::RunRetry {
                        body_fn: fidx,
                        capture_count: cap_count,
                    },
                    line,
                );
            }
            ExprKind::Consensus { quorum, branches } => {
                let captures = fb.all_visible_locals();
                let cap_count = captures.len();
                self.compile_expr(fb, quorum)?;
                let mut compiled_branches = Vec::with_capacity(branches.len());
                for (label, br_expr) in branches {
                    for (_, slot) in &captures {
                        fb.emit(Op::LoadLocal(*slot), line);
                    }
                    let fidx = self.compile_captured_expr(br_expr, &captures)?;
                    compiled_branches.push((label.clone(), fidx, cap_count));
                }
                fb.emit(
                    Op::RunConsensus {
                        branches: compiled_branches,
                    },
                    line,
                );
            }
            ExprKind::Provide { bindings, body } => {
                let mut caps = Vec::with_capacity(bindings.len());
                for b in bindings {
                    self.compile_expr(fb, &b.provider)?;
                    caps.push(b.capability.clone());
                }
                fb.emit(Op::PushProvide(caps), line);
                self.compile_block(fb, body, true)?;
                fb.emit(Op::PopProvide, line);
            }
        }
        Ok(())
    }

    fn compile_captured_expr(
        &mut self,
        expr: &Expr,
        captures: &[(String, usize)],
    ) -> Result<usize, CompileError> {
        self.synth_counter += 1;
        let mut sub = FnBuilder::new(
            format!("__branch_{}", self.synth_counter),
            captures.len(),
            false,
        );
        for (name, _) in captures {
            sub.alloc_local(name.clone());
        }
        self.compile_expr(&mut sub, expr)?;
        sub.emit(Op::Return, expr.span.line);
        Ok(self.alloc_synth_fn(sub.finish()))
    }

    fn compile_captured_block(
        &mut self,
        block: &Block,
        captures: &[(String, usize)],
    ) -> Result<usize, CompileError> {
        self.synth_counter += 1;
        let mut sub = FnBuilder::new(
            format!("__retry_{}", self.synth_counter),
            captures.len(),
            false,
        );
        for (name, _) in captures {
            sub.alloc_local(name.clone());
        }
        self.compile_block(&mut sub, block, true)?;
        sub.emit(Op::Return, block.span.line);
        Ok(self.alloc_synth_fn(sub.finish()))
    }

    fn emit_call_name(
        &mut self,
        fb: &mut FnBuilder,
        name: &str,
        argc: usize,
        line: usize,
    ) -> Result<(), CompileError> {
        if let Some(&fidx) = self.module.fn_indices.get(name) {
            fb.emit(Op::CallFn(fidx, argc), line);
            Ok(())
        } else if self.builtins.contains(name) {
            fb.emit(Op::CallBuiltin(name.to_string(), argc), line);
            Ok(())
        } else {
            Err(CompileError {
                message: format!("undefined function `{name}`"),
            })
        }
    }

    fn compile_pattern_check(
        &mut self,
        fb: &mut FnBuilder,
        scr_slot: usize,
        pat: &Pattern,
        line: usize,
    ) -> Result<Option<usize>, CompileError> {
        match pat {
            Pattern::Wildcard(_) | Pattern::Ident(_, _) => Ok(None),
            Pattern::Int(n, _) => {
                fb.emit(Op::LoadLocal(scr_slot), line);
                let c = self.add_const(ConstVal::Int(*n));
                fb.emit(Op::LoadConst(c), line);
                fb.emit(Op::Eq, line);
                Ok(Some(fb.emit(Op::JumpIfFalse(0), line)))
            }
            Pattern::Bool(b, _) => {
                fb.emit(Op::LoadLocal(scr_slot), line);
                let c = self.add_const(ConstVal::Bool(*b));
                fb.emit(Op::LoadConst(c), line);
                fb.emit(Op::Eq, line);
                Ok(Some(fb.emit(Op::JumpIfFalse(0), line)))
            }
            Pattern::Str(s, _) => {
                fb.emit(Op::LoadLocal(scr_slot), line);
                let c = self.add_const(ConstVal::Str(s.clone()));
                fb.emit(Op::LoadConst(c), line);
                fb.emit(Op::Eq, line);
                Ok(Some(fb.emit(Op::JumpIfFalse(0), line)))
            }
            Pattern::Variant { name, .. } => {
                let mut parts = name.splitn(2, "::");
                let enum_name = parts.next().unwrap_or("").to_string();
                let var_name = parts.next().unwrap_or(&enum_name).to_string();
                fb.emit(Op::LoadLocal(scr_slot), line);
                fb.emit(Op::IsVariant(enum_name, var_name), line);
                Ok(Some(fb.emit(Op::JumpIfFalse(0), line)))
            }
        }
    }

    fn compile_pattern_bind(
        &mut self,
        fb: &mut FnBuilder,
        scr_slot: usize,
        pat: &Pattern,
        line: usize,
    ) {
        match pat {
            Pattern::Ident(name, _) => {
                let slot = fb.alloc_local(name.clone());
                fb.emit(Op::LoadLocal(scr_slot), line);
                fb.emit(Op::StoreLocal(slot), line);
            }
            Pattern::Variant { bindings, .. } => {
                if !bindings.is_empty() {
                    fb.emit(Op::LoadLocal(scr_slot), line);
                    fb.emit(Op::UnpackVariant(bindings.len()), line);
                    // UnpackVariant pushes bindings in reverse so popping assigns left-to-right
                    for b in bindings {
                        if let Pattern::Ident(vname, _) = b {
                            let slot = fb.alloc_local(vname.clone());
                            fb.emit(Op::StoreLocal(slot), line);
                        } else {
                            fb.emit(Op::Pop, line);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}
