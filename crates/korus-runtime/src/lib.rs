use korus_bytecode::{CompiledModule, ConstVal, Op};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Unit,
    List(Vec<Value>),
    Map(BTreeMap<String, Value>),
    Struct {
        name: String,
        fields: BTreeMap<String, Value>,
    },
    Enum {
        enum_name: String,
        variant: String,
        fields: Vec<Value>,
    },
    AgentHandle(usize),
    Provider(ProviderSpec),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Int(n) => write!(f, "{n}"),
            Value::Float(x) => write!(f, "{x}"),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Str(s) => write!(f, "{s}"),
            Value::Unit => write!(f, "()"),
            Value::List(items) => {
                let parts: Vec<String> = items.iter().map(|v| v.to_string()).collect();
                write!(f, "[{}]", parts.join(", "))
            }
            Value::Map(map) => {
                let parts: Vec<String> = map.iter().map(|(k, v)| format!("{k}: {v}")).collect();
                write!(f, "[{}]", parts.join(", "))
            }
            Value::Struct { name, fields } => {
                let parts: Vec<String> = fields.iter().map(|(k, v)| format!("{k}: {v}")).collect();
                write!(f, "{name} {{ {} }}", parts.join(", "))
            }
            Value::Enum {
                enum_name,
                variant,
                fields,
            } => {
                if fields.is_empty() {
                    write!(f, "{enum_name}::{variant}")
                } else {
                    let parts: Vec<String> = fields.iter().map(|v| v.to_string()).collect();
                    write!(f, "{enum_name}::{variant}({})", parts.join(", "))
                }
            }
            Value::AgentHandle(id) => write!(f, "<Agent#{id}>"),
            Value::Provider(p) => write!(f, "<Provider:{p:?}>"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ProviderSpec {
    LlmScripted(Arc<Mutex<VecDeque<String>>>),
    LlmRuleBased,
    LlmEcho,
    LlmHttp { url: String, model: String },
    FsMemory(Arc<Mutex<HashMap<String, String>>>),
    FsDisk(PathBuf),
    ClockFixed(i64),
    ClockSystem,
    TraceDefault,
}

impl PartialEq for ProviderSpec {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::LlmScripted(a), Self::LlmScripted(b)) => Arc::ptr_eq(a, b),
            (Self::LlmRuleBased, Self::LlmRuleBased) => true,
            (Self::LlmEcho, Self::LlmEcho) => true,
            (Self::LlmHttp { url: u1, model: m1 }, Self::LlmHttp { url: u2, model: m2 }) => {
                u1 == u2 && m1 == m2
            }
            (Self::FsMemory(a), Self::FsMemory(b)) => Arc::ptr_eq(a, b),
            (Self::FsDisk(a), Self::FsDisk(b)) => a == b,
            (Self::ClockFixed(a), Self::ClockFixed(b)) => a == b,
            (Self::ClockSystem, Self::ClockSystem) => true,
            (Self::TraceDefault, Self::TraceDefault) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TraceEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: String,
    pub actor: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct AgentInstance {
    pub id: usize,
    pub name: String,
    pub model: String,
    pub system: String,
    pub max_turns: i64,
    pub turns_used: i64,
    pub history: Vec<(String, String)>,
    pub state: BTreeMap<String, Value>,
    pub ask_fn: Option<usize>,
    pub tell_fn: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct RuntimeError {
    pub message: String,
    pub line: usize,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "runtime error at line {}: {}", self.line, self.message)
        } else {
            write!(f, "runtime error: {}", self.message)
        }
    }
}

impl std::error::Error for RuntimeError {}

#[derive(Clone)]
pub struct CapabilityFrame {
    pub llm: ProviderSpec,
    pub fs: ProviderSpec,
    pub clock: ProviderSpec,
}

impl Default for CapabilityFrame {
    fn default() -> Self {
        Self {
            llm: ProviderSpec::LlmRuleBased,
            fs: ProviderSpec::FsMemory(Arc::new(Mutex::new(HashMap::new()))),
            clock: ProviderSpec::ClockSystem,
        }
    }
}

pub struct SharedEngine {
    pub module: Arc<CompiledModule>,
    pub agents: Mutex<Vec<AgentInstance>>,
    pub trace: Mutex<Vec<TraceEvent>>,
    pub stdout: Mutex<Vec<String>>,
    pub seq: AtomicU64,
}

impl SharedEngine {
    pub fn new(module: CompiledModule) -> Arc<Self> {
        Arc::new(Self {
            module: Arc::new(module),
            agents: Mutex::new(Vec::new()),
            trace: Mutex::new(Vec::new()),
            stdout: Mutex::new(Vec::new()),
            seq: AtomicU64::new(1),
        })
    }

    pub fn record(&self, kind: &str, actor: &str, detail: impl Into<String>) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        self.trace.lock().unwrap().push(TraceEvent {
            seq,
            timestamp_ms: ts,
            kind: kind.to_string(),
            actor: actor.to_string(),
            detail: detail.into(),
        });
    }

    pub fn export_trace_json(&self) -> String {
        let events = self.trace.lock().unwrap();
        let mut out = String::from("[\n");
        for (i, ev) in events.iter().enumerate() {
            let comma = if i + 1 < events.len() { "," } else { "" };
            out.push_str(&format!(
                "  {{\"seq\": {}, \"timestamp_ms\": {}, \"kind\": \"{}\", \"actor\": \"{}\", \"detail\": \"{}\"}}{}\n",
                ev.seq,
                ev.timestamp_ms,
                escape_json(&ev.kind),
                escape_json(&ev.actor),
                escape_json(&ev.detail),
                comma
            ));
        }
        out.push(']');
        out
    }
}

pub struct Vm {
    pub engine: Arc<SharedEngine>,
    pub cap_stack: Vec<CapabilityFrame>,
}

impl Vm {
    pub fn new(module: CompiledModule) -> Self {
        Self {
            engine: SharedEngine::new(module),
            cap_stack: vec![CapabilityFrame::default()],
        }
    }

    pub fn with_shared(engine: Arc<SharedEngine>, cap_stack: Vec<CapabilityFrame>) -> Self {
        Self { engine, cap_stack }
    }

    fn current_caps(&self) -> &CapabilityFrame {
        self.cap_stack.last().expect("capability stack non-empty")
    }

    pub fn run_function(&mut self, name: &str, args: Vec<Value>) -> Result<Value, RuntimeError> {
        let fidx = *self
            .engine
            .module
            .fn_indices
            .get(name)
            .ok_or_else(|| RuntimeError {
                message: format!("function `{name}` not found"),
                line: 0,
            })?;
        self.exec_fn(fidx, args)
    }

    pub fn run_tests(&mut self) -> Vec<(String, Result<(), RuntimeError>)> {
        let tests = self.engine.module.tests.clone();
        let mut results = Vec::with_capacity(tests.len());
        for (name, fidx) in tests {
            self.engine.record("test_start", &name, "starting test");
            let res = self.exec_fn(fidx, Vec::new()).map(|_| ());
            match &res {
                Ok(()) => self.engine.record("test_pass", &name, "passed"),
                Err(e) => self.engine.record("test_fail", &name, &e.message),
            }
            results.push((name, res));
        }
        results
    }

    pub fn exec_fn(&mut self, fn_idx: usize, args: Vec<Value>) -> Result<Value, RuntimeError> {
        let func = self.engine.module.functions[fn_idx].clone();
        if args.len() != func.arity {
            return Err(RuntimeError {
                message: format!(
                    "function `{}` expected {} args, got {}",
                    func.name,
                    func.arity,
                    args.len()
                ),
                line: 0,
            });
        }
        let mut locals = vec![Value::Unit; func.locals_count.max(args.len())];
        for (i, v) in args.into_iter().enumerate() {
            locals[i] = v;
        }
        let mut stack: Vec<Value> = Vec::new();
        let mut ip = 0usize;

        while ip < func.code.len() {
            let line = func.lines.get(ip).copied().unwrap_or(0);
            let op = &func.code[ip];
            ip += 1;

            match op {
                Op::LoadConst(cidx) => {
                    let val = match &self.engine.module.constants[*cidx] {
                        ConstVal::Int(n) => Value::Int(*n),
                        ConstVal::Float(f) => Value::Float(*f),
                        ConstVal::Bool(b) => Value::Bool(*b),
                        ConstVal::Str(s) => Value::Str(s.clone()),
                        ConstVal::Unit => Value::Unit,
                    };
                    stack.push(val);
                }
                Op::LoadLocal(slot) => {
                    stack.push(locals[*slot].clone());
                }
                Op::StoreLocal(slot) => {
                    let v = pop(&mut stack, line)?;
                    if *slot >= locals.len() {
                        locals.resize(*slot + 1, Value::Unit);
                    }
                    locals[*slot] = v;
                }
                Op::Pop => {
                    pop(&mut stack, line)?;
                }
                Op::Dup => {
                    let v = stack.last().cloned().ok_or_else(|| RuntimeError {
                        message: "stack underflow on Dup".into(),
                        line,
                    })?;
                    stack.push(v);
                }
                Op::Add => {
                    let b = pop(&mut stack, line)?;
                    let a = pop(&mut stack, line)?;
                    stack.push(eval_add(a, b, line)?);
                }
                Op::Sub => {
                    let b = pop(&mut stack, line)?;
                    let a = pop(&mut stack, line)?;
                    stack.push(eval_num_op(a, b, line, |x, y| x - y, |x, y| x - y)?);
                }
                Op::Mul => {
                    let b = pop(&mut stack, line)?;
                    let a = pop(&mut stack, line)?;
                    stack.push(eval_num_op(a, b, line, |x, y| x * y, |x, y| x * y)?);
                }
                Op::Div => {
                    let b = pop(&mut stack, line)?;
                    let a = pop(&mut stack, line)?;
                    match (&a, &b) {
                        (Value::Int(x), Value::Int(y)) => {
                            if *y == 0 {
                                return Err(RuntimeError {
                                    message: "division by zero".into(),
                                    line,
                                });
                            }
                            stack.push(Value::Int(x / y));
                        }
                        _ => stack.push(eval_num_op(a, b, line, |x, y| x / y, |x, y| x / y)?),
                    }
                }
                Op::Mod => {
                    let b = pop(&mut stack, line)?;
                    let a = pop(&mut stack, line)?;
                    match (a, b) {
                        (Value::Int(x), Value::Int(y)) if y != 0 => stack.push(Value::Int(x % y)),
                        _ => {
                            return Err(RuntimeError {
                                message: "invalid operands for `%`".into(),
                                line,
                            })
                        }
                    }
                }
                Op::Neg => {
                    let a = pop(&mut stack, line)?;
                    match a {
                        Value::Int(n) => stack.push(Value::Int(-n)),
                        Value::Float(f) => stack.push(Value::Float(-f)),
                        _ => {
                            return Err(RuntimeError {
                                message: "invalid operand for unary `-`".into(),
                                line,
                            })
                        }
                    }
                }
                Op::Not => {
                    let a = pop(&mut stack, line)?;
                    match a {
                        Value::Bool(b) => stack.push(Value::Bool(!b)),
                        _ => {
                            return Err(RuntimeError {
                                message: "invalid operand for `!`".into(),
                                line,
                            })
                        }
                    }
                }
                Op::Eq => {
                    let b = pop(&mut stack, line)?;
                    let a = pop(&mut stack, line)?;
                    stack.push(Value::Bool(a == b));
                }
                Op::Ne => {
                    let b = pop(&mut stack, line)?;
                    let a = pop(&mut stack, line)?;
                    stack.push(Value::Bool(a != b));
                }
                Op::Lt => {
                    let b = pop(&mut stack, line)?;
                    let a = pop(&mut stack, line)?;
                    stack.push(Value::Bool(eval_cmp(a, b, line)? < 0));
                }
                Op::Le => {
                    let b = pop(&mut stack, line)?;
                    let a = pop(&mut stack, line)?;
                    stack.push(Value::Bool(eval_cmp(a, b, line)? <= 0));
                }
                Op::Gt => {
                    let b = pop(&mut stack, line)?;
                    let a = pop(&mut stack, line)?;
                    stack.push(Value::Bool(eval_cmp(a, b, line)? > 0));
                }
                Op::Ge => {
                    let b = pop(&mut stack, line)?;
                    let a = pop(&mut stack, line)?;
                    stack.push(Value::Bool(eval_cmp(a, b, line)? >= 0));
                }
                Op::ConcatStr(n) => {
                    let mut parts = pop_n(&mut stack, *n, line)?;
                    let mut s = String::new();
                    for p in parts.drain(..) {
                        s.push_str(&p.to_string());
                    }
                    stack.push(Value::Str(s));
                }
                Op::MakeList(n) => {
                    let items = pop_n(&mut stack, *n, line)?;
                    stack.push(Value::List(items));
                }
                Op::MakeMap(n) => {
                    let vals = pop_n(&mut stack, *n * 2, line)?;
                    let mut map = BTreeMap::new();
                    for pair in vals.chunks_exact(2) {
                        map.insert(pair[0].to_string(), pair[1].clone());
                    }
                    stack.push(Value::Map(map));
                }
                Op::MakeStruct(name, fnames) => {
                    let vals = pop_n(&mut stack, fnames.len(), line)?;
                    let mut fields = BTreeMap::new();
                    for (k, v) in fnames.iter().zip(vals.into_iter()) {
                        fields.insert(k.clone(), v);
                    }
                    stack.push(Value::Struct {
                        name: name.clone(),
                        fields,
                    });
                }
                Op::MakeEnum(enum_name, variant, arity) => {
                    let fields = pop_n(&mut stack, *arity, line)?;
                    stack.push(Value::Enum {
                        enum_name: enum_name.clone(),
                        variant: variant.clone(),
                        fields,
                    });
                }
                Op::GetField(field) => {
                    let obj = pop(&mut stack, line)?;
                    match obj {
                        Value::Struct { fields, name } => {
                            let val = fields.get(field).cloned().ok_or_else(|| RuntimeError {
                                message: format!("struct `{name}` missing field `{field}`"),
                                line,
                            })?;
                            stack.push(val);
                        }
                        Value::Map(map) => {
                            let val = map.get(field).cloned().unwrap_or(Value::Unit);
                            stack.push(val);
                        }
                        other => {
                            return Err(RuntimeError {
                                message: format!("cannot access field `{field}` on {other}"),
                                line,
                            })
                        }
                    }
                }
                Op::GetIndex => {
                    let idx = pop(&mut stack, line)?;
                    let obj = pop(&mut stack, line)?;
                    match (obj, idx) {
                        (Value::List(items), Value::Int(i)) => {
                            if i < 0 || (i as usize) >= items.len() {
                                return Err(RuntimeError {
                                    message: format!("list index {i} out of bounds (len={})", items.len()),
                                    line,
                                });
                            }
                            stack.push(items[i as usize].clone());
                        }
                        (Value::Map(map), key) => {
                            let k = key.to_string();
                            let val = map.get(&k).cloned().ok_or_else(|| RuntimeError {
                                message: format!("map key `{k}` not found"),
                                line,
                            })?;
                            stack.push(val);
                        }
                        (other, idx) => {
                            return Err(RuntimeError {
                                message: format!("cannot index {other} with {idx}"),
                                line,
                            })
                        }
                    }
                }
                Op::MakeRange => {
                    let end = pop(&mut stack, line)?;
                    let start = pop(&mut stack, line)?;
                    match (start, end) {
                        (Value::Int(s), Value::Int(e)) => {
                            let list: Vec<Value> = (s..e).map(Value::Int).collect();
                            stack.push(Value::List(list));
                        }
                        _ => {
                            return Err(RuntimeError {
                                message: "range bounds must be Int".into(),
                                line,
                            })
                        }
                    }
                }
                Op::Jump(target) => {
                    ip = *target;
                }
                Op::JumpIfFalse(target) => {
                    let cond = pop(&mut stack, line)?;
                    if let Value::Bool(b) = cond {
                        if !b {
                            ip = *target;
                        }
                    } else {
                        return Err(RuntimeError {
                            message: format!("expected Bool condition, got {cond}"),
                            line,
                        });
                    }
                }
                Op::JumpIfTrue(target) => {
                    let cond = pop(&mut stack, line)?;
                    if let Value::Bool(b) = cond {
                        if b {
                            ip = *target;
                        }
                    } else {
                        return Err(RuntimeError {
                            message: format!("expected Bool condition, got {cond}"),
                            line,
                        });
                    }
                }
                Op::IsVariant(ename, vname) => {
                    let val = pop(&mut stack, line)?;
                    let matched = matches!(
                        val,
                        Value::Enum { ref enum_name, ref variant, .. }
                        if (ename.is_empty() || enum_name == ename) && variant == vname
                    );
                    stack.push(Value::Bool(matched));
                }
                Op::UnpackVariant(count) => {
                    let val = pop(&mut stack, line)?;
                    match val {
                        Value::Enum { fields, .. } => {
                            for i in (0..*count).rev() {
                                stack.push(fields.get(i).cloned().unwrap_or(Value::Unit));
                            }
                        }
                        _ => {
                            return Err(RuntimeError {
                                message: "expected Enum variant to unpack".into(),
                                line,
                            })
                        }
                    }
                }
                Op::CallFn(target_idx, argc) => {
                    let args = pop_n(&mut stack, *argc, line)?;
                    let ret = self.exec_fn(*target_idx, args)?;
                    stack.push(ret);
                }
                Op::CallBuiltin(name, argc) => {
                    let args = pop_n(&mut stack, *argc, line)?;
                    let ret = self.exec_builtin(name, args, line)?;
                    stack.push(ret);
                }
                Op::CallModule(module, method, argc) => {
                    let args = pop_n(&mut stack, *argc, line)?;
                    let ret = self.exec_module_call(module, method, args, line)?;
                    stack.push(ret);
                }
                Op::Return => {
                    return Ok(stack.pop().unwrap_or(Value::Unit));
                }
                Op::Assert(has_msg) => {
                    let msg = if *has_msg {
                        Some(pop(&mut stack, line)?.to_string())
                    } else {
                        None
                    };
                    let cond = pop(&mut stack, line)?;
                    match cond {
                        Value::Bool(true) => {}
                        Value::Bool(false) => {
                            let detail = msg.unwrap_or_else(|| "assertion failed".to_string());
                            self.engine.record("assertion_failed", &func.name, &detail);
                            return Err(RuntimeError {
                                message: detail,
                                line,
                            });
                        }
                        other => {
                            return Err(RuntimeError {
                                message: format!("assert condition must be Bool, got {other}"),
                                line,
                            })
                        }
                    }
                }
                Op::SpawnAgent(agent_name, field_count) => {
                    let pairs = pop_n(&mut stack, *field_count * 2, line)?;
                    let spec = self
                        .engine
                        .module
                        .agents
                        .get(agent_name)
                        .cloned()
                        .ok_or_else(|| RuntimeError {
                            message: format!("undeclared agent `{agent_name}`"),
                            line,
                        })?;
                    let mut state = BTreeMap::new();
                    for chunk in pairs.chunks_exact(2) {
                        state.insert(chunk[0].to_string(), chunk[1].clone());
                    }
                    let mut agents = self.engine.agents.lock().unwrap();
                    let id = agents.len();
                    agents.push(AgentInstance {
                        id,
                        name: spec.name.clone(),
                        model: spec.model.clone(),
                        system: spec.system.clone(),
                        max_turns: spec.max_turns,
                        turns_used: 0,
                        history: Vec::new(),
                        state,
                        ask_fn: spec.ask_fn,
                        tell_fn: spec.tell_fn,
                    });
                    self.engine.record(
                        "agent_spawn",
                        &spec.name,
                        format!("spawned Agent#{id} (model={}, max_turns={})", spec.model, spec.max_turns),
                    );
                    stack.push(Value::AgentHandle(id));
                }
                Op::AskAgent => {
                    let payload = pop(&mut stack, line)?;
                    let handle = pop(&mut stack, line)?;
                    let Value::AgentHandle(id) = handle else {
                        return Err(RuntimeError {
                            message: format!("`ask` target must be AgentHandle, got {handle}"),
                            line,
                        });
                    };
                    let reply = self.ask_agent(id, payload, line)?;
                    stack.push(reply);
                }
                Op::TellAgent => {
                    let payload = pop(&mut stack, line)?;
                    let handle = pop(&mut stack, line)?;
                    let Value::AgentHandle(id) = handle else {
                        return Err(RuntimeError {
                            message: format!("`tell` target must be AgentHandle, got {handle}"),
                            line,
                        });
                    };
                    self.tell_agent(id, payload, line)?;
                    stack.push(Value::Unit);
                }
                Op::PushProvide(caps) => {
                    let providers = pop_n(&mut stack, caps.len(), line)?;
                    let mut frame = self.current_caps().clone();
                    for (cap, pval) in caps.iter().zip(providers.into_iter()) {
                        let Value::Provider(spec) = pval else {
                            return Err(RuntimeError {
                                message: format!("`provide` binding for `{cap}` expects a Provider"),
                                line,
                            });
                        };
                        match cap.as_str() {
                            "Llm" => frame.llm = spec,
                            "Fs" => frame.fs = spec,
                            "Clock" => frame.clock = spec,
                            "Trace" => {}
                            other => {
                                return Err(RuntimeError {
                                    message: format!("unknown capability `{other}` in `provide`"),
                                    line,
                                })
                            }
                        }
                        self.engine
                            .record("provide_push", cap, "bound capability provider");
                    }
                    self.cap_stack.push(frame);
                }
                Op::PopProvide => {
                    if self.cap_stack.len() > 1 {
                        self.cap_stack.pop();
                    }
                }
                Op::RunParallel { branches, is_named } => {
                    let mut branch_args = Vec::with_capacity(branches.len());
                    for (label, fidx, cap_count) in branches {
                        let args = pop_n(&mut stack, *cap_count, line)?;
                        branch_args.push((label.clone(), *fidx, args));
                    }
                    // Popped in reverse order because branches pushed left-to-right
                    // Wait: compiler emitted args for branch 0, then branch 1...
                    // Wait: no! Look closely at compiler:
                    // compiler pushed branch 0's captures, then branch 1's captures!
                    // So popping from the top of stack pops branch N-1 first!
                    branch_args.reverse();

                    self.engine.record(
                        "parallel_start",
                        &func.name,
                        format!("spawning {} concurrent branches", branch_args.len()),
                    );

                    let engine = Arc::clone(&self.engine);
                    let cap_snapshot = self.cap_stack.clone();
                    let results: Vec<(Option<String>, Result<Value, RuntimeError>)> =
                        std::thread::scope(|s| {
                            let handles: Vec<_> = branch_args
                                .into_iter()
                                .map(|(label, fidx, args)| {
                                    let eng = Arc::clone(&engine);
                                    let caps = cap_snapshot.clone();
                                    s.spawn(move || {
                                        let mut sub_vm = Vm::with_shared(eng, caps);
                                        (label, sub_vm.exec_fn(fidx, args))
                                    })
                                })
                                .collect();
                            handles.into_iter().map(|h| h.join().unwrap()).collect()
                        });

                    if *is_named {
                        let mut map = BTreeMap::new();
                        for (idx, (label, res)) in results.into_iter().enumerate() {
                            let val = res?;
                            let key = label.unwrap_or_else(|| idx.to_string());
                            map.insert(key, val);
                        }
                        stack.push(Value::Map(map));
                    } else {
                        let mut list = Vec::new();
                        for (_, res) in results {
                            list.push(res?);
                        }
                        stack.push(Value::List(list));
                    }
                    self.engine.record("parallel_join", &func.name, "joined all branches");
                }
                Op::RunRace { branches } => {
                    let mut branch_args = Vec::with_capacity(branches.len());
                    for (label, fidx, cap_count) in branches {
                        let args = pop_n(&mut stack, *cap_count, line)?;
                        branch_args.push((label.clone(), *fidx, args));
                    }
                    branch_args.reverse();

                    let total = branch_args.len();
                    self.engine.record(
                        "race_start",
                        &func.name,
                        format!("racing {} concurrent branches", total),
                    );
                    let engine = Arc::clone(&self.engine);
                    let cap_snapshot = self.cap_stack.clone();
                    let winner = std::thread::scope(|s| {
                        let (tx, rx) = mpsc::channel();
                        for (idx, (label, fidx, args)) in branch_args.into_iter().enumerate() {
                            let eng = Arc::clone(&engine);
                            let caps = cap_snapshot.clone();
                            let tx = tx.clone();
                            s.spawn(move || {
                                let mut sub_vm = Vm::with_shared(eng, caps);
                                let res = sub_vm.exec_fn(fidx, args);
                                let _ = tx.send((idx, label, res));
                            });
                        }
                        drop(tx);
                        let mut last_err = None;
                        for _ in 0..total {
                            if let Ok((idx, label, res)) = rx.recv() {
                                match res {
                                    Ok(v) => return Ok((idx, label, v)),
                                    Err(e) => last_err = Some(e),
                                }
                            }
                        }
                        Err(last_err.unwrap_or_else(|| RuntimeError {
                            message: "race had no branches".into(),
                            line,
                        }))
                    })?;
                    self.engine.record(
                        "race_win",
                        &func.name,
                        format!(
                            "branch {} won",
                            winner.1.unwrap_or_else(|| winner.0.to_string())
                        ),
                    );
                    stack.push(winner.2);
                }
                Op::RunRetry {
                    body_fn,
                    capture_count,
                } => {
                    let args = pop_n(&mut stack, *capture_count, line)?;
                    let attempts_val = pop(&mut stack, line)?;
                    let Value::Int(attempts) = attempts_val else {
                        return Err(RuntimeError {
                            message: "retry attempts must be Int".into(),
                            line,
                        });
                    };
                    let max_attempts = attempts.max(1);
                    let mut last_err = None;
                    let mut succeeded = None;
                    for attempt in 1..=max_attempts {
                        self.engine.record(
                            "retry_attempt",
                            &func.name,
                            format!("attempt {attempt}/{max_attempts}"),
                        );
                        match self.exec_fn(*body_fn, args.clone()) {
                            Ok(val) => {
                                succeeded = Some(val);
                                break;
                            }
                            Err(e) => {
                                last_err = Some(e);
                            }
                        }
                    }
                    match succeeded {
                        Some(v) => stack.push(v),
                        None => return Err(last_err.unwrap()),
                    }
                }
            }
        }

        Ok(stack.pop().unwrap_or(Value::Unit))
    }

    fn ask_agent(&mut self, id: usize, payload: Value, line: usize) -> Result<Value, RuntimeError> {
        let (name, model, system, ask_fn) = {
            let mut agents = self.engine.agents.lock().unwrap();
            let inst = agents.get_mut(id).ok_or_else(|| RuntimeError {
                message: format!("invalid AgentHandle({id})"),
                line,
            })?;
            if inst.turns_used >= inst.max_turns {
                return Err(RuntimeError {
                    message: format!(
                        "agent `{}` exceeded max_turns limit ({})",
                        inst.name, inst.max_turns
                    ),
                    line,
                });
            }
            inst.turns_used += 1;
            inst.history.push(("user".into(), payload.to_string()));
            (
                inst.name.clone(),
                inst.model.clone(),
                inst.system.clone(),
                inst.ask_fn,
            )
        };

        self.engine
            .record("agent_ask", &name, format!("<- {}", payload));

        let reply = if let Some(fidx) = ask_fn {
            self.exec_fn(fidx, vec![payload])?
        } else {
            let text = self.invoke_llm(&name, &system, &model, &payload.to_string(), line)?;
            Value::Str(text)
        };

        {
            let mut agents = self.engine.agents.lock().unwrap();
            if let Some(inst) = agents.get_mut(id) {
                inst.history.push(("assistant".into(), reply.to_string()));
            }
        }
        self.engine
            .record("agent_reply", &name, format!("-> {}", reply));
        Ok(reply)
    }

    fn tell_agent(&mut self, id: usize, payload: Value, line: usize) -> Result<(), RuntimeError> {
        let (name, tell_fn) = {
            let mut agents = self.engine.agents.lock().unwrap();
            let inst = agents.get_mut(id).ok_or_else(|| RuntimeError {
                message: format!("invalid AgentHandle({id})"),
                line,
            })?;
            inst.history.push(("tell".into(), payload.to_string()));
            (inst.name.clone(), inst.tell_fn)
        };
        self.engine
            .record("agent_tell", &name, format!("<- {}", payload));
        if let Some(fidx) = tell_fn {
            self.exec_fn(fidx, vec![payload])?;
        }
        Ok(())
    }

    fn invoke_llm(
        &self,
        agent: &str,
        system: &str,
        model: &str,
        prompt: &str,
        line: usize,
    ) -> Result<String, RuntimeError> {
        let provider = self.current_caps().llm.clone();
        self.engine.record(
            "llm_call",
            agent,
            format!("model={model}, prompt={prompt}"),
        );
        let reply = match provider {
            ProviderSpec::LlmScripted(queue) => {
                let mut q = queue.lock().unwrap();
                q.pop_front().ok_or_else(|| RuntimeError {
                    message: format!(
                        "Llm.Scripted exhausted when calling agent `{agent}` with prompt `{prompt}`"
                    ),
                    line,
                })?
            }
            ProviderSpec::LlmEcho => format!("[{agent}] {prompt}"),
            ProviderSpec::LlmRuleBased => {
                let lower = prompt.to_lowercase();
                if lower.contains("unsafe") || lower.contains("bug") {
                    format!("[{agent}] REJECTED: detected potential safety issue in `{prompt}`")
                } else if lower.contains("review") || lower.contains("verify") {
                    format!("[{agent}] APPROVED: `{prompt}` satisfies contract")
                } else if lower.contains("plan") || lower.contains("step") {
                    format!("[{agent}] PLAN: 1) parse spec 2) implement core 3) run e2e tests")
                } else {
                    format!("[{agent}] DONE: processed `{prompt}`")
                }
            }
            ProviderSpec::LlmHttp { url, model: http_model } => {
                let api_key = std::env::var("OPENAI_API_KEY").unwrap_or_default();
                if api_key.is_empty() {
                    return Err(RuntimeError {
                        message: "Llm.Http requires OPENAI_API_KEY environment variable".into(),
                        line,
                    });
                }
                let use_model = if http_model.is_empty() { model } else { &http_model };
                let body = format!(
                    "{{\"model\":\"{}\",\"messages\":[{{\"role\":\"system\",\"content\":\"{}\"}},{{\"role\":\"user\",\"content\":\"{}\"}}]}}",
                    escape_json(use_model),
                    escape_json(system),
                    escape_json(prompt)
                );
                let out = Command::new("curl")
                    .args([
                        "-fsSL",
                        "-X",
                        "POST",
                        &url,
                        "-H",
                        "Content-Type: application/json",
                        "-H",
                        &format!("Authorization: Bearer {api_key}"),
                        "-d",
                        &body,
                    ])
                    .output()
                    .map_err(|e| RuntimeError {
                        message: format!("failed to invoke curl for Llm.Http: {e}"),
                        line,
                    })?;
                if !out.status.success() {
                    return Err(RuntimeError {
                        message: format!(
                            "Llm.Http request failed: {}",
                            String::from_utf8_lossy(&out.stderr)
                        ),
                        line,
                    });
                }
                String::from_utf8_lossy(&out.stdout).to_string()
            }
            _ => {
                return Err(RuntimeError {
                    message: "invalid LLM provider bound".into(),
                    line,
                })
            }
        };
        self.engine.record("llm_response", agent, &reply);
        Ok(reply)
    }

    fn exec_builtin(
        &mut self,
        name: &str,
        args: Vec<Value>,
        line: usize,
    ) -> Result<Value, RuntimeError> {
        match name {
            "print" => {
                let s = args.first().map(|v| v.to_string()).unwrap_or_default();
                print!("{s}");
                self.engine.stdout.lock().unwrap().push(s);
                Ok(Value::Unit)
            }
            "println" => {
                let s = args.first().map(|v| v.to_string()).unwrap_or_default();
                println!("{s}");
                self.engine.stdout.lock().unwrap().push(format!("{s}\n"));
                Ok(Value::Unit)
            }
            "len" => match args.first() {
                Some(Value::List(v)) => Ok(Value::Int(v.len() as i64)),
                Some(Value::Map(m)) => Ok(Value::Int(m.len() as i64)),
                Some(Value::Str(s)) => Ok(Value::Int(s.chars().count() as i64)),
                other => Err(RuntimeError {
                    message: format!("`len` unsupported for {other:?}"),
                    line,
                }),
            },
            "str" => Ok(Value::Str(
                args.first().map(|v| v.to_string()).unwrap_or_default(),
            )),
            "int" => match args.first() {
                Some(Value::Int(n)) => Ok(Value::Int(*n)),
                Some(Value::Float(f)) => Ok(Value::Int(*f as i64)),
                Some(Value::Str(s)) => s.trim().parse::<i64>().map(Value::Int).map_err(|_| {
                    RuntimeError {
                        message: format!("cannot parse `{s}` as Int"),
                        line,
                    }
                }),
                other => Err(RuntimeError {
                    message: format!("cannot convert {other:?} to Int"),
                    line,
                }),
            },
            "contains" => match (args.first(), args.get(1)) {
                (Some(Value::Str(a)), Some(Value::Str(b))) => Ok(Value::Bool(a.contains(b.as_str()))),
                (Some(Value::List(list)), Some(item)) => Ok(Value::Bool(list.contains(item))),
                _ => Err(RuntimeError {
                    message: "`contains` expects (Str, Str) or (List, Value)".into(),
                    line,
                }),
            },
            "split" => match (args.first(), args.get(1)) {
                (Some(Value::Str(s)), Some(Value::Str(sep))) => Ok(Value::List(
                    s.split(sep.as_str())
                        .map(|p| Value::Str(p.to_string()))
                        .collect(),
                )),
                _ => Err(RuntimeError {
                    message: "`split` expects (Str, Str)".into(),
                    line,
                }),
            },
            "join" => match (args.first(), args.get(1)) {
                (Some(Value::List(items)), Some(Value::Str(sep))) => {
                    let parts: Vec<String> = items.iter().map(|v| v.to_string()).collect();
                    Ok(Value::Str(parts.join(sep.as_str())))
                }
                _ => Err(RuntimeError {
                    message: "`join` expects (List, Str)".into(),
                    line,
                }),
            },
            "trim" => match args.first() {
                Some(Value::Str(s)) => Ok(Value::Str(s.trim().to_string())),
                _ => Err(RuntimeError {
                    message: "`trim` expects Str".into(),
                    line,
                }),
            },
            "keys" => match args.first() {
                Some(Value::Map(m)) => Ok(Value::List(
                    m.keys().map(|k| Value::Str(k.clone())).collect(),
                )),
                _ => Err(RuntimeError {
                    message: "`keys` expects Map".into(),
                    line,
                }),
            },
            "assert_eq" => {
                let a = args.first().cloned().unwrap_or(Value::Unit);
                let b = args.get(1).cloned().unwrap_or(Value::Unit);
                if a != b {
                    return Err(RuntimeError {
                        message: format!("assert_eq failed: `{a}` != `{b}`"),
                        line,
                    });
                }
                Ok(Value::Unit)
            }
            _ => Err(RuntimeError {
                message: format!("unknown builtin `{name}`"),
                line,
            }),
        }
    }

    fn exec_module_call(
        &mut self,
        module: &str,
        method: &str,
        args: Vec<Value>,
        line: usize,
    ) -> Result<Value, RuntimeError> {
        match (module, method) {
            ("Llm", "complete") => {
                let agent = args.first().map(|v| v.to_string()).unwrap_or_default();
                let prompt = args.get(1).map(|v| v.to_string()).unwrap_or_default();
                let reply = self.invoke_llm(&agent, "", "default", &prompt, line)?;
                Ok(Value::Str(reply))
            }
            ("Llm", "chat") => {
                let agent = args.first().map(|v| v.to_string()).unwrap_or_default();
                let sys = args.get(1).map(|v| v.to_string()).unwrap_or_default();
                let prompt = args.get(2).map(|v| v.to_string()).unwrap_or_default();
                let reply = self.invoke_llm(&agent, &sys, "default", &prompt, line)?;
                Ok(Value::Str(reply))
            }
            ("Llm", "Scripted") => {
                let Some(Value::List(items)) = args.first() else {
                    return Err(RuntimeError {
                        message: "Llm.Scripted expects a List<Str>".into(),
                        line,
                    });
                };
                let queue: VecDeque<String> = items.iter().map(|v| v.to_string()).collect();
                Ok(Value::Provider(ProviderSpec::LlmScripted(Arc::new(
                    Mutex::new(queue),
                ))))
            }
            ("Llm", "RuleBased") => Ok(Value::Provider(ProviderSpec::LlmRuleBased)),
            ("Llm", "Echo") => Ok(Value::Provider(ProviderSpec::LlmEcho)),
            ("Llm", "Http") => {
                let url = args
                    .first()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "https://api.openai.com/v1/chat/completions".into());
                let model = args.get(1).map(|v| v.to_string()).unwrap_or_default();
                Ok(Value::Provider(ProviderSpec::LlmHttp { url, model }))
            }
            ("Fs", "Memory") => Ok(Value::Provider(ProviderSpec::FsMemory(Arc::new(
                Mutex::new(HashMap::new()),
            )))),
            ("Fs", "Disk") => {
                let root = args
                    .first()
                    .map(|v| PathBuf::from(v.to_string()))
                    .unwrap_or_else(|| PathBuf::from("."));
                Ok(Value::Provider(ProviderSpec::FsDisk(root)))
            }
            ("Fs", "read") => {
                let path = args.first().map(|v| v.to_string()).unwrap_or_default();
                self.engine.record("fs_read", "Fs", &path);
                match &self.current_caps().fs {
                    ProviderSpec::FsMemory(map) => {
                        map.lock()
                            .unwrap()
                            .get(&path)
                            .cloned()
                            .map(Value::Str)
                            .ok_or_else(|| RuntimeError {
                                message: format!("Fs.Memory: file `{path}` not found"),
                                line,
                            })
                    }
                    ProviderSpec::FsDisk(root) => {
                        let resolved = safe_join(root, &path, line)?;
                        let content = fs::read_to_string(&resolved).map_err(|e| RuntimeError {
                            message: format!("Fs.Disk read error `{}`: {e}", resolved.display()),
                            line,
                        })?;
                        Ok(Value::Str(content))
                    }
                    _ => Err(RuntimeError {
                        message: "invalid Fs provider".into(),
                        line,
                    }),
                }
            }
            ("Fs", "write") => {
                let path = args.first().map(|v| v.to_string()).unwrap_or_default();
                let body = args.get(1).map(|v| v.to_string()).unwrap_or_default();
                self.engine.record("fs_write", "Fs", format!("{path} ({} bytes)", body.len()));
                match &self.current_caps().fs {
                    ProviderSpec::FsMemory(map) => {
                        map.lock().unwrap().insert(path, body);
                        Ok(Value::Bool(true))
                    }
                    ProviderSpec::FsDisk(root) => {
                        let resolved = safe_join(root, &path, line)?;
                        if let Some(parent) = resolved.parent() {
                            fs::create_dir_all(parent).map_err(|e| RuntimeError {
                                message: format!("Fs.Disk mkdir error: {e}"),
                                line,
                            })?;
                        }
                        fs::write(&resolved, body).map_err(|e| RuntimeError {
                            message: format!("Fs.Disk write error: {e}"),
                            line,
                        })?;
                        Ok(Value::Bool(true))
                    }
                    _ => Err(RuntimeError {
                        message: "invalid Fs provider".into(),
                        line,
                    }),
                }
            }
            ("Fs", "exists") => {
                let path = args.first().map(|v| v.to_string()).unwrap_or_default();
                match &self.current_caps().fs {
                    ProviderSpec::FsMemory(map) => {
                        Ok(Value::Bool(map.lock().unwrap().contains_key(&path)))
                    }
                    ProviderSpec::FsDisk(root) => {
                        let resolved = safe_join(root, &path, line)?;
                        Ok(Value::Bool(resolved.exists()))
                    }
                    _ => Ok(Value::Bool(false)),
                }
            }
            ("Clock", "Fixed") => {
                let ts = match args.first() {
                    Some(Value::Int(n)) => *n,
                    _ => 0,
                };
                Ok(Value::Provider(ProviderSpec::ClockFixed(ts)))
            }
            ("Clock", "System") => Ok(Value::Provider(ProviderSpec::ClockSystem)),
            ("Clock", "now") => match self.current_caps().clock {
                ProviderSpec::ClockFixed(ts) => Ok(Value::Int(ts)),
                ProviderSpec::ClockSystem => {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0);
                    Ok(Value::Int(now))
                }
                _ => Ok(Value::Int(0)),
            },
            ("Trace", "emit") => {
                let event = args.first().map(|v| v.to_string()).unwrap_or_default();
                let detail = args.get(1).map(|v| v.to_string()).unwrap_or_default();
                self.engine.record(&event, "user_trace", detail);
                Ok(Value::Unit)
            }
            ("Trace", "count") => {
                let n = self.engine.trace.lock().unwrap().len() as i64;
                Ok(Value::Int(n))
            }
            ("Trace", "Ledger") => Ok(Value::Provider(ProviderSpec::TraceDefault)),
            _ => Err(RuntimeError {
                message: format!("unknown module call `{module}.{method}`"),
                line,
            }),
        }
    }
}

fn safe_join(root: &Path, rel: &str, line: usize) -> Result<PathBuf, RuntimeError> {
    let p = Path::new(rel);
    let mut clean = root.to_path_buf();
    for comp in p.components() {
        match comp {
            Component::Normal(s) => clean.push(s),
            Component::CurDir => {}
            Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(RuntimeError {
                    message: format!("unsafe path traversal rejected: `{rel}`"),
                    line,
                });
            }
        }
    }
    Ok(clean)
}

fn pop(stack: &mut Vec<Value>, line: usize) -> Result<Value, RuntimeError> {
    stack.pop().ok_or_else(|| RuntimeError {
        message: "VM stack underflow".into(),
        line,
    })
}

fn pop_n(stack: &mut Vec<Value>, n: usize, line: usize) -> Result<Vec<Value>, RuntimeError> {
    if stack.len() < n {
        return Err(RuntimeError {
            message: format!("VM stack underflow: needed {n}, had {}", stack.len()),
            line,
        });
    }
    let start = stack.len() - n;
    Ok(stack.drain(start..).collect())
}

fn eval_add(a: Value, b: Value, line: usize) -> Result<Value, RuntimeError> {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => Ok(Value::Int(x + y)),
        (Value::Float(x), Value::Float(y)) => Ok(Value::Float(x + y)),
        (Value::Str(x), y) => Ok(Value::Str(format!("{x}{y}"))),
        (x, Value::Str(y)) => Ok(Value::Str(format!("{x}{y}"))),
        _ => Err(RuntimeError {
            message: "invalid operands for `+`".into(),
            line,
        }),
    }
}

fn eval_num_op(
    a: Value,
    b: Value,
    line: usize,
    int_op: impl FnOnce(i64, i64) -> i64,
    float_op: impl FnOnce(f64, f64) -> f64,
) -> Result<Value, RuntimeError> {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => Ok(Value::Int(int_op(x, y))),
        (Value::Float(x), Value::Float(y)) => Ok(Value::Float(float_op(x, y))),
        _ => Err(RuntimeError {
            message: "invalid numeric operands".into(),
            line,
        }),
    }
}

fn eval_cmp(a: Value, b: Value, line: usize) -> Result<i8, RuntimeError> {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => Ok(if x < y { -1 } else if x > y { 1 } else { 0 }),
        (Value::Float(x), Value::Float(y)) => {
            if x < y {
                Ok(-1)
            } else if x > y {
                Ok(1)
            } else {
                Ok(0)
            }
        }
        (Value::Str(x), Value::Str(y)) => Ok(if x < y { -1 } else if x > y { 1 } else { 0 }),
        _ => Err(RuntimeError {
            message: "incomparable operands".into(),
            line,
        }),
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}
