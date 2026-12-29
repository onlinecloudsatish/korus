use korus_ast::*;
use korus_lexer::Span;
use std::collections::{HashMap, HashSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum Type {
    Int,
    Float,
    Bool,
    Str,
    Unit,
    Any,
    Secret(Box<Type>),
    Tainted(Box<Type>),
    List(Box<Type>),
    Map(Box<Type>, Box<Type>),
    Struct(String),
    Enum(String),
    Refinement {
        name: String,
        base: Box<Type>,
    },
    AgentHandle(String),
    Range,
    Module(String),
}

impl Type {
    pub fn unwrap_refinement(&self) -> &Type {
        match self {
            Type::Refinement { base, .. } => base.unwrap_refinement(),
            other => other,
        }
    }

    pub fn contains_secret(&self) -> bool {
        match self {
            Type::Secret(_) => true,
            Type::Tainted(inner) | Type::List(inner) | Type::Refinement { base: inner, .. } => {
                inner.contains_secret()
            }
            Type::Map(k, v) => k.contains_secret() || v.contains_secret(),
            _ => false,
        }
    }

    pub fn contains_taint(&self) -> bool {
        match self {
            Type::Tainted(_) => true,
            Type::Secret(inner) | Type::List(inner) | Type::Refinement { base: inner, .. } => {
                inner.contains_taint()
            }
            Type::Map(k, v) => k.contains_taint() || v.contains_taint(),
            _ => false,
        }
    }

    pub fn is_compatible(&self, expected: &Type) -> bool {
        if *self == Type::Any || *expected == Type::Any {
            return true;
        }
        let a = self.unwrap_refinement();
        let b = expected.unwrap_refinement();
        if a == b {
            return true;
        }
        match (a, b) {
            (Type::Secret(x), Type::Secret(y)) => x.is_compatible(y),
            (Type::Tainted(x), Type::Tainted(y)) => x.is_compatible(y),
            (Type::List(x), Type::List(y)) => x.is_compatible(y),
            (Type::Map(k1, v1), Type::Map(k2, v2)) => k1.is_compatible(k2) && v1.is_compatible(v2),
            (Type::Float, Type::Int) => false,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SemaError {
    pub message: String,
    pub span: Span,
}

impl fmt::Display for SemaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "type/effect error at {}:{}: {}",
            self.span.line, self.span.col, self.message
        )
    }
}

impl std::error::Error for SemaError {}

#[derive(Debug, Clone)]
pub struct FnSig {
    pub params: Vec<Type>,
    pub ret: Type,
    pub needs: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AgentInfo {
    pub needs: Vec<String>,
    pub ask_param: Option<Type>,
    pub ask_ret: Option<Type>,
    pub tell_param: Option<Type>,
}

#[derive(Debug, Clone)]
pub struct SemanticInfo {
    pub functions: HashMap<String, FnSig>,
    pub structs: HashMap<String, HashMap<String, Type>>,
    pub enums: HashMap<String, HashMap<String, Vec<Type>>>,
    pub refinements: HashMap<String, (Type, Expr)>,
    pub agents: HashMap<String, AgentInfo>,
    pub protocols: HashMap<String, Vec<ProtocolEdge>>,
}

#[derive(Debug, Clone)]
struct VarBinding {
    ty: Type,
    mutable: bool,
}

pub fn check_program(program: &Program) -> Result<SemanticInfo, Vec<SemaError>> {
    let mut checker = Checker::new();
    checker.collect_declarations(program);
    checker.check_items(program);
    if checker.errors.is_empty() {
        Ok(checker.info)
    } else {
        Err(checker.errors)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Interval {
    lo: i128,
    hi: i128,
}

impl Interval {
    const fn top() -> Self {
        Self {
            lo: i64::MIN as i128,
            hi: i64::MAX as i128,
        }
    }

    const fn point(v: i128) -> Self {
        Self { lo: v, hi: v }
    }

    fn is_empty(self) -> bool {
        self.lo > self.hi
    }

    fn meet(self, other: Self) -> Self {
        Self {
            lo: self.lo.max(other.lo),
            hi: self.hi.min(other.hi),
        }
    }

    fn join(self, other: Self) -> Self {
        Self {
            lo: self.lo.min(other.lo),
            hi: self.hi.max(other.hi),
        }
    }

    fn fits_i64(self) -> bool {
        self.lo >= i64::MIN as i128 && self.hi <= i64::MAX as i128
    }

    fn add(self, rhs: Self) -> Self {
        Self {
            lo: self.lo.saturating_add(rhs.lo),
            hi: self.hi.saturating_add(rhs.hi),
        }
    }

    fn sub(self, rhs: Self) -> Self {
        Self {
            lo: self.lo.saturating_sub(rhs.hi),
            hi: self.hi.saturating_sub(rhs.lo),
        }
    }

    fn mul(self, rhs: Self) -> Self {
        let corners = [
            self.lo.saturating_mul(rhs.lo),
            self.lo.saturating_mul(rhs.hi),
            self.hi.saturating_mul(rhs.lo),
            self.hi.saturating_mul(rhs.hi),
        ];
        Self {
            lo: *corners.iter().min().unwrap_or(&0),
            hi: *corners.iter().max().unwrap_or(&0),
        }
    }

    fn div(self, rhs: Self) -> Self {
        if rhs.lo <= 0 && rhs.hi >= 0 {
            return Self::top();
        }
        let corners = [
            self.lo / rhs.lo,
            self.lo / rhs.hi,
            self.hi / rhs.lo,
            self.hi / rhs.hi,
        ];
        Self {
            lo: *corners.iter().min().unwrap_or(&0),
            hi: *corners.iter().max().unwrap_or(&0),
        }
    }

    fn modulo(self, rhs: Self) -> Self {
        if rhs.lo == 0 && rhs.hi == 0 {
            return Self::top();
        }
        let max_abs = rhs.lo.abs().max(rhs.hi.abs());
        if max_abs == 0 {
            return Self::top();
        }
        let bound = max_abs - 1;
        if self.lo >= 0 {
            Self {
                lo: 0,
                hi: self.hi.min(bound),
            }
        } else if self.hi <= 0 {
            Self {
                lo: self.lo.max(-bound),
                hi: 0,
            }
        } else {
            Self {
                lo: -bound,
                hi: bound,
            }
        }
    }
}

fn extract_linear_var_offset(expr: &Expr) -> Option<(String, i128)> {
    match &expr.kind {
        ExprKind::Ident(v) => Some((v.clone(), 0)),
        ExprKind::Binary { op: BinOp::Add, left, right } => {
            if let (Some((v, c)), Some(k)) = (extract_linear_var_offset(left), eval_int_expr(right, 0)) {
                Some((v, c + k as i128))
            } else if let (Some(k), Some((v, c))) = (eval_int_expr(left, 0), extract_linear_var_offset(right)) {
                Some((v, c + k as i128))
            } else {
                None
            }
        }
        ExprKind::Binary { op: BinOp::Sub, left, right } => {
            if let (Some((v, c)), Some(k)) = (extract_linear_var_offset(left), eval_int_expr(right, 0)) {
                Some((v, c - k as i128))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn expr_syntactically_equal(a: &Expr, b: &Expr) -> bool {
    match (&a.kind, &b.kind) {
        (ExprKind::Int(x), ExprKind::Int(y)) => x == y,
        (ExprKind::Bool(x), ExprKind::Bool(y)) => x == y,
        (ExprKind::Ident(x), ExprKind::Ident(y)) => x == y,
        (ExprKind::SelfRef, ExprKind::SelfRef) => true,
        (ExprKind::Unary { op: op1, expr: e1 }, ExprKind::Unary { op: op2, expr: e2 }) => {
            op1 == op2 && expr_syntactically_equal(e1, e2)
        }
        (
            ExprKind::Binary { op: op1, left: l1, right: r1 },
            ExprKind::Binary { op: op2, left: l2, right: r2 },
        ) => op1 == op2 && expr_syntactically_equal(l1, l2) && expr_syntactically_equal(r1, r2),
        _ => false,
    }
}

struct Checker {
    info: SemanticInfo,
    scopes: Vec<HashMap<String, VarBinding>>,
    intervals: Vec<HashMap<String, Interval>>,
    rel_edges: Vec<Vec<(String, String, i128)>>,
    active_caps: HashSet<String>,
    current_return_type: Type,
    errors: Vec<SemaError>,
}

impl Checker {
    fn new() -> Self {
        let mut functions = HashMap::new();
        for (name, params, ret, needs) in [
            ("print", vec![Type::Any], Type::Unit, &[] as &[&str]),
            ("println", vec![Type::Any], Type::Unit, &[]),
            ("len", vec![Type::Any], Type::Int, &[]),
            ("str", vec![Type::Any], Type::Str, &[]),
            ("int", vec![Type::Any], Type::Int, &[]),
            ("push", vec![Type::Any, Type::Any], Type::Unit, &[]),
            ("keys", vec![Type::Any], Type::List(Box::new(Type::Str)), &[]),
            ("contains", vec![Type::Str, Type::Str], Type::Bool, &[]),
            ("split", vec![Type::Str, Type::Str], Type::List(Box::new(Type::Str)), &[]),
            ("join", vec![Type::List(Box::new(Type::Str)), Type::Str], Type::Str, &[]),
            ("trim", vec![Type::Str], Type::Str, &[]),
            ("json_get", vec![Type::Str, Type::Str], Type::Str, &[]),
            ("assert_eq", vec![Type::Any, Type::Any], Type::Unit, &[]),
        ] {
            functions.insert(
                name.to_string(),
                FnSig {
                    params,
                    ret,
                    needs: needs.iter().map(|s| (*s).to_string()).collect(),
                },
            );
        }

        Self {
            info: SemanticInfo {
                functions,
                structs: HashMap::new(),
                enums: HashMap::new(),
                refinements: HashMap::new(),
                agents: HashMap::new(),
                protocols: HashMap::new(),
            },
            scopes: vec![HashMap::new()],
            intervals: vec![HashMap::new()],
            rel_edges: vec![Vec::new()],
            active_caps: HashSet::new(),
            current_return_type: Type::Unit,
            errors: Vec::new(),
        }
    }

    fn err(&mut self, span: Span, msg: impl Into<String>) {
        self.errors.push(SemaError {
            message: msg.into(),
            span,
        });
    }

    fn resolve_type(&self, te: &TypeExpr) -> Type {
        match te.name.as_str() {
            "Int" => Type::Int,
            "Float" => Type::Float,
            "Bool" => Type::Bool,
            "Str" => Type::Str,
            "Unit" => Type::Unit,
            "Any" => Type::Any,
            "List" => {
                let inner = te
                    .args
                    .first()
                    .map(|t| self.resolve_type(t))
                    .unwrap_or(Type::Any);
                Type::List(Box::new(inner))
            }
            "Secret" => {
                let inner = te
                    .args
                    .first()
                    .map(|t| self.resolve_type(t))
                    .unwrap_or(Type::Str);
                Type::Secret(Box::new(inner))
            }
            "Tainted" => {
                let inner = te
                    .args
                    .first()
                    .map(|t| self.resolve_type(t))
                    .unwrap_or(Type::Str);
                Type::Tainted(Box::new(inner))
            }
            "Map" => {
                let k = te
                    .args
                    .first()
                    .map(|t| self.resolve_type(t))
                    .unwrap_or(Type::Str);
                let v = te
                    .args
                    .get(1)
                    .map(|t| self.resolve_type(t))
                    .unwrap_or(Type::Any);
                Type::Map(Box::new(k), Box::new(v))
            }
            "Agent" => {
                let inner = te
                    .args
                    .first()
                    .map(|t| t.name.clone())
                    .unwrap_or_else(|| "Any".to_string());
                Type::AgentHandle(inner)
            }
            other => {
                if let Some((base, _)) = self.info.refinements.get(other) {
                    Type::Refinement {
                        name: other.to_string(),
                        base: Box::new(base.clone()),
                    }
                } else if self.info.structs.contains_key(other) {
                    Type::Struct(other.to_string())
                } else if self.info.enums.contains_key(other) {
                    Type::Enum(other.to_string())
                } else {
                    Type::Any
                }
            }
        }
    }

    fn collect_declarations(&mut self, program: &Program) {
        // Pass 1: user types & protocols
        for item in &program.items {
            match item {
                Item::Struct(s) => {
                    self.info.structs.insert(s.name.clone(), HashMap::new());
                }
                Item::Enum(e) => {
                    self.info.enums.insert(e.name.clone(), HashMap::new());
                }
                Item::TypeAlias(t) => {
                    let base = self.resolve_type(&t.base_type);
                    self.info
                        .refinements
                        .insert(t.name.clone(), (base, t.predicate.clone()));
                }
                Item::Protocol(p) => {
                    self.info.protocols.insert(p.name.clone(), p.edges.clone());
                }
                _ => {}
            }
        }

        // Pass 2: struct fields, enum variants, functions, workflows, tools, agents
        for item in &program.items {
            match item {
                Item::Struct(s) => {
                    let mut map = HashMap::new();
                    for f in &s.fields {
                        map.insert(f.name.clone(), self.resolve_type(&f.ty));
                    }
                    self.info.structs.insert(s.name.clone(), map);
                }
                Item::Enum(e) => {
                    let mut map = HashMap::new();
                    for v in &e.variants {
                        let tys = v.payload.iter().map(|t| self.resolve_type(t)).collect();
                        map.insert(v.name.clone(), tys);
                    }
                    self.info.enums.insert(e.name.clone(), map);
                }
                Item::Fn(f) | Item::Workflow(f) => {
                    let params = f.params.iter().map(|p| self.resolve_type(&p.ty)).collect();
                    let ret = f
                        .return_type
                        .as_ref()
                        .map(|t| self.resolve_type(t))
                        .unwrap_or(Type::Unit);
                    self.info.functions.insert(
                        f.name.clone(),
                        FnSig {
                            params,
                            ret,
                            needs: f.needs.clone(),
                        },
                    );
                }
                Item::Tool(t) => {
                    let params = t.params.iter().map(|p| self.resolve_type(&p.ty)).collect();
                    let ret = t
                        .return_type
                        .as_ref()
                        .map(|ty| self.resolve_type(ty))
                        .unwrap_or(Type::Unit);
                    self.info.functions.insert(
                        t.name.clone(),
                        FnSig {
                            params,
                            ret,
                            needs: t.needs.clone(),
                        },
                    );
                }
                Item::Agent(a) => {
                    let mut ask_param = None;
                    let mut ask_ret = None;
                    let mut tell_param = None;
                    for h in &a.handlers {
                        match h.mode {
                            MessageMode::Ask => {
                                ask_param = h.params.first().map(|p| self.resolve_type(&p.ty));
                                ask_ret = Some(
                                    h.return_type
                                        .as_ref()
                                        .map(|t| self.resolve_type(t))
                                        .unwrap_or(Type::Str),
                                );
                            }
                            MessageMode::Tell => {
                                tell_param = h.params.first().map(|p| self.resolve_type(&p.ty));
                            }
                        }
                    }
                    self.info.agents.insert(
                        a.name.clone(),
                        AgentInfo {
                            needs: a.needs.clone(),
                            ask_param,
                            ask_ret,
                            tell_param,
                        },
                    );
                }
                _ => {}
            }
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
        self.intervals.push(HashMap::new());
        self.rel_edges.push(Vec::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
        self.intervals.pop();
        self.rel_edges.pop();
    }

    fn add_rel_edge(&mut self, lhs: String, rhs: String, bound: i128) {
        if let Some(top) = self.rel_edges.last_mut() {
            top.push((lhs, rhs, bound));
        }
    }

    fn clear_rel_edges_for(&mut self, var: &str) {
        for layer in &mut self.rel_edges {
            layer.retain(|(u, v, _)| u != var && v != var);
        }
    }

    /// Shortest path upper bound on `u - v` implied by active relational edges.
    fn min_diff_bound(&self, u: &str, v: &str) -> Option<i128> {
        if u == v {
            return Some(0);
        }
        let edges: Vec<&(String, String, i128)> = self.rel_edges.iter().flat_map(|l| l.iter()).collect();
        let mut nodes: HashSet<&str> = HashSet::new();
        nodes.insert(u);
        nodes.insert(v);
        for (a, b, _) in &edges {
            nodes.insert(a.as_str());
            nodes.insert(b.as_str());
        }
        let mut dist: HashMap<&str, i128> = HashMap::new();
        dist.insert(u, 0);
        // Relax shortest paths (u - node <= d[node], so if edge (a, b, w) means a - b <= w and u - a <= da => u - b <= da + w?
        // Wait: edge (u, m, w1) => u - m <= w1; (m, v, w2) => m - v <= w2 => u - v <= w1 + w2!)
        for _ in 0..nodes.len() {
            let mut changed = false;
            for (a, b, w) in &edges {
                if let Some(&da) = dist.get(a.as_str()) {
                    let cand = da.saturating_add(*w);
                    let entry = dist.entry(b.as_str()).or_insert(i128::MAX);
                    if cand < *entry {
                        *entry = cand;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        dist.get(v).copied().filter(|&d| d < i128::MAX)
    }

    fn bind(&mut self, name: String, ty: Type, mutable: bool) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, VarBinding { ty, mutable });
        }
    }

    fn bind_interval(&mut self, name: String, iv: Interval) {
        if let Some(scope) = self.intervals.last_mut() {
            scope.insert(name, iv);
        }
    }

    fn set_interval_narrow(&mut self, name: &str, iv: Interval) {
        let narrowed = self.lookup_interval(name).map_or(iv, |cur| cur.meet(iv));
        if let Some(scope) = self.intervals.last_mut() {
            scope.insert(name.to_string(), narrowed);
        }
    }

    fn lookup(&self, name: &str) -> Option<&VarBinding> {
        for scope in self.scopes.iter().rev() {
            if let Some(b) = scope.get(name) {
                return Some(b);
            }
        }
        None
    }

    fn lookup_interval(&self, name: &str) -> Option<Interval> {
        for scope in self.intervals.iter().rev() {
            if let Some(iv) = scope.get(name) {
                return Some(*iv);
            }
        }
        None
    }

    fn extract_refinement_interval(&self, ty: &Type) -> Option<Interval> {
        let Type::Refinement { name, .. } = ty else {
            return None;
        };
        let pred = self.info.refinements.get(name)?;
        extract_pred_self_interval(&pred.1)
    }

    fn eval_expr_interval(&self, expr: &Expr) -> Interval {
        match &expr.kind {
            ExprKind::Int(n) => Interval::point(*n as i128),
            ExprKind::Ident(name) => self.lookup_interval(name).unwrap_or_else(Interval::top),
            ExprKind::Unary { op: UnaryOp::Neg, expr: inner } => {
                let iv = self.eval_expr_interval(inner);
                Interval {
                    lo: iv.hi.saturating_neg(),
                    hi: iv.lo.saturating_neg(),
                }
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.eval_expr_interval(left);
                let r = self.eval_expr_interval(right);
                match op {
                    BinOp::Add => l.add(r),
                    BinOp::Sub => {
                        if let (Some((u, c1)), Some((v, c2))) =
                            (extract_linear_var_offset(left), extract_linear_var_offset(right))
                        {
                            let hi_diff = self
                                .min_diff_bound(&u, &v)
                                .map(|d| d.saturating_add(c1).saturating_sub(c2));
                            let lo_diff = self
                                .min_diff_bound(&v, &u)
                                .map(|d| c1.saturating_sub(c2).saturating_sub(d));
                            if let (Some(lo_d), Some(hi_d)) = (lo_diff, hi_diff) {
                                return l.sub(r).meet(Interval { lo: lo_d, hi: hi_d });
                            }
                        }
                        l.sub(r)
                    }
                    BinOp::Mul => {
                        let iv = l.mul(r);
                        if expr_syntactically_equal(left, right) {
                            Interval { lo: iv.lo.max(0), hi: iv.hi }
                        } else {
                            iv
                        }
                    }
                    BinOp::Div => l.div(r),
                    BinOp::Mod => l.modulo(r),
                    _ => Interval::top(),
                }
            }
            ExprKind::If { then_block, else_block, .. } => {
                let t = then_block
                    .tail
                    .as_ref()
                    .map(|e| self.eval_expr_interval(e))
                    .unwrap_or_else(Interval::top);
                if let Some(eb) = else_block {
                    let f = eb
                        .tail
                        .as_ref()
                        .map(|e| self.eval_expr_interval(e))
                        .unwrap_or_else(Interval::top);
                    t.join(f)
                } else {
                    t
                }
            }
            _ => Interval::top(),
        }
    }

    fn check_expr_overflow_free(&self, expr: &Expr) -> Result<(), String> {
        match &expr.kind {
            ExprKind::Unary { op: UnaryOp::Neg, expr: inner } => {
                self.check_expr_overflow_free(inner)?;
                let iv = self.eval_expr_interval(expr);
                if !iv.fits_i64() {
                    return Err(format!("negation interval [{}, {}] may overflow i64", iv.lo, iv.hi));
                }
                Ok(())
            }
            ExprKind::Binary { op, left, right } => {
                self.check_expr_overflow_free(left)?;
                self.check_expr_overflow_free(right)?;
                match op {
                    BinOp::Add | BinOp::Sub | BinOp::Mul => {
                        let iv = self.eval_expr_interval(expr);
                        if !iv.fits_i64() {
                            return Err(format!(
                                "arithmetic interval [{}, {}] may overflow i64",
                                iv.lo, iv.hi
                            ));
                        }
                    }
                    BinOp::Div | BinOp::Mod => {
                        let r = self.eval_expr_interval(right);
                        if r.lo <= 0 && r.hi >= 0 {
                            return Err(format!(
                                "divisor interval [{}, {}] includes zero",
                                r.lo, r.hi
                            ));
                        }
                    }
                    _ => {}
                }
                Ok(())
            }
            ExprKind::Call { args, .. } => {
                for a in args {
                    self.check_expr_overflow_free(a)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn refine_intervals_for_cond(&mut self, cond: &Expr, branch_true: bool) {
        match &cond.kind {
            ExprKind::Unary { op: UnaryOp::Not, expr: inner } => {
                self.refine_intervals_for_cond(inner, !branch_true);
            }
            ExprKind::Binary { op: BinOp::And, left, right } if branch_true => {
                self.refine_intervals_for_cond(left, true);
                self.refine_intervals_for_cond(right, true);
            }
            ExprKind::Binary { op: BinOp::Or, left, right } if !branch_true => {
                self.refine_intervals_for_cond(left, false);
                self.refine_intervals_for_cond(right, false);
            }
            ExprKind::Binary { op, left, right } => {
                let effective = if branch_true {
                    *op
                } else {
                    match op {
                        BinOp::Ge => BinOp::Lt,
                        BinOp::Gt => BinOp::Le,
                        BinOp::Le => BinOp::Gt,
                        BinOp::Lt => BinOp::Ge,
                        BinOp::Eq => BinOp::Ne,
                        BinOp::Ne => BinOp::Eq,
                        _ => return,
                    }
                };
                if let (Some((u, c1)), Some((v, c2))) =
                    (extract_linear_var_offset(left), extract_linear_var_offset(right))
                {
                    match effective {
                        BinOp::Le => self.add_rel_edge(u, v, c2 - c1),
                        BinOp::Lt => self.add_rel_edge(u, v, c2 - c1 - 1),
                        BinOp::Ge => self.add_rel_edge(v, u, c1 - c2),
                        BinOp::Gt => self.add_rel_edge(v, u, c1 - c2 - 1),
                        BinOp::Eq => {
                            self.add_rel_edge(u.clone(), v.clone(), c2 - c1);
                            self.add_rel_edge(v, u, c1 - c2);
                        }
                        _ => {}
                    }
                }
                if let ExprKind::Ident(var) = &left.kind {
                    let r = self.eval_expr_interval(right);
                    let cur = self.lookup_interval(var).unwrap_or_else(Interval::top);
                    let narrowed = match effective {
                        BinOp::Ge => cur.meet(Interval { lo: r.lo, hi: i64::MAX as i128 }),
                        BinOp::Gt => cur.meet(Interval { lo: r.lo.saturating_add(1), hi: i64::MAX as i128 }),
                        BinOp::Le => cur.meet(Interval { lo: i64::MIN as i128, hi: r.hi }),
                        BinOp::Lt => cur.meet(Interval { lo: i64::MIN as i128, hi: r.hi.saturating_sub(1) }),
                        BinOp::Eq => cur.meet(r),
                        BinOp::Ne if r.lo == r.hi => {
                            if cur.lo == r.lo {
                                Interval { lo: cur.lo.saturating_add(1), hi: cur.hi }
                            } else if cur.hi == r.hi {
                                Interval { lo: cur.lo, hi: cur.hi.saturating_sub(1) }
                            } else {
                                cur
                            }
                        }
                        _ => cur,
                    };
                    self.set_interval_narrow(var, narrowed);
                } else if let ExprKind::Ident(var) = &right.kind {
                    let l = self.eval_expr_interval(left);
                    let cur = self.lookup_interval(var).unwrap_or_else(Interval::top);
                    let narrowed = match effective {
                        BinOp::Le => cur.meet(Interval { lo: l.lo, hi: i64::MAX as i128 }),
                        BinOp::Lt => cur.meet(Interval { lo: l.lo.saturating_add(1), hi: i64::MAX as i128 }),
                        BinOp::Ge => cur.meet(Interval { lo: i64::MIN as i128, hi: l.hi }),
                        BinOp::Gt => cur.meet(Interval { lo: i64::MIN as i128, hi: l.hi.saturating_sub(1) }),
                        BinOp::Eq => cur.meet(l),
                        _ => cur,
                    };
                    self.set_interval_narrow(var, narrowed);
                }
            }
            _ => {}
        }
    }

    fn prove_bool_expr(&self, expr: &Expr) -> Result<(), String> {
        self.check_expr_overflow_free(expr)?;
        match &expr.kind {
            ExprKind::Bool(true) => Ok(()),
            ExprKind::Bool(false) => Err("literal `false` is statically invalid".into()),
            ExprKind::Unary { op: UnaryOp::Not, expr: inner } => {
                if self.disprove_bool_expr(inner) {
                    Ok(())
                } else {
                    Err("negated predicate could not be statically proven".into())
                }
            }
            ExprKind::Binary { op: BinOp::And, left, right } => {
                self.prove_bool_expr(left)?;
                self.prove_bool_expr(right)
            }
            ExprKind::Binary { op: BinOp::Or, left, right } => {
                if self.prove_bool_expr(left).is_ok() || self.prove_bool_expr(right).is_ok() {
                    Ok(())
                } else {
                    Err("neither disjunct could be statically proven".into())
                }
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.eval_expr_interval(left);
                let r = self.eval_expr_interval(right);
                let mut proven = match op {
                    BinOp::Ge => l.lo >= r.hi,
                    BinOp::Gt => l.lo > r.hi,
                    BinOp::Le => l.hi <= r.lo,
                    BinOp::Lt => l.hi < r.lo,
                    BinOp::Eq => l.lo == l.hi && r.lo == r.hi && l.lo == r.lo,
                    BinOp::Ne => l.hi < r.lo || r.hi < l.lo,
                    _ => false,
                };
                if !proven {
                    if let (Some((u, c1)), Some((v, c2))) =
                        (extract_linear_var_offset(left), extract_linear_var_offset(right))
                    {
                        proven = match op {
                            BinOp::Le => self.min_diff_bound(&u, &v).is_some_and(|d| d <= c2 - c1),
                            BinOp::Lt => self.min_diff_bound(&u, &v).is_some_and(|d| d <= c2 - c1 - 1),
                            BinOp::Ge => self.min_diff_bound(&v, &u).is_some_and(|d| d <= c1 - c2),
                            BinOp::Gt => self.min_diff_bound(&v, &u).is_some_and(|d| d <= c1 - c2 - 1),
                            BinOp::Eq => {
                                self.min_diff_bound(&u, &v).is_some_and(|d| d <= c2 - c1)
                                    && self.min_diff_bound(&v, &u).is_some_and(|d| d <= c1 - c2)
                            }
                            BinOp::Ne => {
                                self.min_diff_bound(&u, &v).is_some_and(|d| d <= c2 - c1 - 1)
                                    || self.min_diff_bound(&v, &u).is_some_and(|d| d <= c1 - c2 - 1)
                            }
                            _ => false,
                        };
                    }
                }
                if proven {
                    Ok(())
                } else {
                    Err(format!(
                        "symbolic intervals [{}, {}] vs [{}, {}] do not satisfy proof",
                        l.lo, l.hi, r.lo, r.hi
                    ))
                }
            }
            ExprKind::Call { callee, args } => {
                if let ExprKind::Field { object, field } = &callee.kind {
                    if let ExprKind::Ident(m) = &object.kind {
                        if m == "Verify" && field == "interval_safe" && args.len() == 4 {
                            let vmin = self.eval_expr_interval(&args[0]);
                            let vmax = self.eval_expr_interval(&args[1]);
                            let lo = self.eval_expr_interval(&args[2]);
                            let hi = self.eval_expr_interval(&args[3]);
                            if vmin.lo <= vmax.hi && vmin.lo >= lo.hi && vmax.hi <= hi.lo {
                                return Ok(());
                            }
                            return Err(format!(
                                "interval [{}, {}] exceeds bounds [{}, {}]",
                                vmin.lo, vmax.hi, lo.hi, hi.lo
                            ));
                        }
                    }
                }
                Err("expression could not be statically proven by interval solver".into())
            }
            _ => Err("expression could not be statically proven by interval solver".into()),
        }
    }

    fn disprove_bool_expr(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Bool(b) => !b,
            ExprKind::Binary { op, left, right } => {
                let l = self.eval_expr_interval(left);
                let r = self.eval_expr_interval(right);
                match op {
                    BinOp::Ge => l.hi < r.lo,
                    BinOp::Gt => l.hi <= r.lo,
                    BinOp::Le => l.lo > r.hi,
                    BinOp::Lt => l.lo >= r.hi,
                    BinOp::Eq => l.hi < r.lo || r.hi < l.lo,
                    BinOp::Ne => l.lo == l.hi && r.lo == r.hi && l.lo == r.lo,
                    BinOp::And => self.disprove_bool_expr(left) || self.disprove_bool_expr(right),
                    BinOp::Or => self.disprove_bool_expr(left) && self.disprove_bool_expr(right),
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn require_capability(&mut self, cap: &str, span: Span) {
        if !self.active_caps.contains(cap) {
            self.err(
                span,
                format!(
                    "missing capability `{cap}`: add `needs {{ {cap} }}` or wrap with `provide {{ {cap}: ... }}`"
                ),
            );
        }
    }

    fn check_items(&mut self, program: &Program) {
        for item in &program.items {
            match item {
                Item::Fn(f) | Item::Workflow(f) => self.check_fn(f),
                Item::Tool(t) => {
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
                    self.check_fn(&decl);
                }
                Item::Agent(a) => self.check_agent(a),
                Item::Test(t) => {
                    self.push_scope();
                    self.active_caps.clear();
                    self.current_return_type = Type::Unit;
                    self.check_block(&t.body);
                    self.pop_scope();
                }
                Item::Fuzz(fz) => {
                    self.push_scope();
                    self.active_caps.clear();
                    self.current_return_type = Type::Unit;
                    self.bind(fz.seed_param.clone(), Type::Int, false);
                    self.check_block(&fz.body);
                    self.pop_scope();
                }
                Item::Protocol(p) => self.check_protocol(p),
                _ => {}
            }
        }
    }

    fn check_protocol(&mut self, p: &ProtocolDecl) {
        for edge in &p.edges {
            if !self.info.agents.is_empty()
                && !self.info.agents.contains_key(&edge.from)
                && edge.from != "User"
                && edge.from != "Orchestrator"
            {
                self.err(
                    edge.span,
                    format!(
                        "protocol `{}` references undeclared agent `{}`",
                        p.name, edge.from
                    ),
                );
            }
            if !self.info.agents.is_empty()
                && !self.info.agents.contains_key(&edge.to)
                && edge.to != "User"
                && edge.to != "Orchestrator"
                && edge.to != "Done"
            {
                self.err(
                    edge.span,
                    format!(
                        "protocol `{}` references undeclared agent `{}`",
                        p.name, edge.to
                    ),
                );
            }
        }
    }

    fn check_fn(&mut self, f: &FnDecl) {
        self.push_scope();
        let prev_caps = self.active_caps.clone();
        self.active_caps = f.needs.iter().cloned().collect();
        let ret = f
            .return_type
            .as_ref()
            .map(|t| self.resolve_type(t))
            .unwrap_or(Type::Unit);
        self.current_return_type = ret.clone();

        for p in &f.params {
            let pty = self.resolve_type(&p.ty);
            if let Some(iv) = self.extract_refinement_interval(&pty) {
                self.bind_interval(p.name.clone(), iv);
            } else if matches!(pty.unwrap_refinement(), Type::Int) {
                self.bind_interval(p.name.clone(), Interval::top());
            }
            self.bind(p.name.clone(), pty, false);
        }
        let body_ty = self.check_block(&f.body);
        if ret != Type::Unit && !body_ty.is_compatible(&ret) {
            self.err(
                f.body.span,
                format!(
                    "function `{}` expects return type {:?}, got {:?}",
                    f.name, ret, body_ty
                ),
            );
        }
        self.active_caps = prev_caps;
        self.pop_scope();
    }

    fn check_agent(&mut self, a: &AgentDecl) {
        if let Some(m) = &a.model {
            let mty = self.check_expr(m);
            if !mty.is_compatible(&Type::Str) {
                self.err(m.span, "agent `model` must be a Str");
            }
        }
        if let Some(s) = &a.system {
            let sty = self.check_expr(s);
            if !sty.is_compatible(&Type::Str) {
                self.err(s.span, "agent `system` must be a Str");
            }
        }
        for al in &a.allows {
            let vty = self.check_expr(&al.value);
            if !vty.is_compatible(&Type::Int) {
                self.err(al.span, format!("allowance `{}` must be an Int", al.key));
            }
        }

        let prev_caps = self.active_caps.clone();
        self.active_caps = a.needs.iter().cloned().collect();
        for h in &a.handlers {
            self.push_scope();
            for p in &h.params {
                let ty = self.resolve_type(&p.ty);
                if let Some(iv) = self.extract_refinement_interval(&ty) {
                    self.bind_interval(p.name.clone(), iv);
                }
                self.bind(p.name.clone(), ty, false);
            }
            let expected = h
                .return_type
                .as_ref()
                .map(|t| self.resolve_type(t))
                .unwrap_or(Type::Unit);
            self.current_return_type = expected.clone();
            let got = self.check_block(&h.body);
            if expected != Type::Unit && !got.is_compatible(&expected) {
                self.err(
                    h.span,
                    format!(
                        "agent `{}` handler `{}` expected {:?}, got {:?}",
                        a.name, h.name, expected, got
                    ),
                );
            }
            self.pop_scope();
        }
        self.active_caps = prev_caps;
    }

    fn check_block(&mut self, block: &Block) -> Type {
        self.push_scope();
        for stmt in &block.stmts {
            self.check_stmt(stmt);
        }
        let ty = if let Some(tail) = &block.tail {
            self.check_expr(tail)
        } else {
            Type::Unit
        };
        self.pop_scope();
        ty
    }

    fn check_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let {
                mutable,
                name,
                ty,
                value,
                span,
            } => {
                let vty = self.check_expr(value);
                let val_iv = self.eval_expr_interval(value);
                let final_ty = if let Some(te) = ty {
                    let declared = self.resolve_type(te);
                    if !vty.is_compatible(&declared) {
                        self.err(
                            *span,
                            format!(
                                "type mismatch in `let {name}`: expected {:?}, got {:?}",
                                declared, vty
                            ),
                        );
                    }
                    if let Type::Refinement { name: rname, .. } = &declared {
                        self.check_literal_refinement(rname, value, *span);
                    }
                    declared
                } else {
                    vty
                };
                let bound_iv = if let Some(ref_iv) = self.extract_refinement_interval(&final_ty) {
                    let met = val_iv.meet(ref_iv);
                    if met.is_empty() && !matches!(value.kind, ExprKind::Int(_)) {
                        self.err(
                            *span,
                            format!(
                                "refinement on `{name}` violated: value interval [{}, {}] outside [{}, {}]",
                                val_iv.lo, val_iv.hi, ref_iv.lo, ref_iv.hi
                            ),
                        );
                        ref_iv
                    } else if val_iv.fits_i64() && (val_iv.lo > ref_iv.lo || val_iv.hi < ref_iv.hi) {
                        met
                    } else {
                        ref_iv
                    }
                } else {
                    val_iv
                };
                self.bind(name.clone(), final_ty, *mutable);
                self.bind_interval(name.clone(), bound_iv);
                if let Some((rhs_var, off)) = extract_linear_var_offset(value) {
                    if &rhs_var != name {
                        self.add_rel_edge(name.clone(), rhs_var.clone(), off);
                        self.add_rel_edge(rhs_var, name.clone(), off.saturating_neg());
                    }
                }
            }
            Stmt::Assign {
                target,
                op,
                value,
                span,
            } => {
                if let ExprKind::Ident(name) = &target.kind {
                    if let Some(b) = self.lookup(name).cloned() {
                        if !b.mutable {
                            self.err(*span, format!("cannot assign to immutable variable `{name}`"));
                        }
                        let vty = self.check_expr(value);
                        if !vty.is_compatible(&b.ty) {
                            self.err(
                                *span,
                                format!("cannot assign {:?} to `{name}` of type {:?}", vty, b.ty),
                            );
                        }
                        self.clear_rel_edges_for(name);
                        let cur_iv = self.lookup_interval(name).unwrap_or_else(Interval::top);
                        let val_iv = self.eval_expr_interval(value);
                        let next_iv = match op {
                            AssignOp::Assign => val_iv,
                            AssignOp::AddAssign => cur_iv.add(val_iv),
                            AssignOp::SubAssign => cur_iv.sub(val_iv),
                        };
                        self.bind_interval(name.clone(), next_iv);
                    } else {
                        self.err(*span, format!("undefined variable `{name}`"));
                    }
                } else {
                    self.check_expr(target);
                    self.check_expr(value);
                }
            }
            Stmt::While { cond, body, span } => {
                let cty = self.check_expr(cond);
                if !cty.is_compatible(&Type::Bool) {
                    self.err(*span, format!("`while` condition must be Bool, got {:?}", cty));
                }
                self.check_block(body);
            }
            Stmt::For {
                var,
                iter,
                body,
                span,
            } => {
                let ity = self.check_expr(iter);
                let elem_ty = match ity.unwrap_refinement() {
                    Type::Range => Type::Int,
                    Type::List(inner) => (**inner).clone(),
                    Type::Any => Type::Any,
                    other => {
                        self.err(*span, format!("cannot iterate over type {:?}", other));
                        Type::Any
                    }
                };
                self.push_scope();
                self.bind(var.clone(), elem_ty, false);
                if let ExprKind::Binary { op: BinOp::Range, left, right } = &iter.kind {
                    let l = self.eval_expr_interval(left);
                    let r = self.eval_expr_interval(right);
                    self.bind_interval(
                        var.clone(),
                        Interval {
                            lo: l.lo,
                            hi: r.hi.saturating_sub(1),
                        },
                    );
                }
                self.check_block(body);
                self.pop_scope();
            }
            Stmt::Return { value, span } => {
                let rty = if let Some(v) = value {
                    self.check_expr(v)
                } else {
                    Type::Unit
                };
                if !rty.is_compatible(&self.current_return_type) {
                    self.err(
                        *span,
                        format!(
                            "return type mismatch: expected {:?}, got {:?}",
                            self.current_return_type, rty
                        ),
                    );
                }
            }
            Stmt::Assert { cond, message, span }
            | Stmt::Require { cond, message, span }
            | Stmt::Ensure { cond, message, span } => {
                let cty = self.check_expr(cond);
                if !cty.is_compatible(&Type::Bool) {
                    self.err(*span, format!("contract/assert condition expects Bool, got {:?}", cty));
                }
                self.refine_intervals_for_cond(cond, true);
                if let Some(m) = message {
                    self.check_expr(m);
                }
            }
            Stmt::Expr { expr, .. } => {
                self.check_expr(expr);
            }
        }
    }

    fn check_literal_refinement(&mut self, name: &str, expr: &Expr, span: Span) {
        let Some((_, pred)) = self.info.refinements.get(name).cloned() else {
            return;
        };
        if let ExprKind::Int(val) = expr.kind {
            if let Some(ok) = eval_int_refinement(&pred, val) {
                if !ok {
                    self.err(
                        span,
                        format!("refinement `{name}` violated by compile-time constant {val}"),
                    );
                }
            }
        }
    }

    fn check_expr(&mut self, expr: &Expr) -> Type {
        match &expr.kind {
            ExprKind::Int(_) => Type::Int,
            ExprKind::Float(_) => Type::Float,
            ExprKind::Bool(_) => Type::Bool,
            ExprKind::Str(_) => Type::Str,
            ExprKind::InterpStr(parts) => {
                for p in parts {
                    if let StrPart::Expr(e) = p {
                        let ty = self.check_expr(e);
                        if ty.contains_secret() {
                            self.err(
                                e.span,
                                "information-flow leak: Secret value cannot be interpolated into string without `Secret.redact(...)`",
                            );
                        }
                    }
                }
                Type::Str
            }
            ExprKind::SelfRef => Type::Int,
            ExprKind::Ident(name) => {
                if matches!(
                    name.as_str(),
                    "Llm"
                        | "Fs"
                        | "Clock"
                        | "Trace"
                        | "Net"
                        | "Secret"
                        | "Security"
                        | "Snapshot"
                        | "Policy"
                        | "Protocol"
                        | "Memory"
                        | "Blackboard"
                        | "Trust"
                        | "Circuit"
                        | "Tape"
                        | "Crypto"
                        | "RateLimit"
                        | "Lock"
                        | "Budget"
                        | "Diff"
                        | "Json"
                        | "Polyglot"
                        | "Matrix"
                        | "Guard"
                        | "Canary"
                        | "Quorum"
                        | "Sanitize"
                        | "Entropy"
                        | "Lease"
                        | "Quarantine"
                        | "RedTeam"
                        | "Base64"
                        | "Token"
                        | "Vault"
                        | "Egress"
                        | "Schema"
                        | "PqSig"
                        | "Defense"
                        | "Nonce"
                        | "Anomaly"
                        | "Hex"
                        | "Aead"
                        | "ZkProof"
                        | "Totp"
                        | "Dlp"
                        | "Stego"
                        | "Dag"
                        | "Escrow"
                        | "Slashing"
                        | "Firewall"
                        | "Syscall"
                        | "Sbom"
                        | "Drift"
                        | "Watermark"
                        | "Sandbox"
                        | "PqMerkle"
                        | "PqKem"
                        | "ToT"
                        | "Vector"
                        | "AgentMemory"
                        | "HumanGate"
                        | "Mcp"
                        | "A2A"
                        | "Skill"
                        | "Rag"
                        | "Eval"
                        | "Metrics"
                        | "Kcp"
                        | "MlKem768"
                        | "MlDsa65"
                        | "Receipt"
                        | "Verify"
                        | "Ann"
                        | "Boost"
                        | "Neural"
                        | "Shadow"
                        | "Prophecy"
                        | "Enterprise"
                        | "Attest"
                        | "Cluster"
                        | "Billing"
                        | "Postman"
                ) {
                    return Type::Module(name.clone());
                }
                if let Some(b) = self.lookup(name) {
                    b.ty.clone()
                } else if self.info.enums.contains_key(name) {
                    Type::Module(name.clone())
                } else {
                    self.err(expr.span, format!("undefined identifier `{name}`"));
                    Type::Any
                }
            }
            ExprKind::List(items) => {
                let mut elem = Type::Any;
                for (i, item) in items.iter().enumerate() {
                    let t = self.check_expr(item);
                    if i == 0 {
                        elem = t;
                    }
                }
                Type::List(Box::new(elem))
            }
            ExprKind::Map(entries) => {
                let mut kt = Type::Str;
                let mut vt = Type::Any;
                for (i, (k, v)) in entries.iter().enumerate() {
                    let kty = self.check_expr(k);
                    let vty = self.check_expr(v);
                    if i == 0 {
                        kt = kty;
                        vt = vty;
                    }
                }
                Type::Map(Box::new(kt), Box::new(vt))
            }
            ExprKind::StructInit { name, fields } => {
                let Some(def) = self.info.structs.get(name).cloned() else {
                    self.err(expr.span, format!("unknown struct `{name}`"));
                    return Type::Any;
                };
                for f in fields {
                    let vty = self.check_expr(&f.value);
                    if let Some(expected) = def.get(&f.name) {
                        if !vty.is_compatible(expected) {
                            self.err(
                                f.span,
                                format!(
                                    "field `{name}.{}` expected {:?}, got {:?}",
                                    f.name, expected, vty
                                ),
                            );
                        }
                    } else {
                        self.err(f.span, format!("struct `{name}` has no field `{}`", f.name));
                    }
                }
                Type::Struct(name.clone())
            }
            ExprKind::Unary { op, expr: inner } => {
                let ty = self.check_expr(inner);
                match op {
                    UnaryOp::Neg => ty,
                    UnaryOp::Not => Type::Bool,
                }
            }
            ExprKind::Binary { op, left, right } => {
                if *op == BinOp::Pipe {
                    let lty = self.check_expr(left);
                    return match &right.kind {
                        ExprKind::Ident(fn_name) => self.check_call_by_name(fn_name, vec![lty], right.span),
                        ExprKind::Call { callee, args } => {
                            let mut arg_tys = vec![lty];
                            for a in args {
                                arg_tys.push(self.check_expr(a));
                            }
                            if let ExprKind::Ident(fn_name) = &callee.kind {
                                self.check_call_by_name(fn_name, arg_tys, expr.span)
                            } else {
                                self.check_expr(callee);
                                Type::Any
                            }
                        }
                        _ => {
                            self.check_expr(right);
                            Type::Any
                        }
                    };
                }
                let lty = self.check_expr(left);
                let rty = self.check_expr(right);
                if matches!(op, BinOp::Div | BinOp::Mod) {
                    let r_iv = self.eval_expr_interval(right);
                    if r_iv.lo == 0 && r_iv.hi == 0 {
                        self.err(
                            right.span,
                            "division by zero: divisor proven statically equal to 0",
                        );
                    }
                }
                match op {
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                        if *op == BinOp::Add
                            && (lty.unwrap_refinement() == &Type::Str
                                || rty.unwrap_refinement() == &Type::Str)
                        {
                            Type::Str
                        } else if lty.unwrap_refinement() == &Type::Float
                            || rty.unwrap_refinement() == &Type::Float
                        {
                            Type::Float
                        } else {
                            lty
                        }
                    }
                    BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => Type::Bool,
                    BinOp::And | BinOp::Or => Type::Bool,
                    BinOp::Range => Type::Range,
                    BinOp::Pipe => unreachable!(),
                }
            }
            ExprKind::Call { callee, args } => {
                let arg_tys: Vec<Type> = args.iter().map(|a| self.check_expr(a)).collect();
                match &callee.kind {
                    ExprKind::Ident(name) => self.check_call_by_name(name, arg_tys, expr.span),
                    ExprKind::Field { object, field } => {
                        if let ExprKind::Ident(mod_name) = &object.kind {
                            if let Some(variants) = self.info.enums.get(mod_name) {
                                if variants.contains_key(field) {
                                    return Type::Enum(mod_name.clone());
                                }
                            }
                            if mod_name == "Verify" && field == "prove" {
                                if let Some(cond_expr) = args.first() {
                                    if let Err(reason) = self.prove_bool_expr(cond_expr) {
                                        self.err(
                                            expr.span,
                                            format!("Verify.prove failed: {reason}"),
                                        );
                                    }
                                }
                            }
                            return self.check_builtin_module_call(mod_name, field, &arg_tys, expr.span);
                        }
                        self.check_expr(object);
                        Type::Any
                    }
                    _ => {
                        self.check_expr(callee);
                        Type::Any
                    }
                }
            }
            ExprKind::Field { object, field } => {
                let oty = self.check_expr(object);
                match oty.unwrap_refinement() {
                    Type::Struct(sname) => {
                        if let Some(fields) = self.info.structs.get(sname) {
                            if let Some(fty) = fields.get(field) {
                                return fty.clone();
                            }
                        }
                        self.err(expr.span, format!("unknown field `{sname}.{field}`"));
                        Type::Any
                    }
                    Type::Module(m) => {
                        if let Some(variants) = self.info.enums.get(m) {
                            if variants.contains_key(field) {
                                return Type::Enum(m.clone());
                            }
                        }
                        Type::Any
                    }
                    _ => Type::Any,
                }
            }
            ExprKind::Index { object, index } => {
                let oty = self.check_expr(object);
                self.check_expr(index);
                match oty.unwrap_refinement() {
                    Type::List(inner) => (**inner).clone(),
                    Type::Map(_, val) => (**val).clone(),
                    _ => Type::Any,
                }
            }
            ExprKind::If {
                cond,
                then_block,
                else_block,
            } => {
                let cty = self.check_expr(cond);
                if !cty.is_compatible(&Type::Bool) {
                    self.err(cond.span, format!("`if` condition must be Bool, got {:?}", cty));
                }
                self.push_scope();
                self.refine_intervals_for_cond(cond, true);
                let t1 = self.check_block(then_block);
                self.pop_scope();
                if let Some(eb) = else_block {
                    self.push_scope();
                    self.refine_intervals_for_cond(cond, false);
                    let _t2 = self.check_block(eb);
                    self.pop_scope();
                    t1
                } else {
                    Type::Unit
                }
            }
            ExprKind::Match { scrutinee, arms } => {
                let sty = self.check_expr(scrutinee);
                let mut ret = Type::Any;
                for (i, arm) in arms.iter().enumerate() {
                    self.push_scope();
                    self.bind_pattern(&arm.pattern, &sty);
                    let aty = self.check_expr(&arm.body);
                    if i == 0 {
                        ret = aty;
                    }
                    self.pop_scope();
                }
                ret
            }
            ExprKind::Block(b) => self.check_block(b),
            ExprKind::Spawn { agent, init_fields } => {
                for f in init_fields {
                    self.check_expr(&f.value);
                }
                if !self.info.agents.contains_key(agent) {
                    self.err(expr.span, format!("cannot spawn undeclared agent `{agent}`"));
                }
                Type::AgentHandle(agent.clone())
            }
            ExprKind::Ask { target, payload } => {
                let tty = self.check_expr(target);
                let pty = self.check_expr(payload);
                if pty.contains_secret() {
                    self.err(
                        payload.span,
                        "information-flow leak: Secret value cannot be sent via `ask` without `Secret.redact(...)`",
                    );
                }
                match tty.unwrap_refinement() {
                    Type::AgentHandle(agent_name) => {
                        if let Some(ainfo) = self.info.agents.get(agent_name).cloned() {
                            for cap in &ainfo.needs {
                                self.require_capability(cap, expr.span);
                            }
                            if let Some(expected_p) = ainfo.ask_param {
                                if !pty.is_compatible(&expected_p) {
                                    self.err(
                                        payload.span,
                                        format!(
                                            "agent `{agent_name}` expects ask payload {:?}, got {:?}",
                                            expected_p, pty
                                        ),
                                    );
                                }
                            }
                            ainfo.ask_ret.unwrap_or(Type::Str)
                        } else {
                            Type::Any
                        }
                    }
                    Type::Any => Type::Any,
                    other => {
                        self.err(
                            target.span,
                            format!("`ask` target must be an Agent handle, got {:?}", other),
                        );
                        Type::Any
                    }
                }
            }
            ExprKind::Tell { target, payload } => {
                let tty = self.check_expr(target);
                let pty = self.check_expr(payload);
                if pty.contains_secret() {
                    self.err(
                        payload.span,
                        "information-flow leak: Secret value cannot be sent via `tell` without `Secret.redact(...)`",
                    );
                }
                if let Type::AgentHandle(agent_name) = tty.unwrap_refinement() {
                    if let Some(ainfo) = self.info.agents.get(agent_name).cloned() {
                        for cap in &ainfo.needs {
                            self.require_capability(cap, expr.span);
                        }
                    }
                }
                Type::Unit
            }
            ExprKind::Parallel { branches } => {
                let is_named = branches.iter().all(|(l, _)| l.is_some());
                let mut elem = Type::Any;
                for (i, (_, br)) in branches.iter().enumerate() {
                    let t = self.check_expr(br);
                    if i == 0 {
                        elem = t;
                    }
                }
                if is_named {
                    Type::Map(Box::new(Type::Str), Box::new(elem))
                } else {
                    Type::List(Box::new(elem))
                }
            }
            ExprKind::Race { branches } => {
                let mut first = Type::Any;
                for (i, (_, br)) in branches.iter().enumerate() {
                    let t = self.check_expr(br);
                    if i == 0 {
                        first = t;
                    }
                }
                first
            }
            ExprKind::Retry { attempts, body } => {
                let aty = self.check_expr(attempts);
                if !aty.is_compatible(&Type::Int) {
                    self.err(attempts.span, "`retry` attempts must be Int");
                }
                self.check_block(body)
            }
            ExprKind::Consensus { quorum, branches } => {
                let qty = self.check_expr(quorum);
                if !qty.is_compatible(&Type::Int) {
                    self.err(quorum.span, "`consensus` quorum must be Int");
                }
                let mut first = Type::Any;
                for (i, (_, br)) in branches.iter().enumerate() {
                    let t = self.check_expr(br);
                    if i == 0 {
                        first = t;
                    }
                }
                first
            }
            ExprKind::Provide { bindings, body } => {
                let prev = self.active_caps.clone();
                for b in bindings {
                    self.check_expr(&b.provider);
                    self.active_caps.insert(b.capability.clone());
                }
                let ty = self.check_block(body);
                self.active_caps = prev;
                ty
            }
        }
    }

    fn bind_pattern(&mut self, pat: &Pattern, scrutinee_ty: &Type) {
        match pat {
            Pattern::Ident(name, _) => {
                self.bind(name.clone(), scrutinee_ty.clone(), false);
            }
            Pattern::Variant { bindings, .. } => {
                for b in bindings {
                    self.bind_pattern(b, &Type::Any);
                }
            }
            _ => {}
        }
    }

    fn check_call_by_name(&mut self, name: &str, arg_tys: Vec<Type>, span: Span) -> Type {
        if matches!(name, "print" | "println" | "str")
            && arg_tys.iter().any(|t| t.contains_secret())
        {
            self.err(
                span,
                format!(
                    "information-flow leak: Secret value cannot flow into `{name}` without `Secret.redact(...)`"
                ),
            );
        }
        let Some(sig) = self.info.functions.get(name).cloned() else {
            self.err(span, format!("undefined function `{name}`"));
            return Type::Any;
        };
        if arg_tys.len() != sig.params.len() {
            self.err(
                span,
                format!(
                    "function `{name}` expects {} arguments, got {}",
                    sig.params.len(),
                    arg_tys.len()
                ),
            );
        } else {
            for (i, (got, exp)) in arg_tys.iter().zip(sig.params.iter()).enumerate() {
                if !got.is_compatible(exp) {
                    self.err(
                        span,
                        format!(
                            "argument {} of `{name}` expected {:?}, got {:?}",
                            i + 1,
                            exp,
                            got
                        ),
                    );
                }
            }
        }
        for cap in &sig.needs {
            self.require_capability(cap, span);
        }
        sig.ret
    }

    fn check_builtin_module_call(
        &mut self,
        module: &str,
        method: &str,
        args: &[Type],
        span: Span,
    ) -> Type {
        match (module, method) {
            ("Secret", "wrap") => {
                let inner = args.first().cloned().unwrap_or(Type::Str);
                Type::Secret(Box::new(inner))
            }
            ("Secret", "redact") => Type::Str,
            ("Security", "taint") => {
                let inner = args.first().cloned().unwrap_or(Type::Str);
                Type::Tainted(Box::new(inner))
            }
            ("Security", "is_tainted") | ("Security", "guard_prompt") => Type::Bool,
            ("Security", "sanitize_path")
            | ("Security", "sanitize_url")
            | ("Security", "scrub_pii")
            | ("Security", "attest") => Type::Str,
            ("Security", "audit") => {
                self.require_capability("Fs", span);
                Type::Str
            }
            ("Snapshot", "capture") => Type::Int,
            ("Snapshot", "diff") => Type::Str,
            ("Policy", "lock") => Type::Str,
            ("Policy", "verify") => Type::Bool,
            ("Protocol", "begin") => Type::Int,
            ("Protocol", "advance") | ("Protocol", "check_acyclic") => Type::Bool,
            ("Memory", "checkpoint") | ("Memory", "len") => Type::Int,
            ("Memory", "rollback") => Type::Bool,
            ("Blackboard", "post") => Type::Unit,
            ("Blackboard", "read") => Type::Any,
            ("Blackboard", "topics") => Type::List(Box::new(Type::Str)),
            ("Trust", "score") | ("Trust", "reward") | ("Trust", "penalize") => Type::Int,
            ("Circuit", "is_open") | ("Circuit", "record_failure") => Type::Bool,
            ("Circuit", "record_success") | ("Circuit", "reset") => Type::Unit,
            ("Tape", "int") => Type::Int,
            ("Tape", "str") => Type::Str,
            ("Tape", "choice") => Type::Any,
            ("Crypto", "sha256")
            | ("Crypto", "sha3_256")
            | ("Crypto", "hmac_sha256")
            | ("Crypto", "hkdf_sha256")
            | ("Crypto", "merkle_root")
            | ("Crypto", "uuid_v4_from_seed") => Type::Str,
            ("Crypto", "constant_time_eq") => Type::Bool,
            ("RateLimit", "allow") => Type::Bool,
            ("RateLimit", "reset") => Type::Unit,
            ("Lock", "acquire") | ("Lock", "release") => Type::Bool,
            ("Budget", "set") => Type::Unit,
            ("Budget", "spend") => Type::Bool,
            ("Budget", "remaining") => Type::Int,
            ("Diff", "text") => Type::Str,
            ("Json", "escape") | ("Json", "extract") => Type::Str,
            ("Polyglot", "detect") => Type::Str,
            ("Polyglot", "languages") => Type::List(Box::new(Type::Str)),
            ("Matrix", "run_loop_check") | ("Matrix", "next_frontier") => Type::Str,
            ("Matrix", "n_plus_1_scope") => Type::Int,
            ("Guard", "is_email")
            | ("Guard", "is_uuid")
            | ("Guard", "no_sqli")
            | ("Guard", "no_cmdi")
            | ("Guard", "no_trojan_unicode") => Type::Bool,
            ("Canary", "plant") => Type::Str,
            ("Canary", "check_leak") => Type::Bool,
            ("Quorum", "majority") => Type::Str,
            ("Quorum", "agree_ratio") => Type::Int,
            ("Sanitize", "html") | ("Sanitize", "sql_ident") | ("Sanitize", "filename") => {
                Type::Str
            }
            ("Entropy", "bits") => Type::Float,
            ("Entropy", "is_strong_secret") => Type::Bool,
            ("Lease", "issue") => Type::Int,
            ("Lease", "is_valid") | ("Lease", "revoke") => Type::Bool,
            ("Quarantine", "isolate")
            | ("Quarantine", "is_isolated")
            | ("Quarantine", "release") => Type::Bool,
            ("RedTeam", "prompt_probes") => Type::List(Box::new(Type::Str)),
            ("RedTeam", "scan_snippet") => Type::Str,
            ("Base64", "encode") | ("Base64", "decode") | ("Base64", "url_encode") => Type::Str,
            ("Token", "sign_hs256") | ("Token", "claims") => Type::Str,
            ("Token", "verify_hs256") => Type::Bool,
            ("Vault", "seal") | ("Vault", "unseal") => Type::Str,
            ("Egress", "allow_host") => Type::Unit,
            ("Egress", "check_url") => Type::Bool,
            ("Schema", "require_keys") | ("Schema", "in_range") => Type::Bool,
            ("PqSig", "pubkey") | ("PqSig", "sign") => Type::Str,
            ("PqSig", "verify") | ("PqSig", "is_quantum_safe") => Type::Bool,
            ("Defense", "pin_tool") => Type::Str,
            ("Defense", "verify_tool") | ("Defense", "scan_indirect_injection") => Type::Bool,
            ("Nonce", "consume") => Type::Bool,
            ("Anomaly", "check_spike") => Type::Bool,
            ("Quorum", "bft_threshold") => Type::Int,
            ("Hex", "encode") | ("Hex", "decode") => Type::Str,
            ("Aead", "encrypt") | ("Aead", "decrypt") => Type::Str,
            ("ZkProof", "commit") => Type::Str,
            ("ZkProof", "verify") => Type::Bool,
            ("Totp", "generate") => Type::Str,
            ("Totp", "verify") => Type::Bool,
            ("Dlp", "has_sensitive") => Type::Bool,
            ("Dlp", "mask") => Type::Str,
            ("Stego", "has_hidden") => Type::Bool,
            ("Stego", "strip") => Type::Str,
            ("Dag", "add_edge") => Type::Bool,
            ("Dag", "topo_order") => Type::List(Box::new(Type::Str)),
            ("Escrow", "lock") | ("Escrow", "release") => Type::Bool,
            ("Slashing", "stake") | ("Slashing", "slash") | ("Slashing", "balance") => Type::Int,
            ("Firewall", "inspect_http") => Type::Str,
            ("Syscall", "permit") => Type::Unit,
            ("Syscall", "check") => Type::Bool,
            ("Sbom", "scan") => {
                self.require_capability("Fs", span);
                Type::Str
            }
            ("Drift", "similarity_pct") => Type::Int,
            ("Watermark", "embed") => Type::Str,
            ("Watermark", "verify") => Type::Bool,
            ("Sandbox", "classify") => Type::Str,
            ("PqMerkle", "keygen") | ("PqMerkle", "sign") => Type::Str,
            ("PqMerkle", "verify") => Type::Bool,
            ("PqKem", "keygen")
            | ("PqKem", "encapsulate")
            | ("PqKem", "ciphertext")
            | ("PqKem", "shared_secret")
            | ("PqKem", "decapsulate") => Type::Str,
            ("ToT", "create") | ("ToT", "branch") => Type::Str,
            ("ToT", "best_path") => Type::List(Box::new(Type::Str)),
            ("ToT", "prune") => Type::Int,
            ("Vector", "upsert") => {
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        "information-flow leak: Secret value cannot be indexed into `Vector.upsert`",
                    );
                }
                Type::Bool
            }
            ("Vector", "bind_wal") | ("Vector", "similarity") => Type::Int,
            ("Vector", "search") | ("Vector", "rerank") => Type::List(Box::new(Type::Str)),
            ("AgentMemory", "remember") | ("AgentMemory", "forget") => Type::Bool,
            ("AgentMemory", "recall") => Type::List(Box::new(Type::Str)),
            ("AgentMemory", "snapshot_tier") | ("AgentMemory", "bind_wal") => Type::Int,
            ("HumanGate", "set_policy") => Type::Unit,
            ("HumanGate", "approve") | ("HumanGate", "interrupt") => Type::Bool,
            ("HumanGate", "resume") | ("HumanGate", "status") => Type::Str,
            ("HumanGate", "bind_wal") => Type::Int,
            ("Mcp", "register_tool") | ("Mcp", "tools_list") | ("Mcp", "audit_manifest") => {
                Type::Str
            }
            ("Mcp", "call_envelope") => {
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        "information-flow leak: Secret value cannot flow into `Mcp.call_envelope`",
                    );
                }
                Type::Str
            }
            ("A2A", "card") | ("A2A", "complete_task") | ("A2A", "task_status") => Type::Str,
            ("A2A", "send_task") => {
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        "information-flow leak: Secret value cannot flow into `A2A.send_task`",
                    );
                }
                Type::Str
            }
            ("Skill", "register") => Type::Bool,
            ("Skill", "match_skills") => Type::List(Box::new(Type::Str)),
            ("Skill", "load") => Type::Str,
            ("Rag", "route") | ("Rag", "corrective_retrieve") => Type::Str,
            ("Rag", "grade_relevance") => Type::Int,
            ("Eval", "exact") | ("Eval", "faithfulness") | ("Eval", "rubric") => Type::Int,
            ("Metrics", "record_task") => Type::Unit,
            ("Metrics", "success_rate_pct")
            | ("Metrics", "avg_latency_ms")
            | ("Metrics", "escalation_rate_pct")
            | ("Metrics", "tool_accuracy_pct") => Type::Int,
            ("Metrics", "report") | ("Metrics", "export_otel") => Type::Str,
            ("Kcp", "mint_cap")
            | ("Kcp", "attenuate_cap")
            | ("Kcp", "sanitize_response")
            | ("Kcp", "quorum_verify")
            | ("Kcp", "seal_call")
            | ("Kcp", "open_call") => Type::Str,
            ("Kcp", "exec_cap") | ("Kcp", "tcp_call") => {
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        format!(
                            "information-flow leak: Secret value cannot flow into `{module}.{method}`"
                        ),
                    );
                }
                Type::Str
            }
            ("Kcp", "check_intent") => Type::Bool,
            ("MlKem768", "keygen_ek")
            | ("MlKem768", "keygen_dk")
            | ("MlKem768", "encapsulate")
            | ("MlKem768", "ciphertext")
            | ("MlKem768", "shared_secret")
            | ("MlKem768", "decapsulate") => Type::Str,
            ("MlDsa65", "keygen_pk") | ("MlDsa65", "keygen_sk") | ("MlDsa65", "sign") => Type::Str,
            ("MlDsa65", "verify") => Type::Bool,
            ("Receipt", "issue") => {
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        "information-flow leak: Secret value cannot flow into `Receipt.issue`",
                    );
                }
                Type::Str
            }
            ("Receipt", "verify") => Type::Bool,
            ("Llm", "complete") | ("Llm", "chat") => {
                self.require_capability("Llm", span);
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        format!(
                            "information-flow leak: Secret value cannot flow into `{module}.{method}`"
                        ),
                    );
                }
                Type::Str
            }
            ("Llm", "Http") => {
                if args.first().is_some_and(|t| t.contains_taint()) {
                    self.err(
                        span,
                        "taint violation: Tainted URL cannot flow into `Llm.Http` without `Security.sanitize_url(...)`",
                    );
                }
                Type::Any
            }
            ("Llm", "Local") | ("Llm", "Scripted") | ("Llm", "RuleBased") | ("Llm", "Echo") => {
                Type::Any
            }
            ("Fs", "read") => {
                self.require_capability("Fs", span);
                if args.first().is_some_and(|t| t.contains_taint()) {
                    self.err(
                        span,
                        "taint violation: Tainted path cannot flow into `Fs.read` without `Security.sanitize_path(...)`",
                    );
                }
                Type::Str
            }
            ("Fs", "write") => {
                self.require_capability("Fs", span);
                if args.first().is_some_and(|t| t.contains_taint()) {
                    self.err(
                        span,
                        "taint violation: Tainted path cannot flow into `Fs.write` without `Security.sanitize_path(...)`",
                    );
                }
                if args.get(1).is_some_and(|t| t.contains_secret()) {
                    self.err(
                        span,
                        "information-flow leak: Secret value cannot flow into `Fs.write`",
                    );
                }
                Type::Bool
            }
            ("Fs", "exists") => {
                self.require_capability("Fs", span);
                if args.first().is_some_and(|t| t.contains_taint()) {
                    self.err(
                        span,
                        "taint violation: Tainted path cannot flow into `Fs.exists` without `Security.sanitize_path(...)`",
                    );
                }
                Type::Bool
            }
            ("Fs", "Memory") | ("Fs", "Disk") | ("Fs", "SimOs") => Type::Any,
            ("Clock", "now") => {
                self.require_capability("Clock", span);
                Type::Int
            }
            ("Clock", "Fixed") | ("Clock", "System") => Type::Any,
            ("Trace", "emit") => {
                self.require_capability("Trace", span);
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        "information-flow leak: Secret value cannot flow into `Trace.emit`",
                    );
                }
                Type::Unit
            }
            ("Trace", "count") => {
                self.require_capability("Trace", span);
                Type::Int
            }
            ("Trace", "verify_chain") => {
                self.require_capability("Trace", span);
                Type::Bool
            }
            ("Trace", "root_hash") => {
                self.require_capability("Trace", span);
                Type::Str
            }
            ("Trace", "Ledger") => Type::Any,
            ("Verify", "prove") => {
                if args.is_empty() {
                    self.err(span, "Verify.prove requires 1 boolean invariant expression");
                }
                Type::Bool
            }
            ("Verify", "interval_safe") => {
                if args.len() != 4 {
                    self.err(span, "Verify.interval_safe requires 4 Int arguments (vmin, vmax, lo, hi)");
                }
                Type::Bool
            }
            ("Ann", "create") | ("Ann", "save") => Type::Bool,
            ("Ann", "upsert") => {
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        "information-flow leak: Secret value cannot be indexed into `Ann.upsert`",
                    );
                }
                Type::Bool
            }
            ("Ann", "ingest_dir") => {
                self.require_capability("Fs", span);
                if args.get(1).is_some_and(|t| t.contains_taint()) {
                    self.err(
                        span,
                        "taint violation: Tainted directory cannot flow into `Ann.ingest_dir` without `Security.sanitize_path(...)`",
                    );
                }
                Type::Int
            }
            ("Ann", "search") => Type::List(Box::new(Type::Str)),
            ("Ann", "len") | ("Ann", "load") => Type::Int,
            ("Boost", "train_reg") | ("Boost", "train_bin") => Type::Bool,
            ("Boost", "predict") => Type::Float,
            ("Boost", "feature_gains") => Type::List(Box::new(Type::Float)),
            ("Neural", "bpe_train") => Type::Int,
            ("Neural", "bpe_encode") | ("Neural", "generate") => Type::List(Box::new(Type::Int)),
            ("Neural", "bpe_decode") | ("Neural", "complete_pretrained") => Type::Str,
            ("Neural", "transformer_init")
            | ("Neural", "save")
            | ("Neural", "load")
            | ("Neural", "load_pretrained") => Type::Bool,
            ("Neural", "train_lm") | ("Neural", "accel_benchmark") => Type::Float,
            ("Shadow", "begin") | ("Shadow", "verify") => Type::Bool,
            ("Shadow", "write") => {
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        "information-flow leak: Secret value cannot flow into `Shadow.write`",
                    );
                }
                Type::Bool
            }
            ("Shadow", "diff") | ("Shadow", "commit") => Type::Str,
            ("Shadow", "rollback") => Type::Int,
            ("Prophecy", "forecast") | ("Prophecy", "sign_cert") => Type::Str,
            ("Prophecy", "score_30d") | ("Prophecy", "score_90d") | ("Prophecy", "score_365d") => {
                Type::Float
            }
            ("Prophecy", "verify_cert") => Type::Bool,
            ("Enterprise", "keygen_pk")
            | ("Enterprise", "keygen_sk")
            | ("Enterprise", "mint_license") => Type::Str,
            ("Enterprise", "verify_license") | ("Enterprise", "check_quota") => Type::Bool,
            ("Attest", "tpm_quote") => Type::Str,
            ("Attest", "verify_quote") => Type::Bool,
            ("Cluster", "raft") | ("Cluster", "set_alive") => Type::Bool,
            ("Cluster", "elect") => Type::Int,
            ("Cluster", "replicate")
            | ("Cluster", "read")
            | ("Cluster", "status")
            | ("Cluster", "tcp_send")
            | ("Cluster", "pqc_rpc") => Type::Str,
            ("Billing", "init") => {
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        "information-flow leak: Secret value cannot be passed to `Billing.init` raw tag",
                    );
                }
                Type::Bool
            }
            ("Billing", "checkout")
            | ("Billing", "webhook_process")
            | ("Billing", "verify_active")
            | ("Billing", "portal_html")
            | ("Billing", "http_request") => Type::Str,
            ("Postman", "send") => {
                if args.get(1).is_some_and(|t| t.contains_taint()) {
                    self.err(
                        span,
                        "taint violation: Tainted URL cannot flow into `Postman.send` without `Security.sanitize_url(...)`",
                    );
                }
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        "information-flow leak: Secret value cannot flow into `Postman.send`",
                    );
                }
                Type::Str
            }
            ("Postman", "save") => {
                if args.iter().any(|t| t.contains_secret()) {
                    self.err(
                        span,
                        "information-flow leak: Secret value cannot flow into `Postman.save`",
                    );
                }
                Type::Bool
            }
            ("Postman", "load")
            | ("Postman", "env_resolve")
            | ("Postman", "pretty_json")
            | ("Postman", "mcp_call") => Type::Str,
            ("Postman", "list") => Type::List(Box::new(Type::Str)),
            ("Postman", "import_postman") | ("Postman", "import_bruno") => Type::Int,
            ("Postman", "assert_status") => Type::Bool,
            _ => {
                self.err(span, format!("unknown capability call `{module}.{method}`"));
                Type::Any
            }
        }
    }
}

fn extract_pred_self_interval(expr: &Expr) -> Option<Interval> {
    match &expr.kind {
        ExprKind::Binary { op: BinOp::And, left, right } => {
            let l = extract_pred_self_interval(left);
            let r = extract_pred_self_interval(right);
            match (l, r) {
                (Some(a), Some(b)) => Some(a.meet(b)),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            }
        }
        ExprKind::Binary { op, left, right } => {
            if matches!(left.kind, ExprKind::SelfRef) {
                if let Some(c) = eval_int_expr(right, 0) {
                    let v = c as i128;
                    return match op {
                        BinOp::Ge => Some(Interval { lo: v, hi: i64::MAX as i128 }),
                        BinOp::Gt => Some(Interval { lo: v.saturating_add(1), hi: i64::MAX as i128 }),
                        BinOp::Le => Some(Interval { lo: i64::MIN as i128, hi: v }),
                        BinOp::Lt => Some(Interval { lo: i64::MIN as i128, hi: v.saturating_sub(1) }),
                        BinOp::Eq => Some(Interval::point(v)),
                        _ => None,
                    };
                }
            }
            if matches!(right.kind, ExprKind::SelfRef) {
                if let Some(c) = eval_int_expr(left, 0) {
                    let v = c as i128;
                    return match op {
                        BinOp::Le => Some(Interval { lo: v, hi: i64::MAX as i128 }),
                        BinOp::Lt => Some(Interval { lo: v.saturating_add(1), hi: i64::MAX as i128 }),
                        BinOp::Ge => Some(Interval { lo: i64::MIN as i128, hi: v }),
                        BinOp::Gt => Some(Interval { lo: i64::MIN as i128, hi: v.saturating_sub(1) }),
                        BinOp::Eq => Some(Interval::point(v)),
                        _ => None,
                    };
                }
            }
            None
        }
        _ => None,
    }
}

fn eval_int_refinement(expr: &Expr, self_val: i64) -> Option<bool> {
    match &expr.kind {
        ExprKind::Binary { op, left, right } => match op {
            BinOp::And => Some(eval_int_refinement(left, self_val)? && eval_int_refinement(right, self_val)?),
            BinOp::Or => Some(eval_int_refinement(left, self_val)? || eval_int_refinement(right, self_val)?),
            BinOp::Ge => Some(eval_int_expr(left, self_val)? >= eval_int_expr(right, self_val)?),
            BinOp::Gt => Some(eval_int_expr(left, self_val)? > eval_int_expr(right, self_val)?),
            BinOp::Le => Some(eval_int_expr(left, self_val)? <= eval_int_expr(right, self_val)?),
            BinOp::Lt => Some(eval_int_expr(left, self_val)? < eval_int_expr(right, self_val)?),
            BinOp::Eq => Some(eval_int_expr(left, self_val)? == eval_int_expr(right, self_val)?),
            BinOp::Ne => Some(eval_int_expr(left, self_val)? != eval_int_expr(right, self_val)?),
            _ => None,
        },
        _ => None,
    }
}

fn eval_int_expr(expr: &Expr, self_val: i64) -> Option<i64> {
    match &expr.kind {
        ExprKind::Int(n) => Some(*n),
        ExprKind::SelfRef => Some(self_val),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => Some(-eval_int_expr(expr, self_val)?),
        ExprKind::Binary { op, left, right } => {
            let l = eval_int_expr(left, self_val)?;
            let r = eval_int_expr(right, self_val)?;
            match op {
                BinOp::Add => Some(l + r),
                BinOp::Sub => Some(l - r),
                BinOp::Mul => Some(l * r),
                BinOp::Div if r != 0 => Some(l / r),
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use korus_parser::Parser;

    #[test]
    fn rejects_missing_capability() {
        let src = r#"
            fn bad() -> Str {
                Llm.complete("A", "hi")
            }
        "#;
        let prog = Parser::from_source(src).unwrap();
        let errs = check_program(&prog).unwrap_err();
        assert!(errs[0].message.contains("missing capability `Llm`"));
    }

    #[test]
    fn accepts_provide_block_and_refinement() {
        let src = r#"
            type Confidence = Int where self >= 0 && self <= 100
            fn good() -> Str {
                let c: Confidence = 85
                provide { Llm: Llm.Echo() } {
                    Llm.complete("A", "score=${c}")
                }
            }
        "#;
        let prog = Parser::from_source(src).unwrap();
        assert!(check_program(&prog).is_ok());
    }

    #[test]
    fn rejects_refinement_violation() {
        let src = r#"
            type Confidence = Int where self >= 0 && self <= 100
            fn bad() {
                let c: Confidence = 150
            }
        "#;
        let prog = Parser::from_source(src).unwrap();
        let errs = check_program(&prog).unwrap_err();
        assert!(errs[0].message.contains("refinement `Confidence` violated"));
    }

    #[test]
    fn verify_prove_accepts_refinement_and_branch_narrowing() {
        let src = r#"
            type Confidence = Int where self >= 0 && self <= 100
            fn ok(c: Confidence, raw: Int) -> Bool {
                let scaled = c * 2
                let p1 = Verify.prove(scaled >= 0 && scaled <= 200)
                if raw >= 10 && raw <= 20 {
                    Verify.prove(Verify.interval_safe(raw + 1, raw + 5, 11, 25))
                } else {
                    p1
                }
            }
        "#;
        let prog = Parser::from_source(src).unwrap();
        assert!(check_program(&prog).is_ok(), "unexpected errors: {:?}", check_program(&prog).err());
    }

    #[test]
    fn verify_prove_rejects_unprovable_and_overflow() {
        let src = r#"
            type Confidence = Int where self >= 0 && self <= 100
            fn bad(c: Confidence, x: Int) -> Bool {
                let p1 = Verify.prove(c <= 50)
                let p2 = Verify.prove(x + 1 > x)
                p1 && p2
            }
        "#;
        let prog = Parser::from_source(src).unwrap();
        let errs = check_program(&prog).unwrap_err();
        assert!(errs.iter().any(|e| e.message.contains("Verify.prove failed")));
    }

    #[test]
    fn verify_rejects_proven_div_by_zero() {
        let src = r#"
            fn bad(x: Int) -> Int {
                let z = 5 - 5
                x / z
            }
        "#;
        let prog = Parser::from_source(src).unwrap();
        let errs = check_program(&prog).unwrap_err();
        assert!(errs.iter().any(|e| e.message.contains("division by zero")));
    }

    #[test]
    fn verify_prove_relational_transitive_and_square_sign() {
        let src = r#"
            type SafeRange = Int where self >= -1000 && self <= 1000
            fn relational_and_sq(a: Int, b: Int, c: Int, r: SafeRange) -> Bool {
                let b_next = b + 1
                let sq = r * r
                let ok_sq = Verify.prove(sq >= 0 && r * r >= 0)
                if a < b && b < c {
                    Verify.prove(a < c && a != c && a < b_next && b_next - b == 1)
                } else {
                    ok_sq
                }
            }
        "#;
        let prog = Parser::from_source(src).unwrap();
        assert!(
            check_program(&prog).is_ok(),
            "relational/square proof failed: {:?}",
            check_program(&prog).err()
        );
    }
}
