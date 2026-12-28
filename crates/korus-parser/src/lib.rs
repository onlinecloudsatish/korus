use korus_ast::*;
use korus_lexer::{Lexer, Span, Token, TokenKind};
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub struct ParseError {
    pub message: String,
    pub span: Span,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "parse error at {}:{}: {}",
            self.span.line, self.span.col, self.message
        )
    }
}

impl std::error::Error for ParseError {}

pub struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    pub fn from_source(src: &str) -> Result<Program, ParseError> {
        let tokens = Lexer::tokenize_all(src).map_err(|e| ParseError {
            message: e.message,
            span: e.span,
        })?;
        let mut parser = Self::new(tokens);
        parser.parse_program()
    }

    pub fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("tokens must end with Eof"))
    }

    fn peek_n(&self, n: usize) -> &Token {
        self.tokens
            .get(self.pos + n)
            .unwrap_or_else(|| self.tokens.last().expect("tokens must end with Eof"))
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if tok.kind != TokenKind::Eof {
            self.pos += 1;
        }
        tok
    }

    fn check(&self, kind: &TokenKind) -> bool {
        &self.peek().kind == kind
    }

    fn eat(&mut self, kind: &TokenKind) -> bool {
        if self.check(kind) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: &TokenKind, what: &str) -> Result<Token, ParseError> {
        if self.check(kind) {
            Ok(self.advance())
        } else {
            let tok = self.peek();
            Err(ParseError {
                message: format!("expected {what}, found {:?}", tok.kind),
                span: tok.span,
            })
        }
    }

    fn expect_ident(&mut self, what: &str) -> Result<(String, Span), ParseError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(name) => {
                self.advance();
                Ok((name, tok.span))
            }
            _ => Err(ParseError {
                message: format!("expected {what}, found {:?}", tok.kind),
                span: tok.span,
            }),
        }
    }

    pub fn parse_program(&mut self) -> Result<Program, ParseError> {
        let mut items = Vec::new();
        while !self.check(&TokenKind::Eof) {
            items.push(self.parse_item()?);
        }
        Ok(Program { items })
    }

    fn parse_item(&mut self) -> Result<Item, ParseError> {
        let is_pub = self.eat(&TokenKind::Pub);
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Fn => Ok(Item::Fn(self.parse_fn_decl(is_pub, false)?)),
            TokenKind::Workflow => Ok(Item::Workflow(self.parse_fn_decl(is_pub, true)?)),
            TokenKind::Struct => Ok(Item::Struct(self.parse_struct_decl(is_pub)?)),
            TokenKind::Enum => Ok(Item::Enum(self.parse_enum_decl(is_pub)?)),
            TokenKind::Type => Ok(Item::TypeAlias(self.parse_refinement_type(is_pub)?)),
            TokenKind::Protocol => Ok(Item::Protocol(self.parse_protocol_decl(is_pub)?)),
            TokenKind::Agent => Ok(Item::Agent(self.parse_agent_decl(is_pub)?)),
            TokenKind::Tool => Ok(Item::Tool(self.parse_tool_decl(is_pub)?)),
            TokenKind::Test => {
                if is_pub {
                    return Err(ParseError {
                        message: "`test` blocks cannot be `pub`".to_string(),
                        span: tok.span,
                    });
                }
                Ok(Item::Test(self.parse_test_decl()?))
            }
            TokenKind::Fuzz => {
                if is_pub {
                    return Err(ParseError {
                        message: "`fuzz` blocks cannot be `pub`".to_string(),
                        span: tok.span,
                    });
                }
                Ok(Item::Fuzz(self.parse_fuzz_decl()?))
            }
            _ => Err(ParseError {
                message: format!("expected top-level declaration, found {:?}", tok.kind),
                span: tok.span,
            }),
        }
    }

    fn parse_type_expr(&mut self) -> Result<TypeExpr, ParseError> {
        let (name, start_span) = self.expect_ident("type name")?;
        let mut args = Vec::new();
        let mut end_span = start_span;
        if self.eat(&TokenKind::Lt) {
            if !self.check(&TokenKind::Gt) {
                loop {
                    args.push(self.parse_type_expr()?);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
            }
            let gt = self.expect(&TokenKind::Gt, "'>'")?;
            end_span = gt.span;
        }
        Ok(TypeExpr {
            name,
            args,
            span: start_span.merge(end_span),
        })
    }

    fn parse_params(&mut self) -> Result<Vec<Param>, ParseError> {
        self.expect(&TokenKind::LParen, "'('")?;
        let mut params = Vec::new();
        if !self.check(&TokenKind::RParen) {
            loop {
                let (name, p_span) = self.expect_ident("parameter name")?;
                self.expect(&TokenKind::Colon, "':'")?;
                let ty = self.parse_type_expr()?;
                let span = p_span.merge(ty.span);
                params.push(Param { name, ty, span });
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
                if self.check(&TokenKind::RParen) {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RParen, "')'")?;
        Ok(params)
    }

    fn parse_needs_clause(&mut self) -> Result<Vec<String>, ParseError> {
        if !self.eat(&TokenKind::Needs) {
            return Ok(Vec::new());
        }
        self.expect(&TokenKind::LBrace, "'{' after needs")?;
        let mut caps = Vec::new();
        while !self.check(&TokenKind::RBrace) {
            let (cap, _) = self.expect_ident("capability name")?;
            caps.push(cap);
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBrace, "'}' after capability list")?;
        Ok(caps)
    }

    fn parse_fn_decl(&mut self, is_pub: bool, is_workflow: bool) -> Result<FnDecl, ParseError> {
        let start = self.advance().span;
        let (name, _) = self.expect_ident("function name")?;
        let params = self.parse_params()?;
        let return_type = if self.eat(&TokenKind::Arrow) {
            Some(self.parse_type_expr()?)
        } else {
            None
        };
        let needs = self.parse_needs_clause()?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(FnDecl {
            is_pub,
            is_workflow,
            name,
            params,
            return_type,
            needs,
            body,
            span,
        })
    }

    fn parse_tool_decl(&mut self, is_pub: bool) -> Result<ToolDecl, ParseError> {
        let start = self.advance().span;
        let (name, _) = self.expect_ident("tool name")?;
        let params = self.parse_params()?;
        let return_type = if self.eat(&TokenKind::Arrow) {
            Some(self.parse_type_expr()?)
        } else {
            None
        };
        let needs = self.parse_needs_clause()?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(ToolDecl {
            is_pub,
            name,
            params,
            return_type,
            needs,
            body,
            span,
        })
    }

    fn parse_struct_decl(&mut self, is_pub: bool) -> Result<StructDecl, ParseError> {
        let start = self.advance().span;
        let (name, _) = self.expect_ident("struct name")?;
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut fields = Vec::new();
        while !self.check(&TokenKind::RBrace) {
            let (fname, fspan) = self.expect_ident("field name")?;
            self.expect(&TokenKind::Colon, "':'")?;
            let ty = self.parse_type_expr()?;
            let span = fspan.merge(ty.span);
            fields.push(FieldDecl { name: fname, ty, span });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        let end = self.expect(&TokenKind::RBrace, "'}'")?.span;
        Ok(StructDecl {
            is_pub,
            name,
            fields,
            span: start.merge(end),
        })
    }

    fn parse_enum_decl(&mut self, is_pub: bool) -> Result<EnumDecl, ParseError> {
        let start = self.advance().span;
        let (name, _) = self.expect_ident("enum name")?;
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut variants = Vec::new();
        while !self.check(&TokenKind::RBrace) {
            let (vname, vspan) = self.expect_ident("variant name")?;
            let mut payload = Vec::new();
            let mut vend = vspan;
            if self.eat(&TokenKind::LParen) {
                if !self.check(&TokenKind::RParen) {
                    loop {
                        payload.push(self.parse_type_expr()?);
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                }
                vend = self.expect(&TokenKind::RParen, "')'")?.span;
            }
            variants.push(EnumVariant {
                name: vname,
                payload,
                span: vspan.merge(vend),
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        let end = self.expect(&TokenKind::RBrace, "'}'")?.span;
        Ok(EnumDecl {
            is_pub,
            name,
            variants,
            span: start.merge(end),
        })
    }

    fn parse_refinement_type(&mut self, is_pub: bool) -> Result<RefinementTypeDecl, ParseError> {
        let start = self.advance().span;
        let (name, _) = self.expect_ident("type alias name")?;
        self.expect(&TokenKind::Eq, "'='")?;
        let base_type = self.parse_type_expr()?;
        self.expect(&TokenKind::Where, "'where'")?;
        let predicate = self.parse_expr(true)?;
        let span = start.merge(predicate.span);
        Ok(RefinementTypeDecl {
            is_pub,
            name,
            base_type,
            predicate,
            span,
        })
    }

    fn parse_protocol_decl(&mut self, is_pub: bool) -> Result<ProtocolDecl, ParseError> {
        let start = self.advance().span;
        let (name, _) = self.expect_ident("protocol name")?;
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut edges = Vec::new();
        while !self.check(&TokenKind::RBrace) {
            let (from, fspan) = self.expect_ident("sender role")?;
            self.expect(&TokenKind::Arrow, "'->'")?;
            let (to, _) = self.expect_ident("receiver role")?;
            self.expect(&TokenKind::Colon, "':'")?;
            let message_type = self.parse_type_expr()?;
            let span = fspan.merge(message_type.span);
            edges.push(ProtocolEdge {
                from,
                to,
                message_type,
                span,
            });
            self.eat(&TokenKind::Comma);
            self.eat(&TokenKind::Semi);
        }
        let end = self.expect(&TokenKind::RBrace, "'}'")?.span;
        Ok(ProtocolDecl {
            is_pub,
            name,
            edges,
            span: start.merge(end),
        })
    }

    fn parse_agent_decl(&mut self, is_pub: bool) -> Result<AgentDecl, ParseError> {
        let start = self.advance().span;
        let (name, _) = self.expect_ident("agent name")?;
        self.expect(&TokenKind::LBrace, "'{'")?;

        let mut model = None;
        let mut system = None;
        let mut needs = Vec::new();
        let mut allows = Vec::new();
        let mut handlers = Vec::new();

        while !self.check(&TokenKind::RBrace) {
            if self.check(&TokenKind::Needs) {
                let extra = self.parse_needs_clause()?;
                needs.extend(extra);
            } else if self.eat(&TokenKind::Allows) {
                self.expect(&TokenKind::LBrace, "'{' after allows")?;
                while !self.check(&TokenKind::RBrace) {
                    let (key, kspan) = self.expect_ident("allowance key")?;
                    self.expect(&TokenKind::Colon, "':'")?;
                    let value = self.parse_expr(true)?;
                    let span = kspan.merge(value.span);
                    allows.push(AgentAllowance { key, value, span });
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(&TokenKind::RBrace, "'}' after allows")?;
            } else if self.eat(&TokenKind::On) {
                let on_span = self.tokens[self.pos - 1].span;
                let mode = if self.eat(&TokenKind::Ask) {
                    MessageMode::Ask
                } else if self.eat(&TokenKind::Tell) {
                    MessageMode::Tell
                } else {
                    return Err(ParseError {
                        message: "expected `ask` or `tell` after `on`".to_string(),
                        span: self.peek().span,
                    });
                };
                let handler_name = match self.peek().kind {
                    TokenKind::Ident(_) => self.expect_ident("handler name")?.0,
                    _ => match mode {
                        MessageMode::Ask => "ask".to_string(),
                        MessageMode::Tell => "tell".to_string(),
                    },
                };
                let params = self.parse_params()?;
                let return_type = if self.eat(&TokenKind::Arrow) {
                    Some(self.parse_type_expr()?)
                } else {
                    None
                };
                let body = self.parse_block()?;
                let span = on_span.merge(body.span);
                handlers.push(AgentHandler {
                    mode,
                    name: handler_name,
                    params,
                    return_type,
                    body,
                    span,
                });
            } else {
                let (field, fspan) = self.expect_ident("agent property")?;
                self.expect(&TokenKind::Colon, "':'")?;
                let val = self.parse_expr(true)?;
                match field.as_str() {
                    "model" => model = Some(val),
                    "system" => system = Some(val),
                    other => {
                        return Err(ParseError {
                            message: format!("unknown agent property `{other}`"),
                            span: fspan,
                        });
                    }
                }
                self.eat(&TokenKind::Comma);
            }
        }
        let end = self.expect(&TokenKind::RBrace, "'}'")?.span;
        Ok(AgentDecl {
            is_pub,
            name,
            model,
            system,
            needs,
            allows,
            handlers,
            span: start.merge(end),
        })
    }

    fn parse_test_decl(&mut self) -> Result<TestDecl, ParseError> {
        let start = self.advance().span;
        let tok = self.peek().clone();
        let name = match tok.kind {
            TokenKind::Str(s) => {
                self.advance();
                s
            }
            _ => {
                return Err(ParseError {
                    message: "expected string literal test name".to_string(),
                    span: tok.span,
                });
            }
        };
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(TestDecl { name, body, span })
    }

    fn parse_fuzz_decl(&mut self) -> Result<FuzzDecl, ParseError> {
        let start = self.advance().span;
        let tok = self.peek().clone();
        let name = match tok.kind {
            TokenKind::Str(s) => {
                self.advance();
                s
            }
            _ => {
                return Err(ParseError {
                    message: "expected string literal fuzz test name".to_string(),
                    span: tok.span,
                });
            }
        };
        let seed_param = if self.eat(&TokenKind::LParen) {
            let (p, _) = self.expect_ident("seed parameter name")?;
            self.expect(&TokenKind::RParen, "')'")?;
            p
        } else {
            "seed".to_string()
        };
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(FuzzDecl {
            name,
            seed_param,
            body,
            span,
        })
    }

    fn parse_block(&mut self) -> Result<Block, ParseError> {
        let start = self.expect(&TokenKind::LBrace, "'{'")?.span;
        let mut stmts = Vec::new();
        let mut tail = None;

        while !self.check(&TokenKind::RBrace) && !self.check(&TokenKind::Eof) {
            match &self.peek().kind {
                TokenKind::Let => stmts.push(self.parse_let_stmt()?),
                TokenKind::While => stmts.push(self.parse_while_stmt()?),
                TokenKind::For => stmts.push(self.parse_for_stmt()?),
                TokenKind::Return => stmts.push(self.parse_return_stmt()?),
                TokenKind::Assert => stmts.push(self.parse_condition_stmt(0)?),
                TokenKind::Require => stmts.push(self.parse_condition_stmt(1)?),
                TokenKind::Ensure => stmts.push(self.parse_condition_stmt(2)?),
                _ => {
                    let expr = self.parse_expr(true)?;
                    // Check assignment
                    if self.check(&TokenKind::Eq)
                        || self.check(&TokenKind::PlusEq)
                        || self.check(&TokenKind::MinusEq)
                    {
                        let op_tok = self.advance();
                        let op = match op_tok.kind {
                            TokenKind::Eq => AssignOp::Assign,
                            TokenKind::PlusEq => AssignOp::AddAssign,
                            TokenKind::MinusEq => AssignOp::SubAssign,
                            _ => unreachable!(),
                        };
                        let value = self.parse_expr(true)?;
                        let span = expr.span.merge(value.span);
                        self.eat(&TokenKind::Semi);
                        stmts.push(Stmt::Assign {
                            target: expr,
                            op,
                            value,
                            span,
                        });
                    } else if self.eat(&TokenKind::Semi) {
                        let span = expr.span;
                        stmts.push(Stmt::Expr { expr, span });
                    } else if self.check(&TokenKind::RBrace) {
                        tail = Some(Box::new(expr));
                    } else {
                        let span = expr.span;
                        stmts.push(Stmt::Expr { expr, span });
                    }
                }
            }
        }

        let end = self.expect(&TokenKind::RBrace, "'}'")?.span;
        Ok(Block {
            stmts,
            tail,
            span: start.merge(end),
        })
    }

    fn parse_let_stmt(&mut self) -> Result<Stmt, ParseError> {
        let start = self.advance().span;
        let mutable = self.eat(&TokenKind::Mut);
        let (name, _) = self.expect_ident("variable name")?;
        let ty = if self.eat(&TokenKind::Colon) {
            Some(self.parse_type_expr()?)
        } else {
            None
        };
        self.expect(&TokenKind::Eq, "'='")?;
        let value = self.parse_expr(true)?;
        let span = start.merge(value.span);
        self.eat(&TokenKind::Semi);
        Ok(Stmt::Let {
            mutable,
            name,
            ty,
            value,
            span,
        })
    }

    fn parse_while_stmt(&mut self) -> Result<Stmt, ParseError> {
        let start = self.advance().span;
        let cond = self.parse_expr(false)?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(Stmt::While { cond, body, span })
    }

    fn parse_for_stmt(&mut self) -> Result<Stmt, ParseError> {
        let start = self.advance().span;
        let (var, _) = self.expect_ident("loop variable")?;
        self.expect(&TokenKind::In, "'in'")?;
        let iter = self.parse_expr(false)?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(Stmt::For {
            var,
            iter,
            body,
            span,
        })
    }

    fn parse_return_stmt(&mut self) -> Result<Stmt, ParseError> {
        let start = self.advance().span;
        if self.eat(&TokenKind::Semi) || self.check(&TokenKind::RBrace) {
            return Ok(Stmt::Return {
                value: None,
                span: start,
            });
        }
        let value = self.parse_expr(true)?;
        let span = start.merge(value.span);
        self.eat(&TokenKind::Semi);
        Ok(Stmt::Return {
            value: Some(value),
            span,
        })
    }

    fn parse_condition_stmt(&mut self, kind: u8) -> Result<Stmt, ParseError> {
        let start = self.advance().span;
        let cond = self.parse_expr(true)?;
        let message = if self.eat(&TokenKind::Comma) {
            Some(self.parse_expr(true)?)
        } else {
            None
        };
        let end = message.as_ref().map(|m| m.span).unwrap_or(cond.span);
        self.eat(&TokenKind::Semi);
        let span = start.merge(end);
        Ok(match kind {
            1 => Stmt::Require {
                cond,
                message,
                span,
            },
            2 => Stmt::Ensure {
                cond,
                message,
                span,
            },
            _ => Stmt::Assert {
                cond,
                message,
                span,
            },
        })
    }

    // Pratt expression parsing
    pub fn parse_expr(&mut self, allow_struct: bool) -> Result<Expr, ParseError> {
        self.parse_bp(0, allow_struct)
    }

    fn infix_bp(kind: &TokenKind) -> Option<(u8, u8, BinOp)> {
        match kind {
            TokenKind::Pipe => Some((1, 2, BinOp::Pipe)),
            TokenKind::OrOr => Some((3, 4, BinOp::Or)),
            TokenKind::AndAnd => Some((5, 6, BinOp::And)),
            TokenKind::EqEq => Some((7, 8, BinOp::Eq)),
            TokenKind::BangEq => Some((7, 8, BinOp::Ne)),
            TokenKind::Lt => Some((9, 10, BinOp::Lt)),
            TokenKind::LtEq => Some((9, 10, BinOp::Le)),
            TokenKind::Gt => Some((9, 10, BinOp::Gt)),
            TokenKind::GtEq => Some((9, 10, BinOp::Ge)),
            TokenKind::DotDot => Some((11, 12, BinOp::Range)),
            TokenKind::Plus => Some((13, 14, BinOp::Add)),
            TokenKind::Minus => Some((13, 14, BinOp::Sub)),
            TokenKind::Star => Some((15, 16, BinOp::Mul)),
            TokenKind::Slash => Some((15, 16, BinOp::Div)),
            TokenKind::Percent => Some((15, 16, BinOp::Mod)),
            _ => None,
        }
    }

    fn parse_bp(&mut self, min_bp: u8, allow_struct: bool) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_prefix(allow_struct)?;

        loop {
            // Postfix: call, field access, method call, index
            match self.peek().kind {
                TokenKind::LParen => {
                    self.advance();
                    let mut args = Vec::new();
                    if !self.check(&TokenKind::RParen) {
                        loop {
                            args.push(self.parse_expr(true)?);
                            if !self.eat(&TokenKind::Comma) {
                                break;
                            }
                            if self.check(&TokenKind::RParen) {
                                break;
                            }
                        }
                    }
                    let end = self.expect(&TokenKind::RParen, "')'")?.span;
                    let span = lhs.span.merge(end);
                    lhs = Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(lhs),
                            args,
                        },
                        span,
                    };
                    continue;
                }
                TokenKind::Dot | TokenKind::ColonColon => {
                    self.advance();
                    let (field, fspan) = self.expect_ident("field or method name")?;
                    let span = lhs.span.merge(fspan);
                    lhs = Expr {
                        kind: ExprKind::Field {
                            object: Box::new(lhs),
                            field,
                        },
                        span,
                    };
                    continue;
                }
                TokenKind::LBracket => {
                    self.advance();
                    let index = self.parse_expr(true)?;
                    let end = self.expect(&TokenKind::RBracket, "']'")?.span;
                    let span = lhs.span.merge(end);
                    lhs = Expr {
                        kind: ExprKind::Index {
                            object: Box::new(lhs),
                            index: Box::new(index),
                        },
                        span,
                    };
                    continue;
                }
                _ => {}
            }

            if let Some((l_bp, r_bp, op)) = Self::infix_bp(&self.peek().kind) {
                if l_bp < min_bp {
                    break;
                }
                self.advance();
                let rhs = self.parse_bp(r_bp, allow_struct)?;
                let span = lhs.span.merge(rhs.span);
                lhs = Expr {
                    kind: ExprKind::Binary {
                        op,
                        left: Box::new(lhs),
                        right: Box::new(rhs),
                    },
                    span,
                };
            } else {
                break;
            }
        }

        Ok(lhs)
    }

    fn parse_prefix(&mut self, allow_struct: bool) -> Result<Expr, ParseError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(n) => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Int(n),
                    span: tok.span,
                })
            }
            TokenKind::Float(f) => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Float(f),
                    span: tok.span,
                })
            }
            TokenKind::Bool(b) => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Bool(b),
                    span: tok.span,
                })
            }
            TokenKind::Str(s) => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Str(s),
                    span: tok.span,
                })
            }
            TokenKind::StrStart(first) => self.parse_interp_str(first, tok.span),
            TokenKind::SelfKw => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::SelfRef,
                    span: tok.span,
                })
            }
            TokenKind::Minus => {
                self.advance();
                let inner = self.parse_bp(17, allow_struct)?;
                let span = tok.span.merge(inner.span);
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(inner),
                    },
                    span,
                })
            }
            TokenKind::Bang => {
                self.advance();
                let inner = self.parse_bp(17, allow_struct)?;
                let span = tok.span.merge(inner.span);
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(inner),
                    },
                    span,
                })
            }
            TokenKind::LParen => {
                self.advance();
                let expr = self.parse_expr(true)?;
                self.expect(&TokenKind::RParen, "')'")?;
                Ok(expr)
            }
            TokenKind::LBracket => self.parse_list_or_map(),
            TokenKind::LBrace => {
                let block = self.parse_block()?;
                let span = block.span;
                Ok(Expr {
                    kind: ExprKind::Block(block),
                    span,
                })
            }
            TokenKind::If => self.parse_if_expr(),
            TokenKind::Match => self.parse_match_expr(),
            TokenKind::Spawn => self.parse_spawn_expr(),
            TokenKind::Ask => self.parse_ask_or_tell(true),
            TokenKind::Tell => self.parse_ask_or_tell(false),
            TokenKind::Parallel => self.parse_parallel_or_race(true),
            TokenKind::Race => self.parse_parallel_or_race(false),
            TokenKind::Consensus => self.parse_consensus_expr(),
            TokenKind::Retry => self.parse_retry_expr(),
            TokenKind::Provide => self.parse_provide_expr(),
            TokenKind::Ident(name) => {
                self.advance();
                // Disambiguate StructName { field: value }
                if allow_struct
                    && self.check(&TokenKind::LBrace)
                    && self.looks_like_struct_init()
                {
                    let fields = self.parse_field_inits()?;
                    let end = self.tokens[self.pos - 1].span;
                    return Ok(Expr {
                        kind: ExprKind::StructInit { name, fields },
                        span: tok.span.merge(end),
                    });
                }
                Ok(Expr {
                    kind: ExprKind::Ident(name),
                    span: tok.span,
                })
            }
            _ => Err(ParseError {
                message: format!("unexpected token {:?} in expression", tok.kind),
                span: tok.span,
            }),
        }
    }

    fn looks_like_struct_init(&self) -> bool {
        if self.peek().kind != TokenKind::LBrace {
            return false;
        }
        match (&self.peek_n(1).kind, &self.peek_n(2).kind) {
            (TokenKind::RBrace, _) => true,
            (TokenKind::Ident(_), TokenKind::Colon) => true,
            _ => false,
        }
    }

    fn parse_field_inits(&mut self) -> Result<Vec<FieldInit>, ParseError> {
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut fields = Vec::new();
        while !self.check(&TokenKind::RBrace) {
            let (name, nspan) = self.expect_ident("field name")?;
            self.expect(&TokenKind::Colon, "':'")?;
            let value = self.parse_expr(true)?;
            let span = nspan.merge(value.span);
            fields.push(FieldInit { name, value, span });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBrace, "'}'")?;
        Ok(fields)
    }

    fn parse_interp_str(&mut self, first: String, start_span: Span) -> Result<Expr, ParseError> {
        self.advance(); // consume StrStart
        let mut parts = Vec::new();
        if !first.is_empty() {
            parts.push(StrPart::Literal(first));
        }
        loop {
            let expr = self.parse_expr(true)?;
            parts.push(StrPart::Expr(expr));
            let next = self.advance();
            match next.kind {
                TokenKind::StrMid(mid) => {
                    if !mid.is_empty() {
                        parts.push(StrPart::Literal(mid));
                    }
                }
                TokenKind::StrEnd(end) => {
                    if !end.is_empty() {
                        parts.push(StrPart::Literal(end));
                    }
                    return Ok(Expr {
                        kind: ExprKind::InterpStr(parts),
                        span: start_span.merge(next.span),
                    });
                }
                other => {
                    return Err(ParseError {
                        message: format!("expected interpolated string continuation, found {other:?}"),
                        span: next.span,
                    });
                }
            }
        }
    }

    fn parse_list_or_map(&mut self) -> Result<Expr, ParseError> {
        let start = self.advance().span; // '['
        if self.eat(&TokenKind::Colon) {
            let end = self.expect(&TokenKind::RBracket, "']'")?.span;
            return Ok(Expr {
                kind: ExprKind::Map(Vec::new()),
                span: start.merge(end),
            });
        }
        if self.check(&TokenKind::RBracket) {
            let end = self.advance().span;
            return Ok(Expr {
                kind: ExprKind::List(Vec::new()),
                span: start.merge(end),
            });
        }

        let first = self.parse_expr(true)?;
        if self.eat(&TokenKind::Colon) {
            let first_val = self.parse_expr(true)?;
            let mut entries = vec![(first, first_val)];
            while self.eat(&TokenKind::Comma) {
                if self.check(&TokenKind::RBracket) {
                    break;
                }
                let k = self.parse_expr(true)?;
                self.expect(&TokenKind::Colon, "':'")?;
                let v = self.parse_expr(true)?;
                entries.push((k, v));
            }
            let end = self.expect(&TokenKind::RBracket, "']'")?.span;
            Ok(Expr {
                kind: ExprKind::Map(entries),
                span: start.merge(end),
            })
        } else {
            let mut items = vec![first];
            while self.eat(&TokenKind::Comma) {
                if self.check(&TokenKind::RBracket) {
                    break;
                }
                items.push(self.parse_expr(true)?);
            }
            let end = self.expect(&TokenKind::RBracket, "']'")?.span;
            Ok(Expr {
                kind: ExprKind::List(items),
                span: start.merge(end),
            })
        }
    }

    fn parse_if_expr(&mut self) -> Result<Expr, ParseError> {
        let start = self.advance().span;
        let cond = self.parse_expr(false)?;
        let then_block = self.parse_block()?;
        let mut end = then_block.span;
        let else_block = if self.eat(&TokenKind::Else) {
            if self.check(&TokenKind::If) {
                let nested = self.parse_if_expr()?;
                let nspan = nested.span;
                end = nspan;
                Some(Block {
                    stmts: Vec::new(),
                    tail: Some(Box::new(nested)),
                    span: nspan,
                })
            } else {
                let blk = self.parse_block()?;
                end = blk.span;
                Some(blk)
            }
        } else {
            None
        };
        Ok(Expr {
            kind: ExprKind::If {
                cond: Box::new(cond),
                then_block,
                else_block,
            },
            span: start.merge(end),
        })
    }

    fn parse_match_expr(&mut self) -> Result<Expr, ParseError> {
        let start = self.advance().span;
        let scrutinee = self.parse_expr(false)?;
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut arms = Vec::new();
        while !self.check(&TokenKind::RBrace) {
            let pattern = self.parse_pattern()?;
            self.expect(&TokenKind::FatArrow, "'=>'")?;
            let body = self.parse_expr(true)?;
            let span = pattern_span(&pattern).merge(body.span);
            arms.push(MatchArm {
                pattern,
                body,
                span,
            });
            self.eat(&TokenKind::Comma);
        }
        let end = self.expect(&TokenKind::RBrace, "'}'")?.span;
        Ok(Expr {
            kind: ExprKind::Match {
                scrutinee: Box::new(scrutinee),
                arms,
            },
            span: start.merge(end),
        })
    }

    fn parse_pattern(&mut self) -> Result<Pattern, ParseError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(n) => {
                self.advance();
                Ok(Pattern::Int(n, tok.span))
            }
            TokenKind::Bool(b) => {
                self.advance();
                Ok(Pattern::Bool(b, tok.span))
            }
            TokenKind::Str(s) => {
                self.advance();
                Ok(Pattern::Str(s, tok.span))
            }
            TokenKind::Ident(name) if name == "_" => {
                self.advance();
                Ok(Pattern::Wildcard(tok.span))
            }
            TokenKind::Ident(name) => {
                self.advance();
                let mut full_name = name;
                let mut end = tok.span;
                while self.eat(&TokenKind::ColonColon) || self.eat(&TokenKind::Dot) {
                    let (seg, sspan) = self.expect_ident("variant name")?;
                    full_name = format!("{full_name}::{seg}");
                    end = sspan;
                }
                if self.eat(&TokenKind::LParen) {
                    let mut bindings = Vec::new();
                    if !self.check(&TokenKind::RParen) {
                        loop {
                            bindings.push(self.parse_pattern()?);
                            if !self.eat(&TokenKind::Comma) {
                                break;
                            }
                        }
                    }
                    end = self.expect(&TokenKind::RParen, "')'")?.span;
                    Ok(Pattern::Variant {
                        name: full_name,
                        bindings,
                        span: tok.span.merge(end),
                    })
                } else if full_name.contains("::") {
                    Ok(Pattern::Variant {
                        name: full_name,
                        bindings: Vec::new(),
                        span: tok.span.merge(end),
                    })
                } else {
                    Ok(Pattern::Ident(full_name, tok.span))
                }
            }
            _ => Err(ParseError {
                message: format!("expected pattern, found {:?}", tok.kind),
                span: tok.span,
            }),
        }
    }

    fn parse_spawn_expr(&mut self) -> Result<Expr, ParseError> {
        let start = self.advance().span;
        let (agent, aspan) = self.expect_ident("agent name")?;
        let (init_fields, end) = if self.check(&TokenKind::LBrace) && self.looks_like_struct_init() {
            let fields = self.parse_field_inits()?;
            (fields, self.tokens[self.pos - 1].span)
        } else {
            (Vec::new(), aspan)
        };
        Ok(Expr {
            kind: ExprKind::Spawn { agent, init_fields },
            span: start.merge(end),
        })
    }

    fn parse_ask_or_tell(&mut self, is_ask: bool) -> Result<Expr, ParseError> {
        let start = self.advance().span;
        let target = self.parse_bp(17, true)?;
        self.expect(&TokenKind::LeftArrow, "'<-'")?;
        let payload = self.parse_expr(true)?;
        let span = start.merge(payload.span);
        Ok(Expr {
            kind: if is_ask {
                ExprKind::Ask {
                    target: Box::new(target),
                    payload: Box::new(payload),
                }
            } else {
                ExprKind::Tell {
                    target: Box::new(target),
                    payload: Box::new(payload),
                }
            },
            span,
        })
    }

    fn parse_parallel_or_race(&mut self, is_parallel: bool) -> Result<Expr, ParseError> {
        let start = self.advance().span;
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut branches = Vec::new();
        while !self.check(&TokenKind::RBrace) {
            let label = if matches!(self.peek().kind, TokenKind::Ident(_))
                && self.peek_n(1).kind == TokenKind::Colon
            {
                let (name, _) = self.expect_ident("branch label")?;
                self.advance(); // ':'
                Some(name)
            } else {
                None
            };
            let expr = self.parse_expr(true)?;
            branches.push((label, expr));
            self.eat(&TokenKind::Comma);
            self.eat(&TokenKind::Semi);
        }
        let end = self.expect(&TokenKind::RBrace, "'}'")?.span;
        Ok(Expr {
            kind: if is_parallel {
                ExprKind::Parallel { branches }
            } else {
                ExprKind::Race { branches }
            },
            span: start.merge(end),
        })
    }

    fn parse_retry_expr(&mut self) -> Result<Expr, ParseError> {
        let start = self.advance().span;
        self.expect(&TokenKind::LParen, "'('")?;
        let attempts = self.parse_expr(true)?;
        self.expect(&TokenKind::RParen, "')'")?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(Expr {
            kind: ExprKind::Retry {
                attempts: Box::new(attempts),
                body,
            },
            span,
        })
    }

    fn parse_consensus_expr(&mut self) -> Result<Expr, ParseError> {
        let start = self.advance().span;
        self.expect(&TokenKind::LParen, "'('")?;
        let quorum = self.parse_expr(true)?;
        self.expect(&TokenKind::RParen, "')'")?;
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut branches = Vec::new();
        while !self.check(&TokenKind::RBrace) {
            let label = if matches!(self.peek().kind, TokenKind::Ident(_))
                && self.peek_n(1).kind == TokenKind::Colon
            {
                let (name, _) = self.expect_ident("branch label")?;
                self.advance();
                Some(name)
            } else {
                None
            };
            let expr = self.parse_expr(true)?;
            branches.push((label, expr));
            self.eat(&TokenKind::Comma);
            self.eat(&TokenKind::Semi);
        }
        let end = self.expect(&TokenKind::RBrace, "'}'")?.span;
        Ok(Expr {
            kind: ExprKind::Consensus {
                quorum: Box::new(quorum),
                branches,
            },
            span: start.merge(end),
        })
    }

    fn parse_provide_expr(&mut self) -> Result<Expr, ParseError> {
        let start = self.advance().span;
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut bindings = Vec::new();
        while !self.check(&TokenKind::RBrace) {
            let (capability, cspan) = self.expect_ident("capability name")?;
            self.expect(&TokenKind::Colon, "':'")?;
            let provider = self.parse_expr(true)?;
            let span = cspan.merge(provider.span);
            bindings.push(ProvideBinding {
                capability,
                provider,
                span,
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBrace, "'}'")?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(Expr {
            kind: ExprKind::Provide { bindings, body },
            span,
        })
    }
}

fn pattern_span(p: &Pattern) -> Span {
    match p {
        Pattern::Wildcard(s)
        | Pattern::Ident(_, s)
        | Pattern::Int(_, s)
        | Pattern::Bool(_, s)
        | Pattern::Str(_, s)
        | Pattern::Variant { span: s, .. } => *s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_orchestration_program() {
        let src = r#"
            type Score = Int where self >= 0 && self <= 100

            protocol CodeFlow {
                Planner -> Coder : Str
                Coder -> Reviewer : Str
            }

            agent Planner {
                model: "deterministic"
                needs { Llm }
                allows { max_turns: 4, max_tokens: 2048 }
                system: "Plan tasks cleanly."
                on ask(goal: Str) -> Str {
                    Llm.complete("Planner", goal)
                }
            }

            workflow run_swarm(goal: Str) -> Str needs { Llm } {
                let p = spawn Planner
                let res = parallel {
                    plan: ask p <- goal,
                    check: ask p <- "verify ${goal}"
                }
                res["plan"]
            }

            test "planner responds" {
                provide { Llm: Llm.Scripted(["step 1", "ok"]) } {
                    let out = run_swarm("build VM")
                    assert out == "step 1"
                }
            }
        "#;
        let prog = Parser::from_source(src).unwrap();
        assert_eq!(prog.items.len(), 5);
    }
}
