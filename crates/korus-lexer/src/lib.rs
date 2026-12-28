use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub col: usize,
}

impl Span {
    pub fn new(start: usize, end: usize, line: usize, col: usize) -> Self {
        Self { start, end, line, col }
    }

    pub fn merge(self, other: Span) -> Span {
        Span {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
            line: self.line,
            col: self.col,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    // Literals & identifiers
    Int(i64),
    Float(f64),
    Str(String),
    StrStart(String),
    StrMid(String),
    StrEnd(String),
    Bool(bool),
    Ident(String),

    // Keywords
    Fn,
    Let,
    Mut,
    If,
    Else,
    While,
    For,
    In,
    Return,
    Match,
    Struct,
    Enum,
    Type,
    Where,
    Protocol,
    Agent,
    Workflow,
    Tool,
    Spawn,
    Ask,
    Tell,
    Parallel,
    Race,
    Retry,
    Provide,
    Needs,
    Allows,
    On,
    Test,
    Fuzz,
    Assert,
    Require,
    Ensure,
    Consensus,
    Pub,
    SelfKw,

    // Multi-char operators
    Pipe,       // |>
    Arrow,      // ->
    FatArrow,   // =>
    LeftArrow,  // <-
    EqEq,       // ==
    BangEq,     // !=
    LtEq,       // <=
    GtEq,       // >=
    AndAnd,     // &&
    OrOr,       // ||
    PlusEq,     // +=
    MinusEq,    // -=
    ColonColon, // ::
    DotDot,     // ..

    // Single-char operators & delimiters
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Eq,
    Bang,
    Lt,
    Gt,
    Question,
    Colon,
    Semi,
    Comma,
    Dot,
    PipeBar, // |
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,

    Eof,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LexError {
    pub message: String,
    pub span: Span,
}

impl fmt::Display for LexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "lex error at {}:{}: {}", self.span.line, self.span.col, self.message)
    }
}

impl std::error::Error for LexError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexMode {
    Normal,
    InInterp { brace_depth: usize },
}

pub struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
    modes: Vec<LexMode>,
}

impl<'a> Lexer<'a> {
    pub fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
            modes: vec![LexMode::Normal],
        }
    }

    pub fn tokenize_all(src: &'a str) -> Result<Vec<Token>, LexError> {
        let mut lexer = Lexer::new(src);
        let mut tokens = Vec::new();
        loop {
            let tok = lexer.next_token()?;
            let is_eof = tok.kind == TokenKind::Eof;
            tokens.push(tok);
            if is_eof {
                break;
            }
        }
        Ok(tokens)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_n(&self, n: usize) -> Option<u8> {
        self.bytes.get(self.pos + n).copied()
    }

    fn advance_char(&mut self) -> Option<char> {
        if self.pos >= self.src.len() {
            return None;
        }
        let ch = self.src[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn skip_whitespace_and_comments(&mut self) -> Result<(), LexError> {
        loop {
            while let Some(b) = self.peek() {
                if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
                    self.advance_char();
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'/') && self.peek_n(1) == Some(b'/') {
                while let Some(ch) = self.advance_char() {
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }
            if self.peek() == Some(b'/') && self.peek_n(1) == Some(b'*') {
                let start = self.pos;
                let line = self.line;
                let col = self.col;
                self.advance_char();
                self.advance_char();
                let mut depth = 1usize;
                while depth > 0 {
                    match self.advance_char() {
                        Some('/') if self.peek() == Some(b'*') => {
                            self.advance_char();
                            depth += 1;
                        }
                        Some('*') if self.peek() == Some(b'/') => {
                            self.advance_char();
                            depth -= 1;
                        }
                        Some(_) => {}
                        None => {
                            return Err(LexError {
                                message: "unterminated block comment".to_string(),
                                span: Span::new(start, self.pos, line, col),
                            });
                        }
                    }
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn lex_string(&mut self, continuing: bool, start_pos: usize, start_line: usize, start_col: usize) -> Result<Token, LexError> {
        let mut buf = String::new();
        loop {
            match self.advance_char() {
                Some('"') => {
                    let span = Span::new(start_pos, self.pos, start_line, start_col);
                    let kind = if continuing {
                        TokenKind::StrEnd(buf)
                    } else {
                        TokenKind::Str(buf)
                    };
                    return Ok(Token { kind, span });
                }
                Some('\\') => {
                    let esc = match self.advance_char() {
                        Some('n') => '\n',
                        Some('r') => '\r',
                        Some('t') => '\t',
                        Some('\\') => '\\',
                        Some('"') => '"',
                        Some('$') => '$',
                        Some('0') => '\0',
                        Some(other) => {
                            return Err(LexError {
                                message: format!("unknown escape sequence '\\{other}'"),
                                span: Span::new(start_pos, self.pos, start_line, start_col),
                            });
                        }
                        None => {
                            return Err(LexError {
                                message: "unterminated string escape".to_string(),
                                span: Span::new(start_pos, self.pos, start_line, start_col),
                            });
                        }
                    };
                    buf.push(esc);
                }
                Some('$') if self.peek() == Some(b'{') => {
                    self.advance_char(); // consume '{'
                    self.modes.push(LexMode::InInterp { brace_depth: 0 });
                    let span = Span::new(start_pos, self.pos, start_line, start_col);
                    let kind = if continuing {
                        TokenKind::StrMid(buf)
                    } else {
                        TokenKind::StrStart(buf)
                    };
                    return Ok(Token { kind, span });
                }
                Some(ch) => buf.push(ch),
                None => {
                    return Err(LexError {
                        message: "unterminated string literal".to_string(),
                        span: Span::new(start_pos, self.pos, start_line, start_col),
                    });
                }
            }
        }
    }

    fn lex_number(&mut self, start_pos: usize, start_line: usize, start_col: usize) -> Result<Token, LexError> {
        let mut raw = String::new();
        let mut is_float = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                raw.push(b as char);
                self.advance_char();
            } else if b == b'_' {
                self.advance_char();
            } else if b == b'.' && !is_float && self.peek_n(1).is_some_and(|n| n.is_ascii_digit()) {
                is_float = true;
                raw.push('.');
                self.advance_char();
            } else {
                break;
            }
        }
        let span = Span::new(start_pos, self.pos, start_line, start_col);
        if is_float {
            let val: f64 = raw.parse().map_err(|_| LexError {
                message: format!("invalid float literal '{raw}'"),
                span,
            })?;
            Ok(Token { kind: TokenKind::Float(val), span })
        } else {
            let val: i64 = raw.parse().map_err(|_| LexError {
                message: format!("invalid integer literal '{raw}'"),
                span,
            })?;
            Ok(Token { kind: TokenKind::Int(val), span })
        }
    }

    fn lex_ident_or_keyword(&mut self, start_pos: usize, start_line: usize, start_col: usize) -> Token {
        let mut ident = String::new();
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                ident.push(b as char);
                self.advance_char();
            } else {
                break;
            }
        }
        let span = Span::new(start_pos, self.pos, start_line, start_col);
        let kind = match ident.as_str() {
            "fn" => TokenKind::Fn,
            "let" => TokenKind::Let,
            "mut" => TokenKind::Mut,
            "if" => TokenKind::If,
            "else" => TokenKind::Else,
            "while" => TokenKind::While,
            "for" => TokenKind::For,
            "in" => TokenKind::In,
            "return" => TokenKind::Return,
            "match" => TokenKind::Match,
            "struct" => TokenKind::Struct,
            "enum" => TokenKind::Enum,
            "type" => TokenKind::Type,
            "where" => TokenKind::Where,
            "protocol" => TokenKind::Protocol,
            "agent" => TokenKind::Agent,
            "workflow" => TokenKind::Workflow,
            "tool" => TokenKind::Tool,
            "spawn" => TokenKind::Spawn,
            "ask" => TokenKind::Ask,
            "tell" => TokenKind::Tell,
            "parallel" => TokenKind::Parallel,
            "race" => TokenKind::Race,
            "retry" => TokenKind::Retry,
            "provide" => TokenKind::Provide,
            "needs" => TokenKind::Needs,
            "allows" => TokenKind::Allows,
            "on" => TokenKind::On,
            "test" => TokenKind::Test,
            "fuzz" => TokenKind::Fuzz,
            "assert" => TokenKind::Assert,
            "require" => TokenKind::Require,
            "ensure" => TokenKind::Ensure,
            "consensus" => TokenKind::Consensus,
            "pub" => TokenKind::Pub,
            "self" => TokenKind::SelfKw,
            "true" => TokenKind::Bool(true),
            "false" => TokenKind::Bool(false),
            _ => TokenKind::Ident(ident),
        };
        Token { kind, span }
    }

    pub fn next_token(&mut self) -> Result<Token, LexError> {
        self.skip_whitespace_and_comments()?;
        let start_pos = self.pos;
        let start_line = self.line;
        let start_col = self.col;

        let Some(b) = self.peek() else {
            return Ok(Token {
                kind: TokenKind::Eof,
                span: Span::new(start_pos, start_pos, start_line, start_col),
            });
        };

        // Check closing brace for string interpolation
        if b == b'}' {
            if let Some(LexMode::InInterp { brace_depth }) = self.modes.last_mut() {
                if *brace_depth == 0 {
                    self.advance_char(); // consume '}'
                    self.modes.pop();
                    return self.lex_string(true, start_pos, start_line, start_col);
                } else {
                    *brace_depth -= 1;
                    self.advance_char();
                    return Ok(Token {
                        kind: TokenKind::RBrace,
                        span: Span::new(start_pos, self.pos, start_line, start_col),
                    });
                }
            }
        }

        if b == b'{' {
            if let Some(LexMode::InInterp { brace_depth }) = self.modes.last_mut() {
                *brace_depth += 1;
            }
            self.advance_char();
            return Ok(Token {
                kind: TokenKind::LBrace,
                span: Span::new(start_pos, self.pos, start_line, start_col),
            });
        }

        if b == b'"' {
            self.advance_char();
            return self.lex_string(false, start_pos, start_line, start_col);
        }

        if b.is_ascii_digit() {
            return self.lex_number(start_pos, start_line, start_col);
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            return Ok(self.lex_ident_or_keyword(start_pos, start_line, start_col));
        }

        self.advance_char();
        let next = self.peek();
        let kind = match (b, next) {
            (b'|', Some(b'>')) => {
                self.advance_char();
                TokenKind::Pipe
            }
            (b'-', Some(b'>')) => {
                self.advance_char();
                TokenKind::Arrow
            }
            (b'=', Some(b'>')) => {
                self.advance_char();
                TokenKind::FatArrow
            }
            (b'<', Some(b'-')) => {
                self.advance_char();
                TokenKind::LeftArrow
            }
            (b'=', Some(b'=')) => {
                self.advance_char();
                TokenKind::EqEq
            }
            (b'!', Some(b'=')) => {
                self.advance_char();
                TokenKind::BangEq
            }
            (b'<', Some(b'=')) => {
                self.advance_char();
                TokenKind::LtEq
            }
            (b'>', Some(b'=')) => {
                self.advance_char();
                TokenKind::GtEq
            }
            (b'&', Some(b'&')) => {
                self.advance_char();
                TokenKind::AndAnd
            }
            (b'|', Some(b'|')) => {
                self.advance_char();
                TokenKind::OrOr
            }
            (b'+', Some(b'=')) => {
                self.advance_char();
                TokenKind::PlusEq
            }
            (b'-', Some(b'=')) => {
                self.advance_char();
                TokenKind::MinusEq
            }
            (b':', Some(b':')) => {
                self.advance_char();
                TokenKind::ColonColon
            }
            (b'.', Some(b'.')) => {
                self.advance_char();
                TokenKind::DotDot
            }
            (b'+', _) => TokenKind::Plus,
            (b'-', _) => TokenKind::Minus,
            (b'*', _) => TokenKind::Star,
            (b'/', _) => TokenKind::Slash,
            (b'%', _) => TokenKind::Percent,
            (b'=', _) => TokenKind::Eq,
            (b'!', _) => TokenKind::Bang,
            (b'<', _) => TokenKind::Lt,
            (b'>', _) => TokenKind::Gt,
            (b'?', _) => TokenKind::Question,
            (b':', _) => TokenKind::Colon,
            (b';', _) => TokenKind::Semi,
            (b',', _) => TokenKind::Comma,
            (b'.', _) => TokenKind::Dot,
            (b'|', _) => TokenKind::PipeBar,
            (b'(', _) => TokenKind::LParen,
            (b')', _) => TokenKind::RParen,
            (b'}', _) => TokenKind::RBrace,
            (b'[', _) => TokenKind::LBracket,
            (b']', _) => TokenKind::RBracket,
            _ => {
                return Err(LexError {
                    message: format!("unexpected character '{}'", b as char),
                    span: Span::new(start_pos, self.pos, start_line, start_col),
                });
            }
        };

        Ok(Token {
            kind,
            span: Span::new(start_pos, self.pos, start_line, start_col),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexes_agent_and_interpolation() {
        let src = r#"
            agent Planner {
                needs { Llm }
                on ask(goal: Str) -> Str {
                    "plan for ${goal}!"
                }
            }
        "#;
        let toks = Lexer::tokenize_all(src).unwrap();
        assert!(toks.iter().any(|t| t.kind == TokenKind::Agent));
        assert!(toks.iter().any(|t| t.kind == TokenKind::Needs));
        assert!(toks.iter().any(|t| matches!(t.kind, TokenKind::StrStart(ref s) if s == "plan for ")));
        assert!(toks.iter().any(|t| matches!(t.kind, TokenKind::StrEnd(ref s) if s == "!")));
    }

    #[test]
    fn lexes_operators_and_comments() {
        let src = "// line\n/* outer /* nested */ */ let x = a |> b <- c";
        let toks = Lexer::tokenize_all(src).unwrap();
        let kinds: Vec<_> = toks.into_iter().map(|t| t.kind).collect();
        assert_eq!(
            kinds,
            vec![
                TokenKind::Let,
                TokenKind::Ident("x".into()),
                TokenKind::Eq,
                TokenKind::Ident("a".into()),
                TokenKind::Pipe,
                TokenKind::Ident("b".into()),
                TokenKind::LeftArrow,
                TokenKind::Ident("c".into()),
                TokenKind::Eof,
            ]
        );
    }
}
