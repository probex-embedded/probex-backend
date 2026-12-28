// SPDX-License-Identifier: BSD-3-Clause
//! Bounded integer C-like interpreter for target scripts. No native execution.
use std::collections::BTreeMap;
#[path = "control.rs"]
mod control;
#[path = "semantics.rs"]
mod semantics;
type R<T> = Result<T, String>;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IntType {
    Void,
    #[default]
    I32,
    U32,
    U64,
    I16,
    U16,
    I8,
    U8,
    PtrI32,
    PtrU32,
    PtrI16,
    PtrU16,
    PtrI8,
    PtrU8,
    ConstPtrI32,
    ConstPtrU32,
    ConstPtrI16,
    ConstPtrU16,
    ConstPtrI8,
    ConstPtrU8,
}
impl IntType {
    fn cast(self, v: i64) -> i64 {
        match self {
            Self::Void => 0,
            Self::I32 => v as i32 as i64,
            Self::U64 => v,
            Self::U32
            | Self::PtrI32
            | Self::PtrU32
            | Self::PtrI16
            | Self::PtrU16
            | Self::PtrI8
            | Self::PtrU8
            | Self::ConstPtrI32
            | Self::ConstPtrU32
            | Self::ConstPtrI16
            | Self::ConstPtrU16
            | Self::ConstPtrI8
            | Self::ConstPtrU8 => v as u32 as i64,
            Self::I16 => v as i16 as i64,
            Self::U16 => v as u16 as i64,
            Self::I8 => v as i8 as i64,
            Self::U8 => v as u8 as i64,
        }
    }
    fn pointer(self) -> Self {
        match self {
            Self::I32 => Self::PtrI32,
            Self::U32 => Self::PtrU32,
            Self::I16 => Self::PtrI16,
            Self::U16 => Self::PtrU16,
            Self::I8 => Self::PtrI8,
            Self::U8 => Self::PtrU8,
            _ => self,
        }
    }
    fn pointee(self) -> Option<Self> {
        Some(match self {
            Self::PtrI32 | Self::ConstPtrI32 => Self::I32,
            Self::PtrU32 | Self::ConstPtrU32 => Self::U32,
            Self::PtrI16 | Self::ConstPtrI16 => Self::I16,
            Self::PtrU16 | Self::ConstPtrU16 => Self::U16,
            Self::PtrI8 | Self::ConstPtrI8 => Self::I8,
            Self::PtrU8 | Self::ConstPtrU8 => Self::U8,
            _ => return None,
        })
    }
    fn const_pointer(self) -> Self {
        match self.pointer() {
            Self::PtrI32 => Self::ConstPtrI32,
            Self::PtrU32 => Self::ConstPtrU32,
            Self::PtrI16 => Self::ConstPtrI16,
            Self::PtrU16 => Self::ConstPtrU16,
            Self::PtrI8 => Self::ConstPtrI8,
            Self::PtrU8 => Self::ConstPtrU8,
            pointer => pointer,
        }
    }
    fn pointee_read_only(self) -> bool {
        matches!(
            self,
            Self::ConstPtrI32
                | Self::ConstPtrU32
                | Self::ConstPtrI16
                | Self::ConstPtrU16
                | Self::ConstPtrI8
                | Self::ConstPtrU8
        )
    }
    fn size(self) -> u32 {
        match self {
            Self::Void => 0,
            Self::I8 | Self::U8 => 1,
            Self::I16 | Self::U16 => 2,
            Self::U64 => 8,
            _ => 4,
        }
    }
    fn promote(self) -> Self {
        match self {
            Self::U32 | Self::U64 => self,
            _ => Self::I32,
        }
    }

    fn common(self, other: Self) -> Self {
        match (self.promote(), other.promote()) {
            (Self::U64, _) | (_, Self::U64) => Self::U64,
            (Self::U32, _) | (_, Self::U32) => Self::U32,
            _ => Self::I32,
        }
    }
}
#[derive(Clone, Debug)]
pub enum Expr {
    N(i64),
    Cast(IntType, Box<Expr>),
    V(String),
    Call(String, Vec<Expr>),
    Unary(String, Box<Expr>),
    Bin(String, Box<Expr>, Box<Expr>),
    Conditional(Box<Expr>, Box<Expr>, Box<Expr>),
    Set(String, Box<Expr>),
    SetIndex(String, Box<Expr>, Box<Expr>),
    Post(String, i64),
    Address(String),
    Index(String, Box<Expr>),
    AddressIndex(String, Box<Expr>),
    Text(String),
    SizeOf(Box<Expr>),
    Store(Box<Expr>, Box<Expr>),
    Modify(Box<Expr>, String, Box<Expr>),
    Change(Box<Expr>, i64, bool),
}
#[derive(Clone, Debug)]
pub enum Stmt {
    Block(Vec<Stmt>),
    Eval(Expr),
    Decl(Declaration),
    Decls(Vec<Stmt>),
    If(Expr, Box<Stmt>, Option<Box<Stmt>>),
    While(Expr, Box<Stmt>),
    Do(Box<Stmt>, Expr),
    For(Box<Stmt>, Expr, Expr, Box<Stmt>),
    CompileCheck(Vec<Expr>),
    Switch(Expr, Vec<Stmt>, Vec<SwitchArm>),
    Return(Option<Expr>),
    Break,
    Continue,
}
#[derive(Clone, Debug)]
pub struct SwitchArm {
    // None is default. Label expressions remain available to preflight, but
    // only their already evaluated integer values are used during execution.
    label: Option<(u32, Expr)>,
    body: Vec<Stmt>,
}
#[derive(Clone, Debug)]
pub struct Declaration {
    name: String,
    ty: IntType,
    read_only: bool,
    static_storage: bool,
    value: Expr,
}
#[derive(Clone, Debug)]
pub struct Function {
    pub args: Vec<String>,
    arg_types: Vec<IntType>,
    arg_read_only: Vec<bool>,
    return_type: IntType,
    pub body: Stmt,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FunctionSignature {
    pub parameters: Vec<IntType>,
    pub result: IntType,
}
impl FunctionSignature {
    pub(crate) fn valid_hook_types(&self) -> bool {
        self.result == IntType::I32
            && self
                .parameters
                .iter()
                .all(|t| matches!(t, IntType::I32 | IntType::U32))
    }
}
#[derive(Clone, Debug, Default)]
pub struct Program {
    pub functions: BTreeMap<String, Function>,
    pub globals: Vec<Declaration>,
    pub(crate) signatures: BTreeMap<String, FunctionSignature>,
    strings: BTreeMap<String, u32>,
    constant_checks: Vec<Expr>,
    parameter_checks: Vec<ParameterCheck>,
    headers: Vec<HeaderParameters>,
}
#[derive(Clone, Debug)]
struct ParameterCheck {
    header: usize,
    prefix: usize,
    expression: Expr,
}
#[derive(Clone, Debug)]
struct HeaderParameters {
    names: Vec<String>,
    types: Vec<IntType>,
    read_only: Vec<bool>,
}
#[derive(Clone, Copy)]
struct ParsedBinding {
    ty: IntType,
    array: Option<u32>,
    constant: Option<i64>,
    function: bool,
}
#[derive(Default)]
struct ParseScope {
    names: BTreeMap<String, ParsedBinding>,
    tags: BTreeMap<String, IntType>,
}
struct Parser {
    t: Vec<String>,
    i: usize,
    depth: usize,
    last_type: IntType,
    base_read_only: bool,
    last_read_only: bool,
    last_static: bool,
    expanded_cells: usize,
    expanded_name_bytes: usize,
    scopes: Vec<ParseScope>,
}
/// Tokenize script text. Strings are decoded and retain their opening quote as a marker.
pub fn lex(s: &str) -> R<Vec<String>> {
    let mut c = s.chars().peekable();
    let mut out = vec![];
    while let Some(x) = c.next() {
        if x.is_whitespace() {
            continue;
        }
        if x == '/' && c.peek() == Some(&'/') {
            for n in c.by_ref() {
                if n == '\n' {
                    break;
                }
            }
            continue;
        }
        if x == '/' && c.peek() == Some(&'*') {
            c.next();
            let mut p = ' ';
            let mut closed = false;
            for n in c.by_ref() {
                if p == '*' && n == '/' {
                    closed = true;
                    break;
                }
                p = n;
            }
            if !closed {
                return Err("unterminated comment".into());
            }
            continue;
        }
        if x == '"' {
            let mut value = String::new();
            let mut closed = false;
            while let Some(n) = c.next() {
                if n == '"' {
                    closed = true;
                    break;
                }
                if n == '\\' {
                    value.push(match c.next().ok_or("unterminated string")? {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '\\' => '\\',
                        '"' => '"',
                        _ => return Err("unsupported string escape".into()),
                    });
                } else {
                    value.push(n);
                }
            }
            if !closed {
                return Err("unterminated string".into());
            }
            out.push(format!("\"{value}"));
            continue;
        }
        if x.is_ascii_alphanumeric() || x == '_' {
            let mut s = x.to_string();
            while c
                .peek()
                .is_some_and(|n| n.is_ascii_alphanumeric() || *n == '_')
            {
                s.push(c.next().unwrap())
            }
            out.push(s);
            continue;
        }
        if !"(){}[];?:,=+-*/%~!<>&|^".contains(x) {
            return Err(format!("unsupported character {x:?}"));
        }
        let mut s = x.to_string();
        if let Some(n) = c.peek() {
            let pair = format!("{x}{n}");
            if [
                "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "==", "!=", "<=", ">=",
                "&&", "||", "<<", ">>",
            ]
            .contains(&pair.as_str())
            {
                s.push(c.next().unwrap());
            }
        }
        if (s == "<<" || s == ">>") && c.peek() == Some(&'=') {
            s.push(c.next().unwrap());
        }
        out.push(s);
    }
    Ok(out)
}
impl Parser {
    fn peek(&self) -> &str {
        self.t.get(self.i).map(String::as_str).unwrap_or("")
    }
    fn eat(&mut self, s: &str) -> bool {
        if self.peek() == s {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn need(&mut self, s: &str) -> R<()> {
        if self.eat(s) {
            Ok(())
        } else {
            Err(format!(
                "token {}: expected {s}, got {}",
                self.i,
                self.peek()
            ))
        }
    }
    fn name(&mut self) -> R<String> {
        let s = self.peek().to_string();
        if !s
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            return Err(format!("expected identifier at token {}", self.i));
        }
        if [
            "int", "unsigned", "signed", "char", "short", "long", "void", "const", "static", "if",
            "else", "while", "do", "for", "return", "break", "continue", "sizeof", "enum",
            "struct", "union", "switch", "case", "default", "goto", "typedef", "extern", "auto",
            "register", "volatile", "restrict", "U32", "U16", "U8", "I32", "I16", "I8",
        ]
        .contains(&s.as_str())
        {
            return Err(format!("reserved word {s} is not an identifier"));
        }
        self.i += 1;
        Ok(s)
    }
    fn ty(&mut self) -> R<bool> {
        let start = self.i;
        self.base_read_only = false;
        self.last_static = false;
        while matches!(self.peek(), "const" | "static") {
            if self.eat("const") {
                self.base_read_only = true;
            } else {
                self.eat("static");
                self.last_static = true;
            }
        }
        let enum_type = self.eat("enum");
        let ty = if enum_type {
            let name = self.name()?;
            self.scopes
                .iter()
                .rev()
                .find_map(|s| s.tags.get(&name))
                .copied()
                .ok_or_else(|| format!("unknown enum tag {name}"))?
        } else {
            match self.peek() {
                "void" => IntType::Void,
                "int" | "I32" | "long" => IntType::I32,
                "unsigned" | "U32" => IntType::U32,
                "U64" => IntType::U64,
                "short" => IntType::I16,
                "char" => IntType::I8,
                "U16" => IntType::U16,
                "I16" => IntType::I16,
                "U8" => IntType::U8,
                "I8" => IntType::I8,
                _ => {
                    self.i = start;
                    return Ok(false);
                }
            }
        };
        let unsigned = !enum_type && self.peek() == "unsigned";
        if !enum_type {
            self.i += 1;
        }
        let mut ty = ty;
        if unsigned {
            match self.peek() {
                "char" => {
                    self.i += 1;
                    ty = IntType::U8;
                }
                "short" => {
                    self.i += 1;
                    ty = IntType::U16;
                }
                "int" | "long" => {
                    self.i += 1;
                }
                _ => {}
            }
        }
        self.base_read_only |= self.eat("const");
        self.last_read_only = self.base_read_only;
        self.last_type = ty;
        Ok(true)
    }
    fn expr(&mut self, min: u8) -> R<Expr> {
        if self.depth >= 64 {
            return Err("parser nesting limit exceeded".into());
        }
        self.depth += 1;
        let result = self.expression(min);
        self.depth -= 1;
        result
    }
    fn expression(&mut self, min: u8) -> R<Expr> {
        let mut a = if self.eat("sizeof") {
            self.need("(")?;
            if self.ty()? {
                if self.last_static {
                    return Err("storage class is not allowed in a type name".into());
                }
                let ty = self.declarator_type(self.last_type)?;
                if ty == IntType::Void {
                    return Err("sizeof(void) is not supported".into());
                }
                self.need(")")?;
                Expr::N(ty.size().into())
            } else {
                let value = self.expr(0)?;
                self.need(")")?;
                Expr::SizeOf(Box::new(value))
            }
        } else if self.peek() == "++" || self.peek() == "--" {
            let delta = if self.eat("++") {
                1
            } else {
                self.need("--")?;
                -1
            };
            Expr::Change(Box::new(self.expr(13)?), delta, true)
        } else if self.eat("&") {
            Expr::Unary("&".into(), Box::new(self.expr(13)?))
        } else if self.peek().starts_with('"') {
            let value = self.peek()[1..].to_string();
            self.i += 1;
            Expr::Text(value)
        } else if ["!", "~", "-", "+", "*"].contains(&self.peek()) {
            let op = self.peek().to_string();
            self.i += 1;
            Expr::Unary(op, Box::new(self.expr(13)?))
        } else if self.eat("(") {
            if self.ty()? {
                if self.last_static {
                    return Err("storage class is not allowed in a type name".into());
                }
                let ty = self.declarator_type(self.last_type)?;
                self.need(")")?;
                Expr::Cast(ty, Box::new(self.expr(13)?))
            } else {
                let v = self.expr(0)?;
                self.need(")")?;
                v
            }
        } else if self.peek().starts_with(|c: char| c.is_ascii_digit()) {
            let unsigned = self.peek().chars().any(|c| c == 'u' || c == 'U');
            let n = self.peek().trim_end_matches(['u', 'U', 'l', 'L']);
            let wide = self.peek()[n.len()..].eq_ignore_ascii_case("ull");
            let v = if let Some(h) = n.strip_prefix("0x").or_else(|| n.strip_prefix("0X")) {
                u64::from_str_radix(h, 16)
            } else if n.len() > 1 && n.starts_with('0') {
                u64::from_str_radix(n, 8)
            } else {
                n.parse()
            }
            .map_err(|_| "invalid integer")?;
            if !wide && v > u64::from(u32::MAX) {
                return Err("integer literal exceeds 32 bits".into());
            }
            self.i += 1;
            if wide || unsigned {
                let ty = if wide { IntType::U64 } else { IntType::U32 };
                Expr::Cast(ty, Box::new(Expr::N(v as i64)))
            } else {
                Expr::N(v as i64)
            }
        } else {
            let name = self.name()?;
            if let Some(binding) = self.binding(&name).filter(|b| b.constant.is_some()) {
                if matches!(self.peek(), "(" | "[") {
                    return Err(format!("enumerator {name} is not callable or indexable"));
                }
                Expr::Cast(binding.ty, Box::new(Expr::N(binding.constant.unwrap())))
            } else if self.eat("(") {
                let mut args = vec![];
                if !self.eat(")") {
                    loop {
                        args.push(self.expr(0)?);
                        if self.eat(")") {
                            break;
                        }
                        self.need(",")?;
                    }
                }
                Expr::Call(name, args)
            } else if self.eat("[") {
                let index = self.expr(0)?;
                self.need("]")?;
                Expr::Index(name, Box::new(index))
            } else {
                Expr::V(name)
            }
        };
        Self::bounded_expression(&a)?;
        loop {
            if self.peek() == "++" || self.peek() == "--" {
                let add = self.eat("++");
                if !add {
                    self.need("--")?;
                }
                a = Expr::Change(Box::new(a), if add { 1 } else { -1 }, false);
                Self::bounded_expression(&a)?;
                continue;
            }
            let op = self.peek().to_string();
            let prec = match op.as_str() {
                "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=" => 1,
                "?" => 2,
                "||" => 3,
                "&&" => 4,
                "|" => 5,
                "^" => 6,
                "&" => 7,
                "==" | "!=" => 8,
                "<" | ">" | "<=" | ">=" => 9,
                "<<" | ">>" => 10,
                "+" | "-" => 11,
                "*" | "/" | "%" => 12,
                _ => 0,
            };
            if prec == 0 || prec < min {
                break;
            }
            self.i += 1;
            if op == "?" {
                let yes = self.expr(0)?;
                self.need(":")?;
                let no = self.expr(prec)?;
                a = Expr::Conditional(Box::new(a), Box::new(yes), Box::new(no));
                Self::bounded_expression(&a)?;
                continue;
            }
            let b = self.expr(if prec == 1 { prec } else { prec + 1 })?;
            a = if prec == 1 {
                if op == "=" {
                    Expr::Store(Box::new(a), Box::new(b))
                } else {
                    Expr::Modify(Box::new(a), op[..op.len() - 1].into(), Box::new(b))
                }
            } else {
                Expr::Bin(op, Box::new(a), Box::new(b))
            };
            Self::bounded_expression(&a)?;
        }
        Ok(a)
    }
    fn declarator_type(&mut self, ty: IntType) -> R<IntType> {
        if self.eat("*") {
            if ty == IntType::Void {
                return Err("void pointers are not supported".into());
            }
            self.last_read_only = self.eat("const");
            Ok(if self.base_read_only {
                ty.const_pointer()
            } else {
                ty.pointer()
            })
        } else {
            self.last_read_only = self.base_read_only;
            Ok(ty)
        }
    }
    fn declarations(&mut self, first: String, mut ty: IntType) -> R<Vec<Stmt>> {
        if ty == IntType::Void {
            return Err("a variable cannot have type void".into());
        }
        let base_type = ty.pointee().unwrap_or(ty);
        let base_read_only = self.base_read_only;
        let static_storage = self.last_static;
        let mut read_only = self.last_read_only;
        let mut out = vec![];
        let mut name = first;
        loop {
            if self.eat("[") {
                if ty.pointee().is_some() {
                    return Err("arrays of pointers are not supported".into());
                }
                let explicit = if self.eat("]") {
                    None
                } else {
                    let expression = self.expr(0)?;
                    let size = usize::try_from(self.constant(&expression)?)
                        .map_err(|_| "array size must be positive")?;
                    out.push(Stmt::CompileCheck(vec![expression]));
                    self.need("]")?;
                    Some(size)
                };
                self.bind_variable(&name, ty, Some(explicit.unwrap_or(0) as u32))?;
                let mut values = vec![];
                if self.eat("=") {
                    if self.peek().starts_with('"') {
                        if ty.size() != 1 {
                            return Err("string initializer requires a character array".into());
                        }
                        values = self.peek()[1..]
                            .bytes()
                            .map(|b| Expr::N(b as i64))
                            .collect();
                        self.i += 1;
                        if explicit != Some(values.len()) {
                            values.push(Expr::N(0));
                        }
                    } else {
                        self.need("{")?;
                        if !self.eat("}") {
                            loop {
                                values.push(self.expr(0)?);
                                if self.eat("}") {
                                    break;
                                }
                                self.need(",")?;
                                if self.eat("}") {
                                    break;
                                }
                            }
                        }
                    }
                }
                let size = explicit.unwrap_or(values.len());
                if size == 0 || size > 1024 {
                    return Err("array size must be 1..1024".into());
                }
                if values.len() > size {
                    return Err("too many array initializers".into());
                }
                self.scopes
                    .last_mut()
                    .unwrap()
                    .names
                    .get_mut(&name)
                    .unwrap()
                    .array = Some(size as u32);
                self.expanded_cells += size;
                if self.expanded_cells > 16384 {
                    return Err("script storage exceeds 16384 cells".into());
                }
                self.reserve_names(&name, size)?;
                for i in 0..size {
                    out.push(Stmt::Decl(Declaration {
                        name: format!("{name}[{i}]"),
                        ty,
                        read_only,
                        static_storage,
                        value: values.get(i).cloned().unwrap_or(Expr::N(0)),
                    }));
                }
            } else {
                self.bind_variable(&name, ty, None)?;
                self.expanded_cells += 1;
                if self.expanded_cells > 16384 {
                    return Err("script storage exceeds 16384 cells".into());
                }
                self.reserve_names(&name, 1)?;
                let value = if self.eat("=") {
                    self.expr(0)?
                } else {
                    Expr::N(0)
                };
                out.push(Stmt::Decl(Declaration {
                    name,
                    ty,
                    read_only,
                    static_storage,
                    value,
                }));
            }
            if !self.eat(",") {
                break;
            }
            self.base_read_only = base_read_only;
            ty = self.declarator_type(base_type)?;
            read_only = self.last_read_only;
            name = self.name()?;
        }
        self.need(";")?;
        Ok(out)
    }
    fn stmt(&mut self) -> R<Stmt> {
        if self.depth >= 64 {
            return Err("parser nesting limit exceeded".into());
        }
        self.depth += 1;
        let result = self.statement();
        self.depth -= 1;
        result
    }
    fn statement(&mut self) -> R<Stmt> {
        if self.enum_ahead() {
            return self.enum_declaration();
        }
        if self.eat("switch") {
            return self.switch_statement();
        }
        if self.eat("do") {
            let body = self.stmt()?;
            self.need("while")?;
            self.need("(")?;
            let condition = self.expr(0)?;
            self.need(")")?;
            self.need(";")?;
            return Ok(Stmt::Do(Box::new(body), condition));
        }
        if self.peek() == "{" {
            return self.block(true);
        }
        if self.eat("if") {
            self.need("(")?;
            let e = self.expr(0)?;
            self.need(")")?;
            let yes = Box::new(self.stmt()?);
            let no = if self.eat("else") {
                Some(Box::new(self.stmt()?))
            } else {
                None
            };
            return Ok(Stmt::If(e, yes, no));
        }
        if self.eat("while") {
            self.need("(")?;
            let e = self.expr(0)?;
            self.need(")")?;
            return Ok(Stmt::While(e, Box::new(self.stmt()?)));
        }
        if self.eat("for") {
            self.need("(")?;
            self.scopes.push(ParseScope::default());
            let init = self.stmt()?;
            let cond = if self.peek() == ";" {
                Expr::N(1)
            } else {
                self.expr(0)?
            };
            self.need(";")?;
            let step = if self.peek() == ")" {
                Expr::N(0)
            } else {
                self.expr(0)?
            };
            self.need(")")?;
            let body = self.stmt()?;
            self.scopes.pop();
            return Ok(Stmt::For(Box::new(init), cond, step, Box::new(body)));
        }
        if self.eat("return") {
            let e = if self.peek() == ";" {
                None
            } else {
                Some(self.expr(0)?)
            };
            self.need(";")?;
            return Ok(Stmt::Return(e));
        }
        for word in ["break", "continue"] {
            if self.eat(word) {
                self.need(";")?;
                return Ok(if word == "break" {
                    Stmt::Break
                } else {
                    Stmt::Continue
                });
            }
        }
        let type_start = self.i;
        if self.ty()? {
            if self.peek() == ";" && self.t[type_start..self.i].iter().any(|t| t == "enum") {
                self.i += 1;
                return Ok(Stmt::CompileCheck(vec![]));
            }
            let ty = self.declarator_type(self.last_type)?;
            let name = self.name()?;
            return Ok(Stmt::Decls(self.declarations(name, ty)?));
        }
        if self.eat(";") {
            return Ok(Stmt::Block(vec![]));
        }
        let e = self.expr(0)?;
        self.need(";")?;
        Ok(Stmt::Eval(e))
    }
}
#[derive(Debug)]
pub enum HostArgument {
    Integer(i64),
    Text(String),
}

pub trait Host {
    fn call(&mut self, name: &str, args: &[i64]) -> R<i64>;
    fn call_with_text(&mut self, name: &str, args: &[HostArgument]) -> R<i64> {
        if let ("PROBEX_DFP_Query", [HostArgument::Integer(kind), HostArgument::Text(message), _]) =
            (name, args)
        {
            if *kind == 0 {
                self.report(message, None)?;
                return Ok(1);
            }
            return Err(format!(
                "DFP sequence requires explicit user input: {message}"
            ));
        }
        Err(format!("{name} is unavailable in this script host"))
    }
    fn dfp_sequence(&mut self, _enter: bool) {}
    fn take_interaction_time(&mut self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
    fn execution_time_limit(&self) -> std::time::Duration {
        std::time::Duration::from_secs(15)
    }
    fn report(&mut self, message: &str, value: Option<u32>) -> R<()> {
        emit_report(message, value);
        Ok(())
    }
}
pub fn emit_report(message: &str, value: Option<u32>) {
    if let Some(value) = value {
        eprintln!("{message}{value:#x}");
    } else {
        eprintln!("{message}");
    }
}

enum DfpMessageValue {
    Integer(u64),
    Text(String),
}

fn format_dfp_message(format: &str, values: &[DfpMessageValue]) -> R<String> {
    let mut out = String::new();
    let mut values = values.iter();
    let mut chars = format.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '%' || chars.next_if_eq(&'%').is_some() {
            out.push(ch);
            continue;
        }
        let zero = chars.next_if_eq(&'0').is_some();
        let mut width = 0usize;
        while let Some(ch) = chars.next_if(char::is_ascii_digit) {
            width = (width * 10 + ch.to_digit(10).unwrap() as usize).min(256);
        }
        let mut precision = 0usize;
        let has_precision = chars.next_if_eq(&'.').is_some();
        if has_precision {
            while let Some(ch) = chars.next_if(char::is_ascii_digit) {
                precision = (precision * 10 + ch.to_digit(10).unwrap() as usize).min(256);
            }
        }
        let wide = chars.next_if_eq(&'l').is_some() && chars.next_if_eq(&'l').is_some();
        let value = values
            .next()
            .ok_or("DFP Message is missing a format argument")?;
        let specifier = chars.next();
        let formatted = if specifier == Some('s') {
            let DfpMessageValue::Text(value) = value else {
                return Err("DFP Message %s requires a string".into());
            };
            if has_precision {
                value.chars().take(precision).collect()
            } else {
                value.clone()
            }
        } else {
            let DfpMessageValue::Integer(value) = *value else {
                return Err("DFP Message number format requires an integer".into());
            };
            let value = if wide { value } else { value & 0xffff_ffff };
            match specifier {
                Some('u') => format!("{value:0precision$}"),
                Some('x') => format!("{value:0precision$x}"),
                Some('X') => format!("{value:0precision$X}"),
                Some('o') => format!("{value:0precision$o}"),
                Some('b') => format!("{value:0precision$b}"),
                Some('f') => format!(
                    "{:.*}",
                    if precision == 0 { 6 } else { precision },
                    f32::from_bits(value as u32)
                ),
                _ => return Err("Unsupported DFP Message format specifier".into()),
            }
        };
        out.extend(std::iter::repeat_n(
            if zero { '0' } else { ' ' },
            width.saturating_sub(formatted.len()),
        ));
        out.push_str(&formatted);
    }
    Ok(out)
}
#[derive(PartialEq)]
enum Flow {
    Next,
    Return(i64),
    Break,
    Continue,
}
#[derive(Clone)]
enum CellOwner {
    Global(String),
    Local(usize, usize, String),
    Literal(u8),
}
#[derive(Clone)]
struct Cell {
    owner: CellOwner,
    ty: IntType,
    object: String,
    read_only: bool,
}
struct Runtime<'a, H: ?Sized> {
    p: &'a Program,
    h: &'a mut H,
    globals: BTreeMap<String, i64>,
    frames: Vec<Vec<BTreeMap<String, i64>>>,
    types: Vec<Vec<BTreeMap<String, IntType>>>,
    fuel: usize,
    cells: BTreeMap<u32, Cell>,
    global_addresses: BTreeMap<String, u32>,
    local_addresses: Vec<Vec<BTreeMap<String, u32>>>,
    objects: BTreeMap<String, (u32, u32)>,
    started: crate::Instant,
    reported_bytes: usize,
    next_local: u32,
    reserved: std::collections::BTreeSet<(usize, usize, String)>,
}
impl Program {
    pub fn parse(s: &str) -> R<Self> {
        let mut q = Parser {
            t: lex(s)?,
            i: 0,
            depth: 0,
            last_type: IntType::I32,
            base_read_only: false,
            last_read_only: false,
            last_static: false,
            expanded_cells: 0,
            expanded_name_bytes: 0,
            scopes: vec![ParseScope::default()],
        };
        let mut p = Self::default();
        let mut string_address = 0xe0000000u32;
        for token in &q.t {
            if let Some(value) = token.strip_prefix('"') {
                if !p.strings.contains_key(value) {
                    p.strings.insert(value.into(), string_address);
                    string_address += value.len() as u32 + 17;
                }
            }
        }
        while !q.peek().is_empty() {
            if q.enum_ahead() {
                let Stmt::Decls(group) = q.enum_declaration()? else {
                    unreachable!()
                };
                for declaration in group {
                    match declaration {
                        Stmt::Decl(d) => p.globals.push(d),
                        Stmt::CompileCheck(e) => p.constant_checks.extend(e),
                        _ => unreachable!(),
                    }
                }
                continue;
            }
            let type_start = q.i;
            if !q.ty()? {
                return Err(format!("expected type at {}", q.i));
            }
            if q.peek() == ";" && q.t[type_start..q.i].iter().any(|t| t == "enum") {
                q.i += 1;
                continue;
            }
            let return_type = q.declarator_type(q.last_type)?;
            let name = q.name()?;
            if q.eat("(") {
                q.bind_function(&name, return_type)?;
                q.scopes.push(ParseScope::default());
                let mut args = vec![];
                let mut arg_types = vec![];
                let mut arg_read_only = vec![];
                let mut unnamed = false;
                if !q.eat(")") {
                    if q.peek() == "void" && q.t.get(q.i + 1).is_some_and(|s| s == ")") {
                        q.i += 2;
                    } else {
                        loop {
                            if !q.ty()? {
                                return Err("expected argument type".into());
                            }
                            let mut ty = q.declarator_type(q.last_type)?;
                            if ty == IntType::Void {
                                return Err("a parameter cannot have type void".into());
                            }
                            if q.last_static {
                                return Err("static function parameters are not supported".into());
                            }
                            let mut read_only = q.last_read_only;
                            let arg = if matches!(q.peek(), "," | ")" | "[") {
                                unnamed = true;
                                format!(".__parameter_{}", args.len())
                            } else {
                                q.name()?
                            };
                            if q.eat("[") {
                                if ty.pointee().is_some() {
                                    return Err("arrays of pointers are not supported".into());
                                }
                                if !q.eat("]") {
                                    let expression = q.expr(0)?;
                                    let size = q.constant(&expression)?;
                                    if !(1..=1024).contains(&size) {
                                        return Err("parameter array size must be 1..1024".into());
                                    }
                                    p.parameter_checks.push(ParameterCheck {
                                        header: p.headers.len(),
                                        prefix: args.len(),
                                        expression,
                                    });
                                    q.need("]")?;
                                }
                                ty = if read_only {
                                    ty.const_pointer()
                                } else {
                                    ty.pointer()
                                };
                                read_only = false;
                            }
                            q.bind_variable(&arg, ty, None)?;
                            args.push(arg);
                            arg_types.push(ty);
                            arg_read_only.push(read_only);
                            if q.eat(")") {
                                break;
                            }
                            q.need(",")?;
                        }
                    }
                }
                p.headers.push(HeaderParameters {
                    names: args.clone(),
                    types: arg_types.clone(),
                    read_only: arg_read_only.clone(),
                });
                let signature = FunctionSignature {
                    parameters: arg_types.clone(),
                    result: return_type,
                };
                if p.signatures.get(&name).is_some_and(|old| old != &signature) {
                    return Err(format!("conflicting declaration for {name}"));
                }
                p.signatures.insert(name.clone(), signature);
                if q.eat(";") {
                    q.scopes.pop();
                    continue;
                }
                if unnamed {
                    return Err(format!(
                        "{name}: function definition requires parameter names"
                    ));
                }
                if q.peek() != "{" {
                    return Err(format!(
                        "{name}: expected a function body or prototype semicolon"
                    ));
                }
                q.depth = 1;
                let body = q.block(false)?;
                q.depth = 0;
                q.scopes.pop();
                if p.functions
                    .insert(
                        name.clone(),
                        Function {
                            args,
                            arg_types,
                            arg_read_only,
                            return_type,
                            body,
                        },
                    )
                    .is_some()
                {
                    return Err(format!("duplicate function {name}"));
                }
            } else {
                for declaration in q.declarations(name, return_type)? {
                    match declaration {
                        Stmt::Decl(d) => p.globals.push(d),
                        Stmt::CompileCheck(e) => p.constant_checks.extend(e),
                        _ => unreachable!(),
                    }
                }
            }
        }
        p.validate_symbols()?;
        p.validate_types()?;
        p.lower_static_locals()?;
        p.validate_types()?;
        Ok(p)
    }
    pub fn validate_calls(&self, builtin: impl Fn(&str, usize) -> bool) -> R<()> {
        fn expr(p: &Program, e: &Expr, builtin: &impl Fn(&str, usize) -> bool) -> R<()> {
            match e {
                Expr::SizeOf(e) | Expr::Change(e, _, _) => expr(p, e, builtin)?,
                Expr::Store(a, b) | Expr::Modify(a, _, b) => {
                    expr(p, a, builtin)?;
                    expr(p, b, builtin)?;
                }
                Expr::Index(_, e) | Expr::AddressIndex(_, e) => expr(p, e, builtin)?,
                Expr::SetIndex(_, index, value) => {
                    expr(p, index, builtin)?;
                    expr(p, value, builtin)?;
                }
                Expr::Call(n, a) => {
                    if p.functions.get(n).is_none_or(|f| f.args.len() != a.len())
                        && !builtin(n, a.len())
                    {
                        if p.signatures.contains_key(n) && !p.functions.contains_key(n) {
                            return Err(format!("declared function has no definition: {n}"));
                        }
                        return Err(format!(
                            "unknown function or wrong argument count: {n}/{}",
                            a.len()
                        ));
                    }
                    for e in a {
                        expr(p, e, builtin)?;
                    }
                }
                Expr::Unary(_, e) | Expr::Set(_, e) | Expr::Cast(_, e) => expr(p, e, builtin)?,
                Expr::Bin(_, a, b) => {
                    expr(p, a, builtin)?;
                    expr(p, b, builtin)?;
                }
                Expr::Conditional(test, yes, no) => {
                    for branch in [test, yes, no] {
                        expr(p, branch, builtin)?;
                    }
                }
                _ => {}
            }
            Ok(())
        }
        fn stmt(p: &Program, s: &Stmt, b: &impl Fn(&str, usize) -> bool) -> R<()> {
            match s {
                Stmt::Block(v) | Stmt::Decls(v) => {
                    for s in v {
                        stmt(p, s, b)?;
                    }
                }
                Stmt::CompileCheck(values) => {
                    for value in values {
                        expr(p, value, b)?;
                    }
                }
                Stmt::Switch(e, prefix, arms) => {
                    expr(p, e, b)?;
                    for s in prefix {
                        stmt(p, s, b)?;
                    }
                    for arm in arms {
                        if let Some((_, label)) = &arm.label {
                            expr(p, label, b)?;
                        }
                        for s in &arm.body {
                            stmt(p, s, b)?;
                        }
                    }
                }
                Stmt::Decl(d) => expr(p, &d.value, b)?,
                Stmt::Eval(e) | Stmt::Return(Some(e)) => expr(p, e, b)?,
                Stmt::If(e, a, c) => {
                    expr(p, e, b)?;
                    stmt(p, a, b)?;
                    if let Some(c) = c {
                        stmt(p, c, b)?;
                    }
                }
                Stmt::While(e, s) | Stmt::Do(s, e) => {
                    expr(p, e, b)?;
                    stmt(p, s, b)?;
                }
                Stmt::For(i, e, step, s) => {
                    stmt(p, i, b)?;
                    expr(p, e, b)?;
                    expr(p, step, b)?;
                    stmt(p, s, b)?;
                }
                _ => {}
            }
            Ok(())
        }
        for declaration in &self.globals {
            expr(self, &declaration.value, &builtin)?;
        }
        for e in &self.constant_checks {
            expr(self, e, &builtin)?;
        }
        for check in &self.parameter_checks {
            expr(self, &check.expression, &builtin)?;
        }
        for f in self.functions.values() {
            stmt(self, &f.body, &builtin)?;
        }
        Ok(())
    }
    pub fn run<H: Host + ?Sized>(&self, name: &str, h: &mut H) -> R<i64> {
        self.run_with_state(name, &[], h, &mut None)
    }
    /// Bind the CMSIS debug-description inputs before any global initializer runs.
    /// This is local to a freshly parsed script. Attach and flash keep their defaults.
    pub fn bind_swo(&mut self, input_hz: u32, output_hz: u32) -> R<()> {
        for (name, value) in [
            ("__traceout", 1),
            ("__traceclockin", input_hz),
            ("__traceclockout", output_hz),
        ] {
            let d = self
                .globals
                .iter_mut()
                .find(|d| d.name == name)
                .ok_or_else(|| format!("Missing DFP variable {name}"))?;
            if !d.read_only || d.ty != IntType::U64 {
                return Err(format!("Invalid DFP variable {name}"));
            }
            d.value = Expr::N(value.into());
        }
        Ok(())
    }

    pub fn run_with_state<H: Host + ?Sized>(
        &self,
        name: &str,
        args: &[i64],
        h: &mut H,
        state: &mut Option<BTreeMap<String, i64>>,
    ) -> R<i64> {
        let initialize = state.is_none();
        let next_local = state
            .as_ref()
            .and_then(|s| s.get(".__script_next_local"))
            .copied()
            .unwrap_or(0x10000000) as u32;
        let mut r = Runtime {
            p: self,
            h,
            globals: state.take().unwrap_or_default(),
            frames: vec![],
            types: vec![],
            fuel: 100000,
            cells: BTreeMap::new(),
            global_addresses: BTreeMap::new(),
            local_addresses: vec![],
            objects: BTreeMap::new(),
            started: crate::Instant::now(),
            reported_bytes: 0,
            next_local,
            reserved: Default::default(),
        };
        let mut address = 0x10000u32;
        let mut previous_object = String::new();
        for declaration in &self.globals {
            let name = &declaration.name;
            let object = name.split('[').next().unwrap().to_string();
            if object != previous_object {
                address += 16;
                previous_object = object;
            }
            let ty = declaration.ty;
            address = (address + ty.size() - 1) & !(ty.size() - 1);
            r.insert_cell(
                address,
                Cell {
                    owner: CellOwner::Global(name.clone()),
                    ty,
                    object: format!("g:{}", name.split('[').next().unwrap()),
                    read_only: declaration.read_only,
                },
            );
            address += ty.size();
        }
        for (value, address) in &self.strings {
            for (i, byte) in value.bytes().chain(std::iter::once(0)).enumerate() {
                r.insert_cell(
                    *address + i as u32,
                    Cell {
                        owner: CellOwner::Literal(byte),
                        ty: IntType::I8,
                        object: format!("s:{address}"),
                        read_only: true,
                    },
                );
            }
        }
        let result = (|| {
            if initialize {
                // Static storage is zeroed before any initializer can refer to it.
                for d in &self.globals {
                    r.globals.insert(d.name.clone(), 0);
                }
                for d in self
                    .globals
                    .iter()
                    .filter(|d| d.static_storage)
                    .chain(self.globals.iter().filter(|d| !d.static_storage))
                {
                    let v = d.ty.cast(r.expr(&d.value)?);
                    r.globals.insert(d.name.clone(), v);
                }
            }
            if name.is_empty() {
                Ok(0)
            } else {
                r.call(name, args)
            }
        })();
        r.globals
            .insert(".__script_next_local".into(), r.next_local as i64);
        *state = Some(r.globals);
        result
    }
}
impl<H: Host + ?Sized> Runtime<'_, H> {
    fn insert_cell(&mut self, address: u32, cell: Cell) {
        match &cell.owner {
            CellOwner::Global(name) => {
                self.global_addresses.insert(name.clone(), address);
            }
            CellOwner::Local(frame, scope, name) => {
                self.local_addresses[*frame][*scope].insert(name.clone(), address);
            }
            CellOwner::Literal(_) => {}
        }
        let end = address + cell.ty.size();
        if let Some(bounds) = self.objects.get_mut(&cell.object) {
            bounds.0 = bounds.0.min(address);
            bounds.1 = bounds.1.max(end);
        } else {
            self.objects.insert(cell.object.clone(), (address, end));
        }
        self.cells.insert(address, cell);
    }
    fn drop_scope(&mut self, frame: usize, scope: usize) {
        let addresses = std::mem::take(&mut self.local_addresses[frame][scope]);
        for (name, address) in addresses {
            if let Some(cell) = self.cells.remove(&address) {
                self.objects.remove(&cell.object);
            }
            self.reserved.remove(&(frame, scope, name));
        }
    }
    fn tick(&mut self) -> R<()> {
        if self.fuel == 0 {
            return Err("script instruction budget exhausted".into());
        }
        if (self.fuel == 100000 || self.fuel & 255 == 0)
            && self.started.elapsed() > self.h.execution_time_limit()
        {
            return Err("script execution time budget exhausted".into());
        }
        self.fuel -= 1;
        Ok(())
    }
    fn variable_type(&self, n: &str) -> IntType {
        self.types
            .last()
            .and_then(|scopes| scopes.iter().rev().find_map(|s| s.get(n)))
            .copied()
            .or_else(|| {
                self.global_addresses
                    .get(n)
                    .and_then(|a| self.cells.get(a))
                    .map(|c| c.ty)
            })
            .unwrap_or_else(|| {
                if !n.contains('[') && self.get(&format!("{n}[0]")).is_ok() {
                    let element = format!("{n}[0]");
                    let ty = self.variable_type(&element);
                    if self.variable_read_only(&element) {
                        ty.const_pointer()
                    } else {
                        ty.pointer()
                    }
                } else {
                    IntType::I32
                }
            })
    }
    fn kind(&self, e: &Expr) -> IntType {
        use IntType::{I32, U32};
        match e {
            Expr::Cast(t, _) => *t,
            Expr::N(v) => {
                if *v > i32::MAX as i64 {
                    U32
                } else {
                    I32
                }
            }
            Expr::V(n) | Expr::Set(n, _) | Expr::Post(n, _) => self.variable_type(n),
            Expr::Index(n, _) | Expr::SetIndex(n, _, _) => {
                self.variable_type(n).pointee().unwrap_or(IntType::I32)
            }
            Expr::AddressIndex(n, _) => self.variable_type(n),
            Expr::Address(n) => {
                if self.variable_read_only(n) {
                    self.variable_type(n).const_pointer()
                } else {
                    self.variable_type(n).pointer()
                }
            }
            Expr::Text(_) => IntType::PtrI8,
            Expr::SizeOf(_) => U32,
            Expr::Store(a, _) | Expr::Modify(a, _, _) | Expr::Change(a, _, _) => self.kind(a),
            Expr::Call(n, _) => self
                .p
                .signatures
                .get(n)
                .map(|f| f.result)
                .unwrap_or_else(|| crate::api::api_signature(n).map_or(I32, |s| s.result)),
            Expr::Unary(op, a) => {
                if op == "!" {
                    I32
                } else if op == "&" {
                    match a.as_ref() {
                        Expr::V(n) => {
                            let ty = self.variable_type(n);
                            if self.variable_read_only(n) {
                                ty.const_pointer()
                            } else {
                                ty.pointer()
                            }
                        }
                        Expr::Index(n, _) => self.variable_type(n),
                        Expr::Unary(op, value) if op == "*" => self.kind(value),
                        _ => self.kind(a).pointer(),
                    }
                } else if op == "*" {
                    self.kind(a).pointee().unwrap_or(I32)
                } else {
                    self.kind(a).promote()
                }
            }
            Expr::Conditional(_, yes, no) => self.kind(yes).common(self.kind(no)),
            Expr::Bin(op, a, b) => {
                let a = self.kind(a);
                let b = self.kind(b);
                match op.as_str() {
                    "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||" => I32,
                    "<<" | ">>" => a.promote(),
                    "+" | "-" if a.pointee().is_some() => {
                        if op == "-" && b.pointee().is_some() {
                            I32
                        } else {
                            a
                        }
                    }
                    "+" if b.pointee().is_some() => b,
                    _ => a.common(b),
                }
            }
        }
    }
    fn get(&self, n: &str) -> R<i64> {
        self.frames
            .last()
            .and_then(|f| f.iter().rev().find_map(|s| s.get(n)))
            .or_else(|| self.globals.get(n))
            .copied()
            .map(Ok)
            .unwrap_or_else(|| {
                if !n.contains('[') {
                    self.address_of(&format!("{n}[0]")).map(i64::from)
                } else {
                    Err(format!("undeclared variable {n}"))
                }
            })
    }
    fn initialize_local(&mut self, n: &str, v: i64) -> R<()> {
        let v = self.variable_type(n).cast(v);
        if let Some(slot) = self
            .frames
            .last_mut()
            .and_then(|f| f.iter_mut().rev().find_map(|s| s.get_mut(n)))
        {
            *slot = v;
        } else if let Some(slot) = self.globals.get_mut(n) {
            *slot = v;
        } else {
            return Err(format!("undeclared variable {n}"));
        }
        Ok(())
    }
    fn set(&mut self, n: &str, v: i64) -> R<()> {
        if self.variable_read_only(n) {
            return Err(format!("const object {n} is read-only"));
        }
        self.initialize_local(n, v)
    }
    fn variable_read_only(&self, n: &str) -> bool {
        self.address_of(n)
            .ok()
            .and_then(|a| self.cells.get(&a))
            .is_some_and(|c| c.read_only)
    }
    fn scoped(&mut self, body: impl FnOnce(&mut Self) -> R<Flow>) -> R<Flow> {
        self.frames
            .last_mut()
            .ok_or("no frame")?
            .push(BTreeMap::new());
        self.types
            .last_mut()
            .ok_or("no type frame")?
            .push(BTreeMap::new());
        self.local_addresses
            .last_mut()
            .ok_or("no address frame")?
            .push(BTreeMap::new());
        let result = body(self);
        let frame = self.frames.len() - 1;
        let scope = self.frames[frame].len() - 1;
        self.drop_scope(frame, scope);
        self.local_addresses.last_mut().unwrap().pop();
        self.frames.last_mut().unwrap().pop();
        self.types.last_mut().unwrap().pop();
        result
    }
    fn call(&mut self, n: &str, a: &[i64]) -> R<i64> {
        self.tick()?;
        if let Some(f) = self.p.functions.get(n) {
            if self.frames.len() >= 32 {
                return Err("script call depth exceeded".into());
            }
            if f.args.len() != a.len() {
                return Err(format!("{n}: argument count"));
            }
            self.frames.push(vec![f
                .args
                .iter()
                .cloned()
                .zip(a.iter().zip(&f.arg_types).map(|(v, t)| t.cast(*v)))
                .collect()]);
            self.types.push(vec![f
                .args
                .iter()
                .cloned()
                .zip(f.arg_types.iter().copied())
                .collect()]);
            self.local_addresses.push(vec![BTreeMap::new()]);
            let frame = self.frames.len() - 1;
            let dfp_sequence = n.starts_with("DFP_");
            if dfp_sequence {
                self.h.dfp_sequence(true);
            }
            let v = (|| {
                for ((arg, ty), read_only) in f.args.iter().zip(&f.arg_types).zip(&f.arg_read_only)
                {
                    self.allocate_local(arg, *ty, *read_only)?;
                }
                self.stmt(&f.body)
            })();
            if dfp_sequence {
                self.h.dfp_sequence(false);
            }
            for scope in (0..self.local_addresses[frame].len()).rev() {
                self.drop_scope(frame, scope);
            }
            self.local_addresses.pop();
            self.frames.pop();
            self.types.pop();
            match v? {
                Flow::Return(x) => Ok(f.return_type.cast(x)),
                Flow::Next => Ok(0),
                _ => Err("break/continue outside loop".into()),
            }
        } else if let Some(signature) = crate::api::api_signature(n) {
            if !(signature.min_args..=signature.parameters.len()).contains(&a.len()) {
                return Err(format!("{n}: argument count"));
            }
            if signature
                .parameters
                .iter()
                .any(|param| matches!(param, crate::api::ApiArgument::Text))
            {
                let args = a
                    .iter()
                    .zip(signature.parameters)
                    .map(|(value, param)| match param {
                        crate::api::ApiArgument::Text => {
                            self.read_string(*value).map(HostArgument::Text)
                        }
                        _ => Ok(HostArgument::Integer(param.declared_type().cast(*value))),
                    })
                    .collect::<R<Vec<_>>>()?;
                let result = self.h.call_with_text(n, &args);
                self.started += self.h.take_interaction_time();
                return result.map(|value| signature.result.cast(value));
            }
            let args = a
                .iter()
                .zip(signature.parameters)
                .map(|(value, ty)| ty.declared_type().cast(*value))
                .collect::<Vec<_>>();
            self.h
                .call(n, &args)
                .map(|value| signature.result.cast(value))
        } else if let Some(signature) = self.p.signatures.get(n) {
            if signature.parameters.len() != a.len() {
                return Err(format!("{n}: argument count"));
            }
            let args = a
                .iter()
                .zip(&signature.parameters)
                .map(|(value, ty)| ty.cast(*value))
                .collect::<Vec<_>>();
            self.h
                .call(n, &args)
                .map(|value| signature.result.cast(value))
        } else {
            self.h.call(n, a)
        }
    }
    fn expr(&mut self, e: &Expr) -> R<i64> {
        self.tick()?;
        let kind = self.kind(e);
        let raw = match e {
            Expr::Cast(t, e) => t.cast(match e.as_ref() {
                Expr::N(value) if *t == IntType::U64 => *value,
                _ => self.expr(e)?,
            }),
            Expr::N(v) => *v,
            Expr::V(n) => self.get(n)?,
            Expr::Index(n, index) => {
                let address = self.index_address(n, index)?;
                self.read_pointer(address)?
            }
            Expr::SetIndex(n, index, value) => {
                let address = self.index_address(n, index)?;
                let value = self.expr(value)?;
                self.write_pointer(address, value)?
            }
            Expr::Address(n) => self.address_of(n)? as i64,
            Expr::AddressIndex(n, index) => self.index_address(n, index)?,
            Expr::Text(value) => *self.p.strings.get(value).ok_or("missing string")? as i64,
            Expr::SizeOf(value) => self.size_of(value)? as i64,
            Expr::Store(target, value) => {
                let address = self.lvalue(target)?;
                let value = self.expr(value)?;
                self.write_pointer(address, value)?
            }
            Expr::Modify(target, op, value) => {
                let address = self.lvalue(target)?;
                let old = self.read_pointer(address)?;
                let ty = self.kind(target);
                let rhs_type = self.kind(value);
                let value = self.expr(value)?;
                let result = self.expr(&Expr::Bin(
                    op.clone(),
                    Box::new(Expr::Cast(ty, Box::new(Expr::N(old)))),
                    Box::new(Expr::Cast(rhs_type, Box::new(Expr::N(value)))),
                ))?;
                self.write_pointer(address, result)?
            }
            Expr::Change(target, delta, prefix) => {
                let address = self.lvalue(target)?;
                let old = self.read_pointer(address)?;
                let step = self.kind(target).pointee().map(|ty| ty.size()).unwrap_or(1) as i64;
                let value = if self.kind(target).pointee().is_some() {
                    self.pointer_offset(old, *delta * step)?
                } else {
                    old.wrapping_add(*delta * step)
                };
                let new = self.write_pointer(address, value)?;
                if *prefix {
                    new
                } else {
                    old
                }
            }
            Expr::Call(n, args) => {
                if n == "PROBEX_DFP_Unsupported" {
                    let pointer = self.expr(&args[0])?;
                    return Err(self.read_string(pointer)?);
                }
                if n == "PROBEX_DFP_Message" {
                    let level = self.expr(&args[0])? as u64;
                    let pointer = self.expr(&args[1])?;
                    let message = self.read_string(pointer)?;
                    let values = args[2..]
                        .iter()
                        .map(|arg| {
                            let value = self.expr(arg)?;
                            if self.kind(arg).pointee().is_some() {
                                self.read_string(value).map(DfpMessageValue::Text)
                            } else {
                                Ok(DfpMessageValue::Integer(value as u64))
                            }
                        })
                        .collect::<R<Vec<_>>>()?;
                    let message = format_dfp_message(&message, &values)?;
                    if level == 2 {
                        return Err(message);
                    }
                    self.reported_bytes += message.len() + 1;
                    if self.reported_bytes > 1024 * 1024 {
                        return Err("script report output exceeds 1 MiB per hook".into());
                    }
                    self.h.report(&message, None)?;
                    return Ok(0);
                }
                if n == "PROBEX_SYS_Report" || n == "PROBEX_SYS_Report1" {
                    let pointer = self.expr(&args[0])?;
                    let message = self.read_string(pointer)?;
                    let value = if n.ends_with('1') {
                        Some(self.expr(&args[1])? as u32)
                    } else {
                        None
                    };
                    self.reported_bytes +=
                        message.len() + value.map_or(0, |v| format!("{v:#x}").len()) + 1;
                    if self.reported_bytes > 1024 * 1024 {
                        return Err("script report output exceeds 1 MiB per hook".into());
                    }
                    self.h.report(&message, value)?;
                    return Ok(0);
                }
                if n == "PROBEX_RISCV_DMI_ReadRegMultiple"
                    || n == "PROBEX_RISCV_DMI_WriteRegMultiple"
                {
                    let address = self.expr(&args[0])?;
                    let count = self.expr(&args[2])?;
                    if !(0..=1024).contains(&count) {
                        return Ok(-1);
                    }
                    let pointer = self.expr(&args[1])?;
                    self.validate_buffer(
                        pointer,
                        count as usize,
                        4,
                        n == "PROBEX_RISCV_DMI_ReadRegMultiple",
                    )?;
                    for i in 0..count {
                        self.tick()?;
                        let target = pointer + i * 4;
                        if n == "PROBEX_RISCV_DMI_ReadRegMultiple" {
                            match self.h.call("PROBEX_DMI_Read", &[address]) {
                                Ok(value) => {
                                    self.write_pointer(target, value)?;
                                }
                                Err(e) => return Ok(crate::api::dmi_error(&e)),
                            }
                        } else {
                            let value = self.read_pointer(target)?;
                            let result = self
                                .h
                                .call("PROBEX_RISCV_DMI_WriteReg", &[address, value])?;
                            if result < 0 {
                                return Ok(result);
                            }
                        }
                    }
                    return Ok(0);
                }
                if n == "PROBEX_RISCV_DMI_ReadReg" {
                    let [address, output] = args.as_slice() else {
                        return Err("DMI_ReadReg arguments".into());
                    };
                    let out = self.expr(output)?;
                    self.validate_buffer(out, 1, 4, true)?;
                    let address = self.expr(address)?;
                    let value = match self.h.call("PROBEX_DMI_Read", &[address]) {
                        Ok(value) => value,
                        Err(error) => return Ok(crate::api::dmi_error(&error)),
                    };
                    self.write_pointer(out, value)?;
                    return Ok(0);
                }
                let v = args.iter().map(|e| self.expr(e)).collect::<R<Vec<_>>>()?;
                self.call(n, &v)?
            }
            Expr::Set(n, e) => {
                let v = self.expr(e)?;
                self.set(n, v)?;
                v
            }
            Expr::Post(n, delta) => {
                let old = self.get(n)?;
                self.set(n, old.wrapping_add(*delta))?;
                old
            }
            Expr::Unary(op, e) => {
                if op == "&" {
                    return self.lvalue(e);
                }
                let v = self.expr(e)?;
                if op == "*" {
                    return Ok(kind.cast(self.read_pointer(v)?));
                }
                match op.as_str() {
                    "!" => (v == 0) as i64,
                    "~" => !v,
                    "-" => v.wrapping_neg(),
                    _ => v,
                }
            }
            Expr::Conditional(test, yes, no) => {
                let branch = if self.expr(test)? != 0 { yes } else { no };
                self.expr(branch)?
            }
            Expr::Bin(op, a, b) => {
                if matches!(op.as_str(), "+" | "-")
                    && (self.kind(a).pointee().is_some() || self.kind(b).pointee().is_some())
                {
                    let ta = self.kind(a);
                    let tb = self.kind(b);
                    let av = self.expr(a)?;
                    let bv = self.expr(b)?;
                    let result = if let Some(element) = ta.pointee() {
                        if tb.pointee().is_some() {
                            if op != "-" || ta != tb {
                                return Err("invalid pointer arithmetic".into());
                            }
                            self.same_object(av, bv)?;
                            (av - bv) / (element.size() as i64)
                        } else {
                            self.pointer_offset(
                                av,
                                if op == "+" {
                                    bv * element.size() as i64
                                } else {
                                    -bv * element.size() as i64
                                },
                            )?
                        }
                    } else {
                        if op != "+" {
                            return Err("invalid pointer arithmetic".into());
                        }
                        self.pointer_offset(bv, av * tb.pointee().unwrap().size() as i64)?
                    };
                    if kind.pointee().is_some() && !(0..=u32::MAX as i64).contains(&result) {
                        return Err("pointer arithmetic overflow".into());
                    }
                    return Ok(kind.cast(result));
                }
                let common = if op == "<<" || op == ">>" {
                    self.kind(a).promote()
                } else {
                    self.kind(a).common(self.kind(b))
                };
                let a = common.cast(self.expr(a)?);
                if op == "&&" && a == 0 {
                    return Ok(0);
                }
                if op == "||" && a != 0 {
                    return Ok(1);
                }
                let b = common.cast(self.expr(b)?);
                if common == IntType::U64 {
                    let (a, b) = (a as u64, b as u64);
                    match op.as_str() {
                        "/" => {
                            return a
                                .checked_div(b)
                                .map(|v| v as i64)
                                .ok_or("invalid division".into())
                        }
                        "%" => {
                            return a
                                .checked_rem(b)
                                .map(|v| v as i64)
                                .ok_or("invalid remainder".into())
                        }
                        "<" => return Ok(i64::from(a < b)),
                        ">" => return Ok(i64::from(a > b)),
                        "<=" => return Ok(i64::from(a <= b)),
                        ">=" => return Ok(i64::from(a >= b)),
                        ">>" | "<<" if b >= 64 => return Err("invalid shift".into()),
                        ">>" => return Ok((a >> b) as i64),
                        "<<" => return Ok((a << b) as i64),
                        _ => {}
                    }
                }
                match op.as_str() {
                    "+" => a.wrapping_add(b),
                    "-" => a.wrapping_sub(b),
                    "*" => a.wrapping_mul(b),
                    "/" => a.checked_div(b).ok_or("invalid division")?,
                    "%" => a.checked_rem(b).ok_or("invalid remainder")?,
                    "<<" | ">>" => {
                        if !(0..32).contains(&b) {
                            return Err("invalid shift".into());
                        }
                        if op == "<<" {
                            a.wrapping_shl(b as u32)
                        } else {
                            a >> b
                        }
                    }
                    "&" => a & b,
                    "|" => a | b,
                    "^" => a ^ b,
                    "==" => (a == b) as i64,
                    "!=" => (a != b) as i64,
                    "<" => (a < b) as i64,
                    ">" => (a > b) as i64,
                    "<=" => (a <= b) as i64,
                    ">=" => (a >= b) as i64,
                    "&&" => (b != 0) as i64,
                    "||" => (b != 0) as i64,
                    _ => return Err(format!("unknown operator {op}")),
                }
            }
        };
        Ok(kind.cast(raw))
    }
    fn stmt(&mut self, s: &Stmt) -> R<Flow> {
        self.tick()?;
        match s {
            Stmt::Decls(declarations) => {
                // Reserve the whole object before calling any initializer.
                // A helper used by an initializer may allocate its own locals.
                for declaration in declarations {
                    if let Stmt::Decl(declaration) = declaration {
                        self.declare_local(declaration, false)?;
                    }
                }
                for declaration in declarations {
                    self.tick()?;
                    if let Stmt::Decl(declaration) = declaration {
                        let value = self.expr(&declaration.value)?;
                        self.initialize_local(&declaration.name, value)?;
                    }
                }
                return Ok(Flow::Next);
            }
            Stmt::Block(v) => {
                return self.scoped(|r| {
                    for s in v {
                        let f = r.stmt(s)?;
                        if f != Flow::Next {
                            return Ok(f);
                        }
                    }
                    Ok(Flow::Next)
                })
            }
            Stmt::Eval(e) => {
                self.expr(e)?;
            }
            Stmt::Decl(d) => {
                self.declare_local(d, false)?;
                let value = self.expr(&d.value)?;
                self.initialize_local(&d.name, value)?;
            }
            Stmt::CompileCheck(_) => {}
            Stmt::Switch(condition, prefix, arms) => {
                let key = self.expr(condition)? as u32;
                return self.scoped(|r| {
                    for statement in prefix.iter().chain(arms.iter().flat_map(|arm| &arm.body)) {
                        r.reserve_switch(statement)?;
                    }
                    let mut selected = None;
                    let mut default = None;
                    for (index, arm) in arms.iter().enumerate() {
                        r.tick()?;
                        match &arm.label {
                            Some((value, _)) if *value == key => {
                                selected = Some(index);
                                break;
                            }
                            None => default = Some(index),
                            _ => {}
                        }
                    }
                    if let Some(index) = selected.or(default) {
                        for arm in &arms[index..] {
                            r.tick()?;
                            for statement in &arm.body {
                                match r.stmt(statement)? {
                                    Flow::Next => {}
                                    Flow::Break => return Ok(Flow::Next),
                                    other => return Ok(other),
                                }
                            }
                        }
                    }
                    Ok(Flow::Next)
                });
            }
            Stmt::If(e, a, b) => {
                if self.expr(e)? != 0 {
                    return self.stmt(a);
                } else if let Some(b) = b {
                    return self.stmt(b);
                }
            }
            Stmt::Do(b, e) => loop {
                match self.stmt(b)? {
                    Flow::Return(v) => return Ok(Flow::Return(v)),
                    Flow::Break => break,
                    _ => {}
                }
                if self.expr(e)? == 0 {
                    break;
                }
            },
            Stmt::While(e, b) => {
                while self.expr(e)? != 0 {
                    match self.stmt(b)? {
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                        Flow::Break => break,
                        _ => {}
                    }
                }
            }
            Stmt::For(i, e, step, b) => {
                return self.scoped(|r| {
                    r.stmt(i)?;
                    while r.expr(e)? != 0 {
                        match r.stmt(b)? {
                            Flow::Return(v) => return Ok(Flow::Return(v)),
                            Flow::Break => break,
                            _ => {}
                        }
                        r.expr(step)?;
                    }
                    Ok(Flow::Next)
                })
            }
            Stmt::Return(e) => {
                return Ok(Flow::Return(match e {
                    Some(e) => self.expr(e)?,
                    None => 0,
                }))
            }
            Stmt::Break => return Ok(Flow::Break),
            Stmt::Continue => return Ok(Flow::Continue),
        }
        Ok(Flow::Next)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Mock;
    impl Host for Mock {
        fn call(&mut self, n: &str, a: &[i64]) -> R<i64> {
            match (n, a) {
                ("read", [x]) => Ok(x * 2),
                _ => Err("unknown".into()),
            }
        }
    }
    #[test]
    fn control_flow() {
        let p=Program::parse("int helper(int x) { return read(x); } int SetupTarget(void) { int sum=0; int i=0; for(i=0;i<10;i++){ if(i==3) continue; sum+=helper(i); } while(sum<100) sum++; if(sum==100 && (1 || read(9))) return sum; else return -1; }").unwrap();
        assert_eq!(p.run("SetupTarget", &mut Mock).unwrap(), 100);
    }
    #[test]
    fn scopes_postfix_persistent_globals_and_do_while() {
        let p=Program::parse("int count=0; int helper(int v) { return v+1; } int SetupTarget(void) { for(int i=0;i<3;i++) { int local=helper(i); count += local; } int i=1; int old=i++; if(old!=1 || i!=2) return -1; { int i=99; } do { ++i; } while(i<4); if(i!=4) return -2; return ++count; }").unwrap();
        let mut state = None;
        assert_eq!(
            p.run_with_state("SetupTarget", &[], &mut Mock, &mut state)
                .unwrap(),
            7
        );
        assert_eq!(
            p.run_with_state("SetupTarget", &[], &mut Mock, &mut state)
                .unwrap(),
            14
        );
    }
    #[test]
    fn limits_and_errors_are_controlled() {
        let deep = format!(
            "int f(void) {{ return {}0{}; }}",
            "(".repeat(200),
            ")".repeat(200)
        );
        assert!(Program::parse(&deep).unwrap_err().contains("nesting"));
        for source in [
            "int f(void) { return 1/0; }",
            "int f(void) { return 1<<99; }",
            "int f(void) { return f(); }",
        ] {
            assert!(Program::parse(source).unwrap().run("f", &mut Mock).is_err());
        }
    }
    #[test]
    fn integer_width_signedness_casts_and_function_parameters() {
        let p=Program::parse("U32 g=0xffffffff; U8 narrow(U32 x) { return x; } int f(void) { U32 u=1; I8 c=255; U8 b=255; b++; g++; if(g!=0 || b!=0 || c!=-1) return -1; if(u > -1) return -2; if((U32)-1 != 0xffffffff) return -3; if(narrow(258)!=2) return -4; if((0xffffffff+1)!=0) return -5; if((1U > -1)!=0) return -6; return 1; }").unwrap();
        assert_eq!(p.run("f", &mut Mock).unwrap(), 1);
    }
    #[test]
    fn bounded() {
        let p = Program::parse("int SetupTarget(void) { while(1) {} }").unwrap();
        assert!(p
            .run("SetupTarget", &mut Mock)
            .unwrap_err()
            .contains("budget"));
    }
}

#[cfg(test)]
mod extended_tests {
    use super::*;
    struct Bus {
        reads: usize,
        writes: Vec<i64>,
    }
    impl Host for Bus {
        fn call(&mut self, name: &str, args: &[i64]) -> R<i64> {
            match name {
                "PROBEX_DMI_Read" => {
                    self.reads += 1;
                    if args[0] == 127 {
                        Err("DMI timeout".into())
                    } else {
                        Ok(0x80000000 + self.reads as i64)
                    }
                }
                "PROBEX_RISCV_DMI_WriteReg" => {
                    self.writes.push(args[1]);
                    Ok(0)
                }
                _ => Ok(0),
            }
        }
    }
    #[test]
    fn buffers_bulk_io_error_recovery_and_integer_syntax() {
        let p = Program::parse(
            r#"
            const U32 global[2]={1,2};
            int test(void) {
                unsigned char small=0xff; short a=010, b=2;
                a <<= b; a >>= 1;
                U32 values[3]={0,0,0};
                if (PROBEX_RISCV_DMI_ReadReg(127,&values[0]) != -2) return -1;
                if (values[0] != 0) return -2;
                if (PROBEX_RISCV_DMI_ReadRegMultiple(4,&values[0],3) < 0) return -3;
                if (values[2] != 0x80000004) return -4;
                values[1] = global[1] + sizeof(U16);
                PROBEX_SYS_Report1("array: ",values[1]);
                if (PROBEX_RISCV_DMI_WriteRegMultiple(4,values,3) < 0) return -5;
                return a+small;
            }
        "#,
        )
        .unwrap();
        let mut bus = Bus {
            reads: 0,
            writes: vec![],
        };
        assert_eq!(p.run("test", &mut bus).unwrap(), 271);
        assert_eq!(bus.writes, vec![0x80000002, 4, 0x80000004]);
    }
    #[test]
    fn invalid_buffer_is_rejected_before_hardware_access() {
        let p = Program::parse(
            "int test(void) { U32 a[2]; return PROBEX_RISCV_DMI_ReadRegMultiple(4,a,3); }",
        )
        .unwrap();
        let mut bus = Bus {
            reads: 0,
            writes: vec![],
        };
        assert!(p.run("test", &mut bus).is_err());
        assert_eq!(bus.reads, 0);
        assert!(Program::parse("U32 a[1025];").is_err());
    }
}

impl<H: Host + ?Sized> Runtime<'_, H> {
    fn allocate_local(&mut self, name: &str, ty: IntType, read_only: bool) -> R<()> {
        if self.cells.len() >= 65536 {
            return Err("script memory budget exhausted".into());
        }
        let frame = self.frames.len() - 1;
        let scope = self.frames[frame].len() - 1;
        let object = format!("l:{frame}:{scope}:{}", name.split('[').next().unwrap());
        if self
            .cells
            .range(..0xe0000000)
            .next_back()
            .is_none_or(|(_, cell)| cell.object != object)
        {
            self.next_local += 16;
        }
        let address = (self.next_local + ty.size() - 1) & !(ty.size() - 1);
        self.next_local = address
            .checked_add(ty.size())
            .filter(|end| *end < 0xe0000000)
            .ok_or("script address space exhausted")?;
        self.insert_cell(
            address,
            Cell {
                owner: CellOwner::Local(frame, scope, name.into()),
                ty,
                object: format!("l:{frame}:{scope}:{}", name.split('[').next().unwrap()),
                read_only,
            },
        );
        Ok(())
    }
    fn address_of(&self, name: &str) -> R<u32> {
        self.local_addresses
            .last()
            .and_then(|scopes| scopes.iter().rev().find_map(|scope| scope.get(name)))
            .or_else(|| self.global_addresses.get(name))
            .copied()
            .ok_or_else(|| format!("undeclared variable {name}"))
    }
    fn cell(&self, pointer: i64) -> R<&Cell> {
        let address = u32::try_from(pointer).map_err(|_| "invalid script pointer")?;
        self.cells
            .get(&address)
            .ok_or_else(|| format!("invalid or expired script pointer {pointer:#x}"))
    }
    fn read_pointer(&self, pointer: i64) -> R<i64> {
        match &self.cell(pointer)?.owner {
            CellOwner::Global(name) => self
                .globals
                .get(name)
                .copied()
                .ok_or_else(|| format!("uninitialized global {name}")),
            CellOwner::Local(frame, scope, name) => self
                .frames
                .get(*frame)
                .and_then(|f| f.get(*scope))
                .and_then(|s| s.get(name))
                .copied()
                .ok_or("expired script pointer".into()),
            CellOwner::Literal(byte) => Ok(*byte as i64),
        }
    }
    fn write_pointer(&mut self, pointer: i64, value: i64) -> R<i64> {
        let address = u32::try_from(pointer).map_err(|_| "invalid script pointer")?;
        let cell = self
            .cells
            .get(&address)
            .ok_or("invalid or expired script pointer")?;
        if cell.read_only {
            return Err("script object is read-only (const or string literal)".into());
        }
        let value = cell.ty.cast(value);
        let slot = match &cell.owner {
            CellOwner::Global(name) => self.globals.get_mut(name),
            CellOwner::Local(frame, scope, name) => self
                .frames
                .get_mut(*frame)
                .and_then(|f| f.get_mut(*scope))
                .and_then(|s| s.get_mut(name)),
            CellOwner::Literal(_) => return Err("string literals are read-only".into()),
        }
        .ok_or("expired script pointer")?;
        *slot = value;
        Ok(value)
    }
    fn object_bounds(&self, pointer: i64) -> R<(&str, i64, i64)> {
        let pointer = u32::try_from(pointer).map_err(|_| "invalid script pointer")?;
        let cell = match self.cells.get(&pointer) {
            Some(cell) => cell,
            None => {
                let (address, cell) = self
                    .cells
                    .range(..pointer)
                    .next_back()
                    .ok_or("invalid script pointer")?;
                if *address + cell.ty.size() != pointer {
                    return Err("invalid or expired script pointer".into());
                }
                cell
            }
        };
        let (start, end) = self
            .objects
            .get(&cell.object)
            .ok_or("expired script object")?;
        Ok((&cell.object, *start as i64, *end as i64))
    }
    fn same_object(&self, a: i64, b: i64) -> R<()> {
        if self.object_bounds(a)?.0 != self.object_bounds(b)?.0 {
            return Err("pointers refer to different script objects".into());
        }
        Ok(())
    }
    fn pointer_offset(&self, pointer: i64, delta: i64) -> R<i64> {
        let (_, start, end) = self.object_bounds(pointer)?;
        let value = pointer
            .checked_add(delta)
            .ok_or("pointer arithmetic overflow")?;
        if value < start || value > end {
            return Err("pointer arithmetic exceeds script object".into());
        }
        Ok(value)
    }
    fn validate_buffer(&self, pointer: i64, count: usize, stride: u32, writable: bool) -> R<()> {
        if count == 0 {
            return Ok(());
        }
        let object = &self.cell(pointer)?.object;
        for i in 0..count {
            let cell = self.cell(pointer + i as i64 * stride as i64)?;
            if &cell.object != object || cell.ty.size() != stride || (writable && cell.read_only) {
                return Err("DMI buffer exceeds its object or is read-only".into());
            }
        }
        Ok(())
    }
    fn lvalue(&mut self, expr: &Expr) -> R<i64> {
        match expr {
            Expr::V(name) => Ok(self.address_of(name)? as i64),
            Expr::Index(name, index) => self.index_address(name, index),
            Expr::Unary(op, value) if op == "*" => {
                let pointer = self.expr(value)?;
                self.cell(pointer)?;
                Ok(pointer)
            }
            _ => Err("expression is not an assignable object".into()),
        }
    }
    fn index_address(&mut self, name: &str, index: &Expr) -> R<i64> {
        let pointer = self.get(name)?;
        let index = self.expr(index)?;
        let ty = self
            .variable_type(name)
            .pointee()
            .ok_or("index requires a pointer or array")?;
        let address = pointer
            .checked_add(
                index
                    .checked_mul(ty.size() as i64)
                    .ok_or("index overflow")?,
            )
            .ok_or("index overflow")?;
        self.same_object(pointer, address)?;
        Ok(address)
    }
    fn size_of(&self, expr: &Expr) -> R<u32> {
        if let Expr::V(name) = expr {
            if self.address_of(name).is_err() {
                let pointer = self.address_of(&format!("{name}[0]"))?;
                let (_, start, end) = self.object_bounds(pointer as i64)?;
                return Ok((end - start) as u32);
            }
        }
        if let Expr::Text(text) = expr {
            return Ok(text.len() as u32 + 1);
        }
        Ok(self.kind(expr).size())
    }
    fn read_string(&self, pointer: i64) -> R<String> {
        let object = &self.cell(pointer)?.object;
        let mut bytes = vec![];
        for i in 0..65536 {
            let cell = self.cell(pointer + i)?;
            if &cell.object != object || cell.ty.size() != 1 {
                return Err("unterminated script string".into());
            }
            let byte = self.read_pointer(pointer + i)? as u8;
            if byte == 0 {
                return String::from_utf8(bytes).map_err(|_| "invalid UTF-8 report string".into());
            }
            bytes.push(byte);
        }
        Err("script string exceeds budget".into())
    }
}

#[cfg(test)]
mod pointer_tests {
    use super::*;
    struct Bus {
        reads: usize,
        writes: Vec<i64>,
    }
    impl Host for Bus {
        fn call(&mut self, name: &str, args: &[i64]) -> R<i64> {
            match name {
                "PROBEX_DMI_Read" => {
                    self.reads += 1;
                    Ok(0x80000000 + self.reads as i64)
                }
                "PROBEX_RISCV_DMI_WriteReg" => {
                    self.writes.push(args[1]);
                    Ok(0)
                }
                _ => Err(format!("unexpected API {name}")),
            }
        }
    }
    #[test]
    fn functions_accept_scalar_and_bulk_dmi_output_pointers() {
        let source = r#"
            U32 storage[3]={0,0,0}; U32 *saved=&storage[0];
            int read_one(U32 reg,U32 *out) {return PROBEX_RISCV_DMI_ReadReg(reg,out);}
            int read_many(U32 reg,U32 *out,U32 count) {return PROBEX_RISCV_DMI_ReadRegMultiple(reg,out,count);}
            int test(void) {
                U32 value=0; U32 *p=&value;
                if(read_one(4,p)!=0 || *p!=0x80000001) return -1;
                if(read_many(4,saved,3)!=0) return -2;
                U32 *q=saved+3;
                --q; *q+=10;
                if (q-saved!=2 || saved[2]!=0x8000000e) return -3;
                if (sizeof(storage)!=12 || sizeof(p)!=4 || sizeof(*p)!=4) return -4;
                return PROBEX_RISCV_DMI_WriteRegMultiple(4,saved,3);
            }
        "#;
        let p = Program::parse(source).unwrap();
        let mut bus = Bus {
            reads: 0,
            writes: vec![],
        };
        let mut state = None;
        assert_eq!(
            p.run_with_state("test", &[], &mut bus, &mut state).unwrap(),
            0
        );
        assert_eq!(bus.writes, vec![0x80000002, 0x80000003, 0x8000000e]);
        bus.reads = 0;
        bus.writes.clear();
        assert_eq!(
            p.run_with_state("test", &[], &mut bus, &mut state).unwrap(),
            0
        );
    }
    #[test]
    fn char_pointers_and_array_lvalues_have_element_size_and_single_evaluation() {
        let p = Program::parse(
            r#"
            int report(const char *text) {return PROBEX_SYS_Report(text);}
            int test(void) {
                U8 a[3]={10,20,30}; U8 *p=&a[0];
                int i=0; a[i++]+=2;
                if (i!=1 || a[0]!=12) return -1;
                ++p; (*p)++; p[1]=33;
                if(a[1]!=21 || a[2]!=33 || sizeof(a)!=3) return -2;
                report("DMI buffer passed");
                return *(p-1);
            }
        "#,
        )
        .unwrap();
        assert_eq!(
            p.run(
                "test",
                &mut Bus {
                    reads: 0,
                    writes: vec![]
                }
            )
            .unwrap(),
            12
        );
    }
    #[test]
    fn null_expired_readonly_and_out_of_bounds_pointers_fail_without_hardware_access() {
        for source in [
            "int test(void) {U32 *p=0; return *p;}",
            "U32 *escape(void) {U32 x=1;return &x;} int test(void) {return *escape();}",
            "int test(void) {U32 *p=0;{U32 x=1;p=&x;} return *p;}",
            "int test(void) {char *s=\"text\"; *s=3; return 0;}",
            "int test(void) {U32 a[2];U32 neighbor=7;return PROBEX_RISCV_DMI_ReadRegMultiple(4,a,3);}",
            "int test(void) {U32 a[2]; U32 *p=a+3; return *p;}",
            "int test(void) {U32 a[2]; U32 *p=a+2; return *p;}",
        ] {
            let mut bus = Bus {
                reads: 0,
                writes: vec![],
            };
            assert!(
                Program::parse(source)
                    .unwrap()
                    .run("test", &mut bus)
                    .is_err(),
                "{source}"
            );
            assert_eq!(bus.reads, 0);
        }
    }
    #[test]
    fn aggregate_expansion_is_bounded_before_runtime() {
        let declarations = (0..17)
            .map(|i| format!("U32 a{i}[1024];"))
            .collect::<String>();
        let source = format!("int test(void) {{{declarations}return 0;}}");
        assert!(Program::parse(&source).unwrap_err().contains("16384"));
    }
}

impl Program {
    fn validate_symbols(&self) -> R<()> {
        use std::{collections::BTreeSet, rc::Rc};
        fn root(name: &str) -> &str {
            name.split('[').next().unwrap()
        }
        fn expr(e: &Expr, scopes: &[Rc<BTreeSet<String>>]) -> R<()> {
            let require = |n: &str| {
                if scopes.iter().rev().any(|s| s.contains(n)) {
                    Ok(())
                } else {
                    Err(format!("undeclared variable {n}"))
                }
            };
            match e {
                Expr::V(n) | Expr::Address(n) | Expr::Post(n, _) => require(n)?,
                Expr::Index(n, i) | Expr::AddressIndex(n, i) | Expr::Set(n, i) => {
                    require(n)?;
                    expr(i, scopes)?;
                }
                Expr::SetIndex(n, i, v) => {
                    require(n)?;
                    expr(i, scopes)?;
                    expr(v, scopes)?;
                }
                Expr::Store(target, value) | Expr::Modify(target, _, value) => {
                    lvalue(target, scopes)?;
                    expr(value, scopes)?;
                }
                Expr::Change(target, _, _) => lvalue(target, scopes)?,
                Expr::Unary(op, value) if op == "&" => lvalue(value, scopes)?,
                Expr::Unary(_, value) | Expr::Cast(_, value) | Expr::SizeOf(value) => {
                    expr(value, scopes)?
                }
                Expr::Bin(_, a, b) => {
                    expr(a, scopes)?;
                    expr(b, scopes)?;
                }
                Expr::Conditional(test, yes, no) => {
                    for branch in [test, yes, no] {
                        expr(branch, scopes)?;
                    }
                }
                Expr::Call(_, args) => {
                    for arg in args {
                        expr(arg, scopes)?;
                    }
                }
                Expr::N(_) | Expr::Text(_) => {}
            }
            Ok(())
        }
        fn lvalue(e: &Expr, scopes: &[Rc<BTreeSet<String>>]) -> R<()> {
            match e {
                Expr::V(_) | Expr::Index(_, _) => expr(e, scopes),
                Expr::Unary(op, value) if op == "*" => expr(value, scopes),
                _ => Err("expression is not an assignable object".into()),
            }
        }
        fn declare(name: &str, scope: &mut BTreeSet<String>) -> R<()> {
            if (!name.contains('[') || name.ends_with("[0]")) && !scope.insert(root(name).into()) {
                return Err(format!("duplicate declaration {}", root(name)));
            }
            Ok(())
        }
        fn stmt(s: &Stmt, scopes: &mut Vec<Rc<BTreeSet<String>>>) -> R<()> {
            match s {
                Stmt::Block(body) => {
                    scopes.push(Rc::new(BTreeSet::new()));
                    for s in body {
                        stmt(s, scopes)?;
                    }
                    scopes.pop();
                }
                Stmt::Decls(declarations) => {
                    for s in declarations {
                        stmt(s, scopes)?;
                    }
                }
                Stmt::CompileCheck(expressions) => {
                    for e in expressions {
                        expr(e, scopes)?;
                    }
                }
                Stmt::Switch(e, prefix, arms) => {
                    expr(e, scopes)?;
                    scopes.push(Rc::new(BTreeSet::new()));
                    for s in prefix {
                        stmt(s, scopes)?;
                    }
                    for arm in arms {
                        if let Some((_, label)) = &arm.label {
                            expr(label, scopes)?;
                        }
                        for s in &arm.body {
                            stmt(s, scopes)?;
                        }
                    }
                    scopes.pop();
                }
                Stmt::Decl(d) => {
                    declare(&d.name, Rc::make_mut(scopes.last_mut().unwrap()))?;
                    expr(&d.value, scopes)?;
                }
                Stmt::Eval(e) | Stmt::Return(Some(e)) => expr(e, scopes)?,
                Stmt::If(e, a, b) => {
                    expr(e, scopes)?;
                    stmt(a, scopes)?;
                    if let Some(b) = b {
                        stmt(b, scopes)?;
                    }
                }
                Stmt::While(e, body) | Stmt::Do(body, e) => {
                    expr(e, scopes)?;
                    stmt(body, scopes)?;
                }
                Stmt::For(init, e, step, body) => {
                    scopes.push(Rc::new(BTreeSet::new()));
                    stmt(init, scopes)?;
                    expr(e, scopes)?;
                    expr(step, scopes)?;
                    stmt(body, scopes)?;
                    scopes.pop();
                }
                Stmt::Break | Stmt::Continue | Stmt::Return(None) => {}
            }
            Ok(())
        }
        let mut globals = BTreeSet::new();
        for d in &self.globals {
            if self.signatures.contains_key(root(&d.name)) {
                return Err(format!(
                    "{}: variable conflicts with function declaration",
                    root(&d.name)
                ));
            }
            declare(&d.name, &mut globals)?;
        }
        let globals = Rc::new(globals);
        for d in &self.globals {
            expr(&d.value, &[globals.clone()])?;
        }
        for expression in &self.constant_checks {
            expr(expression, &[globals.clone()])?;
        }
        let mut current = None;
        let mut prefix = 0;
        let mut scopes = vec![Rc::clone(&globals), Rc::new(BTreeSet::new())];
        for check in &self.parameter_checks {
            if current != Some(check.header) {
                current = Some(check.header);
                prefix = 0;
                scopes[1] = Rc::new(BTreeSet::new());
            }
            let header = &self.headers[check.header];
            for name in &header.names[prefix..check.prefix] {
                Rc::make_mut(&mut scopes[1]).insert(name.clone());
            }
            prefix = check.prefix;
            expr(&check.expression, &scopes)?;
        }
        for function in self.functions.values() {
            let mut scopes = vec![
                globals.clone(),
                Rc::new(function.args.iter().cloned().collect()),
            ];
            if let Stmt::Block(body) = &function.body {
                for s in body {
                    stmt(s, &mut scopes)?;
                }
            } else {
                stmt(&function.body, &mut scopes)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod semantic_preflight_tests {
    use super::*;
    #[test]
    fn invalid_symbols_and_lvalues_fail_before_running_any_hook() {
        for source in [
            "int f(void) {PROBEX_MEM_WriteU32(1,2); return missing;}",
            "int f(void) {if(0) missing=1;return 0;}",
            "int f(void) {int a[2];int a=1;return a;}",
            "int f(int a) {int a=1;return a;}",
            "int f(int a,int a) {return a;}",
            "int f(void) {1=2;return 0;}",
            "int f(void) {int a=0;return &(a+1);}",
        ] {
            assert!(Program::parse(source).is_err(), "{source}");
        }
    }
    #[test]
    fn array_initializers_may_call_helpers_without_splitting_storage() {
        struct NoHost;
        impl Host for NoHost {
            fn call(&mut self, _: &str, _: &[i64]) -> R<i64> {
                Err("unexpected host call".into())
            }
        }
        let p=Program::parse("int one(void) {int x=1;return x;} int f(void) {U32 a[2]={one(),one()}; U32 *p=a; return p[0]+p[1];}").unwrap();
        assert_eq!(p.run("f", &mut NoHost).unwrap(), 2);
    }
}

#[cfg(test)]
mod pointer_persistence_tests {
    use super::*;
    struct Mock;
    impl Host for Mock {
        fn call(&mut self, _: &str, _: &[i64]) -> R<i64> {
            Err("unexpected host call".into())
        }
    }
    #[test]
    fn dangling_global_pointer_never_aliases_a_new_hooks_local() {
        let p=Program::parse("U32 *bad=0; int save(void) {U32 old=7;bad=&old;return 0;} int access(void) {U32 new_value=9;return *bad;}").unwrap();
        let mut state = None;
        assert_eq!(
            p.run_with_state("save", &[], &mut Mock, &mut state)
                .unwrap(),
            0
        );
        assert!(p
            .run_with_state("access", &[], &mut Mock, &mut state)
            .unwrap_err()
            .contains("expired"));
    }
    #[test]
    fn inferred_arrays_strings_and_unsigned_compound_expressions_work() {
        let p = Program::parse(
            r#"
            char *message="persistent text";
            int report(const char *s) {return PROBEX_SYS_Report(s);}
            int test(void) {
                U32 a[]={1,2,3};
                char text[]="hello";
                char full[3]="abc";
                U16 b[0x2]={1,2};
                if(sizeof(a)!=12 || sizeof(text)!=6 || sizeof(full)!=3 || sizeof(b)!=4) return -1;
                text[0]=72;report(text);report(message);
                I32 signed_value=-4; U32 divisor=2;
                signed_value/=divisor;
                if(signed_value!=0x7ffffffe) return -2;
                return full[2];
            }
        "#,
        )
        .unwrap();
        let mut state = None;
        for _ in 0..2 {
            assert_eq!(
                p.run_with_state("test", &[], &mut Mock, &mut state)
                    .unwrap(),
                99
            );
        }
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;
    #[derive(Default)]
    struct Inert {
        calls: usize,
        bytes: usize,
        reports: Vec<(String, Option<u32>)>,
    }
    impl Host for Inert {
        fn call(&mut self, _: &str, _: &[i64]) -> R<i64> {
            self.calls += 1;
            Err("hardware forbidden".into())
        }
        fn report(&mut self, message: &str, value: Option<u32>) -> R<()> {
            self.bytes += message.len() + value.map_or(0, |v| format!("{v:#x}").len()) + 1;
            if self.reports.len() < 2 {
                self.reports.push((message.into(), value));
            }
            Ok(())
        }
    }
    #[test]
    fn maximum_storage_pointer_work_and_scope_cleanup_preserve_values() {
        let mut source = (0..15)
            .map(|i| format!("U32 a{i}[1024];"))
            .collect::<String>();
        source.push_str("U32 last[1020];int f(void) {U32 *p=last;U32 sum=0;last[1019]=0x1234;for(U32 i=0;i<1020;i++) {sum+=p[i];{U32 temporary=i;}}return sum;}");
        let program = Program::parse(&source).unwrap();
        let mut state = None;
        let mut host = Inert::default();
        for _ in 0..2 {
            assert_eq!(
                program
                    .run_with_state("f", &[], &mut host, &mut state)
                    .unwrap(),
                0x1234
            );
        }
        assert_eq!(host.calls, 0);
    }
    #[test]
    fn wide_parameter_headers_keep_scope_without_quadratic_copies() {
        let arguments = (0..4000)
            .map(|i| format!("U32 a{i}[sizeof(U8)]"))
            .collect::<Vec<_>>()
            .join(",");
        let source = format!("int declared({arguments});int f(void) {{return 31;}}");
        let script = crate::Script::parse(&source).unwrap();
        assert_eq!(script.program.run("f", &mut Inert::default()).unwrap(), 31);
    }
    #[test]
    fn declaration_expansion_is_bounded_by_name_bytes_as_well_as_cells() {
        let source = format!("U32 {}[1024];", "a".repeat(8192));
        assert!(Program::parse(&source)
            .unwrap_err()
            .contains("expanded declaration names"));
        let name = "a".repeat(4000);
        let program =
            Program::parse(&format!("U32 {name}=5;int f(void) {{return {name};}}")).unwrap();
        assert_eq!(program.run("f", &mut Inert::default()).unwrap(), 5);
    }
    #[test]
    fn reports_forward_owned_text_and_stop_before_exceeding_the_byte_budget() {
        let program=Program::parse("int f(void) {char text[]=\"ABC\";PROBEX_SYS_Report(text);PROBEX_SYS_Report1(text,-1);return 0;}").unwrap();
        let mut host = Inert::default();
        assert_eq!(program.run("f", &mut host).unwrap(), 0);
        assert_eq!(
            host.reports,
            vec![("ABC".into(), None), ("ABC".into(), Some(u32::MAX))]
        );
        let source = format!(
            "int f(void) {{for(U32 i=0;i<1000;i++) PROBEX_SYS_Report(\"{}\");return 0;}}",
            "x".repeat(4096)
        );
        let program = Program::parse(&source).unwrap();
        let mut host = Inert::default();
        assert!(program
            .run("f", &mut host)
            .unwrap_err()
            .contains("report output"));
        assert!(host.bytes <= 1024 * 1024 && host.bytes > 1024 * 1024 - 4097);
        assert_eq!(host.calls, 0);
    }
    #[test]
    fn expired_pure_script_budget_prevents_the_first_host_operation() {
        let p = Program::parse("int f(void) {return PROBEX_MEM_WriteU32(0,1);}").unwrap();
        let mut host = Inert::default();
        let mut runtime = Runtime {
            p: &p,
            h: &mut host,
            globals: BTreeMap::new(),
            frames: vec![],
            types: vec![],
            fuel: 100000,
            cells: BTreeMap::new(),
            global_addresses: BTreeMap::new(),
            local_addresses: vec![],
            objects: BTreeMap::new(),
            started: crate::Instant::now() - std::time::Duration::from_secs(16),
            reported_bytes: 0,
            next_local: 0x10000000,
            reserved: Default::default(),
        };
        assert!(runtime.call("f", &[]).unwrap_err().contains("time budget"));
        assert_eq!(host.calls, 0);
    }
    #[test]
    fn partial_parameter_and_switch_allocations_unwind_before_recovery() {
        for source in [
            "void pair(U32 first,U32 second) {PROBEX_MEM_WriteU32(0,first+second);}int f(void) {pair(1,2);return 0;}",
            "int f(void) {switch(0) {U32 values[4];case 0:PROBEX_MEM_WriteU32(0,1);}return 0;}",
        ] {
            let program = Program::parse(&format!("{source}int recovery(void) {{return 23;}}"))
                .unwrap();
            let mut host = Inert::default();
            let mut runtime = Runtime {
                p: &program,
                h: &mut host,
                globals: BTreeMap::new(),
                frames: vec![],
                types: vec![],
                fuel: 100000,
                cells: BTreeMap::new(),
                global_addresses: BTreeMap::new(),
                local_addresses: vec![],
                objects: BTreeMap::new(),
                started: crate::Instant::now(),
                reported_bytes: 0,
                next_local: 0xdfffffe0,
                reserved: Default::default(),
            };
            assert!(runtime.call("f", &[]).unwrap_err().contains("address space"));
            assert!(runtime.frames.is_empty() && runtime.types.is_empty());
            assert!(runtime.local_addresses.is_empty() && runtime.cells.is_empty());
            assert!(runtime.objects.is_empty() && runtime.reserved.is_empty());
            assert!(runtime.next_local > 0xdfffffe0);
            assert_eq!(runtime.call("recovery", &[]).unwrap(), 23);
            assert_eq!(host.calls, 0);
        }
    }
    #[test]
    fn cell_budget_failure_preserves_globals_and_allows_a_later_hook() {
        // Literal storage leaves room for just the first parameter. The second
        // must fail without executing the helper body or discarding globals.
        let source = format!(
            "const char *text=\"{}\";U32 count=0;void pair(U32 first,U32 second) {{PROBEX_MEM_WriteU32(0,first+second);}}int f(void) {{++count;pair(1,2);return 0;}}int recovery(void) {{return count;}}",
            "x".repeat(65532)
        );
        let program = Program::parse(&source).unwrap();
        let mut host = Inert::default();
        let mut state = None;
        for count in 1..=2 {
            assert!(program
                .run_with_state("f", &[], &mut host, &mut state)
                .unwrap_err()
                .contains("memory budget"));
            assert_eq!(
                program
                    .run_with_state("recovery", &[], &mut host, &mut state)
                    .unwrap(),
                count
            );
        }
        assert_eq!(host.calls, 0);
    }
    #[test]
    fn valid_near_depth_constant_trees_do_not_revisit_types_exponentially() {
        let source = format!(
            "enum {{N=0{}!=0{}}};int f(void) {{return N;}}",
            "+1".repeat(52),
            "+1".repeat(16)
        );
        let program = Program::parse(&source).unwrap();
        assert_eq!(program.run("f", &mut Inert::default()).unwrap(), 1);
    }
    #[test]
    fn address_and_compound_index_type_chains_visit_operands_once() {
        let source = format!(
            "int f(void) {{U32 value=7;U32 *p=&value;return *({}p);}}",
            "&*".repeat(24)
        );
        assert_eq!(
            Program::parse(&source)
                .unwrap()
                .run("f", &mut Inert::default())
                .unwrap(),
            7
        );
        let mut index = "0".to_string();
        for _ in 0..18 {
            index = format!("(a[{index}]+=0)");
        }
        let source = format!("int f(void) {{U32 a[2]={{0,1}};return a[{index}];}}");
        assert_eq!(
            Program::parse(&source)
                .unwrap()
                .run("f", &mut Inert::default())
                .unwrap(),
            0
        );
        assert!(Program::parse("int f(void) {U32 n=0;U32 *p=&n;n+=p;return 0;}").is_err());
    }
}
