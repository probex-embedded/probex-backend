// SPDX-License-Identifier: BSD-3-Clause
//! Declaration lowering and preflight types. All branches are checked before a lease is acquired.
use super::*;
use std::rc::Rc;

fn root(name: &str) -> &str {
    name.split('[').next().unwrap()
}
fn renamed(name: &mut String, scopes: &[BTreeMap<String, String>]) {
    let base = root(name);
    if let Some(replacement) = scopes.iter().rev().find_map(|s| s.get(base)) {
        *name = format!("{replacement}{}", &name[base.len()..]);
    }
}
fn rename_expr(e: &mut Expr, scopes: &[BTreeMap<String, String>]) {
    match e {
        Expr::V(n) | Expr::Address(n) | Expr::Post(n, _) => renamed(n, scopes),
        Expr::Index(n, e) | Expr::AddressIndex(n, e) | Expr::Set(n, e) => {
            renamed(n, scopes);
            rename_expr(e, scopes);
        }
        Expr::SetIndex(n, i, v) => {
            renamed(n, scopes);
            rename_expr(i, scopes);
            rename_expr(v, scopes);
        }
        Expr::Cast(_, e) | Expr::Unary(_, e) | Expr::SizeOf(e) | Expr::Change(e, _, _) => {
            rename_expr(e, scopes)
        }
        Expr::Bin(_, a, b) | Expr::Store(a, b) | Expr::Modify(a, _, b) => {
            rename_expr(a, scopes);
            rename_expr(b, scopes);
        }
        Expr::Conditional(test, yes, no) => {
            for branch in [test, yes, no] {
                rename_expr(branch, scopes);
            }
        }
        Expr::Call(_, args) => {
            for arg in args {
                rename_expr(arg, scopes);
            }
        }
        Expr::N(_) | Expr::Text(_) => {}
    }
}
impl Program {
    pub(super) fn lower_static_locals(&mut self) -> R<()> {
        fn lower(
            s: &mut Stmt,
            scopes: &mut Vec<BTreeMap<String, String>>,
            globals: &mut Vec<Declaration>,
            next: &mut usize,
            checker: &mut Checker<'_>,
        ) -> R<()> {
            match s {
                Stmt::Block(body) => {
                    scopes.push(BTreeMap::new());
                    checker.scopes.push(Rc::new(BTreeMap::new()));
                    for s in body {
                        lower(s, scopes, globals, next, checker)?;
                    }
                    scopes.pop();
                    checker.scopes.pop();
                }
                Stmt::Decls(body) => {
                    let arrays = Checker::array_sizes(body);
                    for item in body.iter_mut() {
                        checker.declare_array(item, &arrays);
                        lower(item, scopes, globals, next, checker)?;
                    }
                    body.retain(|s| matches!(s, Stmt::Decl(_) | Stmt::CompileCheck(_)));
                }
                Stmt::Decl(d) => {
                    checker.declare(d);
                    if d.static_storage {
                        checker.fold_sizeofs(&mut d.value)?;
                        checker.constant_initializer(&d.value)?;
                    }
                    let base = root(&d.name).to_string();
                    let first = !d.name.contains('[') || d.name.ends_with("[0]");
                    if first {
                        let storage = format!(
                            ".__{}_{}_{base}",
                            if d.static_storage { "static" } else { "local" },
                            *next
                        );
                        *next += 1;
                        scopes.last_mut().unwrap().insert(base, storage);
                    }
                    rename_expr(&mut d.value, scopes);
                    if d.static_storage {
                        renamed(&mut d.name, scopes);
                        globals.push(d.clone());
                        *s = Stmt::Eval(Expr::N(0));
                    } else {
                        renamed(&mut d.name, scopes);
                    }
                }
                Stmt::CompileCheck(values) => {
                    for value in values {
                        rename_expr(value, scopes);
                    }
                }
                Stmt::Switch(e, prefix, arms) => {
                    rename_expr(e, scopes);
                    scopes.push(BTreeMap::new());
                    checker.scopes.push(Rc::new(BTreeMap::new()));
                    for s in prefix {
                        lower(s, scopes, globals, next, checker)?;
                    }
                    for arm in arms {
                        if let Some((_, label)) = &mut arm.label {
                            rename_expr(label, scopes);
                        }
                        for s in &mut arm.body {
                            lower(s, scopes, globals, next, checker)?;
                        }
                    }
                    scopes.pop();
                    checker.scopes.pop();
                }
                Stmt::Eval(e) | Stmt::Return(Some(e)) => rename_expr(e, scopes),
                Stmt::If(e, a, b) => {
                    rename_expr(e, scopes);
                    lower(a, scopes, globals, next, checker)?;
                    if let Some(b) = b {
                        lower(b, scopes, globals, next, checker)?;
                    }
                }
                Stmt::While(e, b) | Stmt::Do(b, e) => {
                    rename_expr(e, scopes);
                    lower(b, scopes, globals, next, checker)?;
                }
                Stmt::For(i, e, step, b) => {
                    scopes.push(BTreeMap::new());
                    checker.scopes.push(Rc::new(BTreeMap::new()));
                    lower(i, scopes, globals, next, checker)?;
                    rename_expr(e, scopes);
                    rename_expr(step, scopes);
                    lower(b, scopes, globals, next, checker)?;
                    scopes.pop();
                    checker.scopes.pop();
                }
                Stmt::Break | Stmt::Continue | Stmt::Return(None) => {}
            }
            Ok(())
        }
        let mut next = 0;
        let mut statics = vec![];
        let context = self.clone();
        let mut global_checker = Checker {
            p: &context,
            scopes: vec![Rc::new(BTreeMap::new())],
            result: IntType::I32,
            loops: 0,
            switches: 0,
        };
        for d in &self.globals {
            global_checker.declare_global(d);
        }
        let shared_globals = global_checker.scopes.pop().unwrap();
        for f in self.functions.values_mut() {
            let mut checker = Checker {
                p: &context,
                scopes: vec![Rc::clone(&shared_globals), Rc::new(BTreeMap::new())],
                result: f.return_type,
                loops: 0,
                switches: 0,
            };
            for ((name, ty), read_only) in f.args.iter().zip(&f.arg_types).zip(&f.arg_read_only) {
                Rc::make_mut(checker.scopes.last_mut().unwrap()).insert(
                    name.clone(),
                    Binding {
                        ty: *ty,
                        read_only: *read_only,
                        array: false,
                        bytes: ty.size(),
                        static_storage: false,
                    },
                );
            }
            let mut scopes = vec![f.args.iter().map(|n| (n.clone(), n.clone())).collect()];
            lower(
                &mut f.body,
                &mut scopes,
                &mut statics,
                &mut next,
                &mut checker,
            )?;
        }
        let checker = Checker {
            p: self,
            scopes: vec![shared_globals],
            result: IntType::I32,
            loops: 0,
            switches: 0,
        };
        for d in self.globals.iter().filter(|d| d.static_storage) {
            checker.constant_initializer(&d.value)?;
        }
        self.globals.extend(statics);
        Ok(())
    }
    pub(super) fn validate_types(&self) -> R<()> {
        let mut checker = Checker {
            p: self,
            scopes: vec![Rc::new(BTreeMap::new())],
            result: IntType::I32,
            loops: 0,
            switches: 0,
        };
        for d in &self.globals {
            checker.declare(d);
        }
        for d in &self.globals {
            let actual = checker.expr(&d.value)?;
            convert(d.ty, actual, &format!("initializer for {}", d.name))?;
        }
        for expression in &self.constant_checks {
            checker.expr(expression)?;
        }
        let mut current = None;
        let mut prefix = 0;
        checker.scopes.push(Rc::new(BTreeMap::new()));
        for check in &self.parameter_checks {
            if current != Some(check.header) {
                current = Some(check.header);
                prefix = 0;
                *checker.scopes.last_mut().unwrap() = Rc::new(BTreeMap::new());
            }
            let header = &self.headers[check.header];
            for i in prefix..check.prefix {
                let ty = header.types[i];
                Rc::make_mut(checker.scopes.last_mut().unwrap()).insert(
                    header.names[i].clone(),
                    Binding {
                        ty,
                        read_only: header.read_only[i],
                        array: false,
                        bytes: ty.size(),
                        static_storage: false,
                    },
                );
            }
            prefix = check.prefix;
            checker.expr(&check.expression)?;
        }
        checker.scopes.pop();
        for (name, f) in &self.functions {
            if checker.scopes[0].contains_key(name) {
                return Err(format!("{name}: function conflicts with global variable"));
            }
            checker.scopes.push(Rc::new(BTreeMap::new()));
            for ((name, ty), read_only) in f.args.iter().zip(&f.arg_types).zip(&f.arg_read_only) {
                Rc::make_mut(checker.scopes.last_mut().unwrap()).insert(
                    name.clone(),
                    Binding {
                        ty: *ty,
                        read_only: *read_only,
                        array: false,
                        bytes: ty.size(),
                        static_storage: false,
                    },
                );
            }
            checker.result = f.return_type;
            checker.stmt(&f.body).map_err(|e| format!("{name}: {e}"))?;
            checker.scopes.pop();
        }
        Ok(())
    }
}
#[derive(Clone, Copy)]
struct Binding {
    ty: IntType,
    read_only: bool,
    array: bool,
    bytes: u32,
    static_storage: bool,
}
#[derive(Clone, Copy)]
struct Value {
    ty: IntType,
    read_only: Option<bool>,
    null: bool,
}
impl Value {
    fn require_value(self) -> R<Self> {
        if self.ty == IntType::Void {
            Err("void expression has no value".into())
        } else {
            Ok(self)
        }
    }
    fn rvalue(ty: IntType) -> Self {
        Self {
            ty,
            read_only: None,
            null: false,
        }
    }
    fn writable(self) -> R<Self> {
        match self.read_only {
            Some(false) => Ok(self),
            Some(true) => Err("const object is read-only".into()),
            None => Err("expression is not an assignable object".into()),
        }
    }
}
fn convert(expected: IntType, actual: Value, context: &str) -> R<()> {
    if expected == IntType::Void || actual.ty == IntType::Void {
        return if expected == actual.ty {
            Ok(())
        } else {
            Err(format!(
                "{context}: void expression has no compatible value"
            ))
        };
    }
    let valid = match (expected.pointee(), actual.ty.pointee()) {
        (Some(a), Some(b)) => {
            a == b && (expected.pointee_read_only() || !actual.ty.pointee_read_only())
        }
        (Some(_), None) => actual.null,
        (None, Some(_)) => false,
        (None, None) => true,
    };
    if valid {
        Ok(())
    } else {
        Err(format!(
            "{context}: incompatible types {:?} and {expected:?} (including const qualifiers)",
            actual.ty
        ))
    }
}
struct Checker<'a> {
    p: &'a Program,
    scopes: Vec<Rc<BTreeMap<String, Binding>>>,
    result: IntType,
    loops: usize,
    switches: usize,
}
impl Checker<'_> {
    fn array_sizes(group: &[Stmt]) -> BTreeMap<String, Binding> {
        let mut arrays = BTreeMap::new();
        for statement in group {
            if let Stmt::Decl(d) = statement {
                if d.name.contains('[') {
                    Self::declare_in(&mut arrays, d);
                }
            }
        }
        arrays
    }
    fn declare_array(&mut self, statement: &Stmt, arrays: &BTreeMap<String, Binding>) {
        // An array's complete type is visible in its own initializer; a later
        // comma declarator is not yet in scope.
        if let Stmt::Decl(first) = statement {
            if first.name.ends_with("[0]") {
                if let Some(binding) = arrays.get(root(&first.name)) {
                    Rc::make_mut(self.scopes.last_mut().unwrap())
                        .insert(root(&first.name).into(), *binding);
                }
            }
        }
    }
    fn declare_global(&mut self, d: &Declaration) {
        Self::declare_in(Rc::make_mut(&mut self.scopes[0]), d);
        Rc::make_mut(&mut self.scopes[0])
            .get_mut(root(&d.name))
            .unwrap()
            .static_storage = true;
    }
    fn declare(&mut self, d: &Declaration) {
        Self::declare_in(Rc::make_mut(self.scopes.last_mut().unwrap()), d);
    }
    fn declare_in(scope: &mut BTreeMap<String, Binding>, d: &Declaration) {
        let count = d
            .name
            .split('[')
            .nth(1)
            .and_then(|s| s.trim_end_matches(']').parse::<u32>().ok())
            .map_or(1, |n| n + 1);
        let bytes = d.ty.size() * count;
        let mut binding = Binding {
            ty: d.ty,
            read_only: d.read_only,
            array: d.name.contains('['),
            bytes,
            static_storage: d.static_storage,
        };
        if binding.array {
            if let Some(old) = scope.get(root(&d.name)) {
                binding.bytes = binding.bytes.max(old.bytes);
            }
        }
        scope.insert(root(&d.name).into(), binding);
    }
    fn constant_initializer(&self, e: &Expr) -> R<()> {
        fn valid(checker: &Checker<'_>, e: &Expr, address: bool) -> bool {
            match e {
                Expr::N(_) | Expr::Text(_) | Expr::SizeOf(_) => true,
                Expr::Cast(_, v) => valid(checker, v, address),
                Expr::Unary(op, v) => match op.as_str() {
                    "&" => valid(checker, v, true),
                    "*" if address => valid(checker, v, false),
                    "+" | "-" | "~" | "!" => valid(checker, v, false),
                    _ => false,
                },
                Expr::Bin(_, a, b) => valid(checker, a, false) && valid(checker, b, false),
                Expr::Conditional(test, yes, no) => [test, yes, no]
                    .into_iter()
                    .all(|branch| valid(checker, branch, false)),
                Expr::V(n) => checker
                    .binding(n)
                    .is_ok_and(|b| b.static_storage && (address || b.array)),
                Expr::Address(n) => checker.binding(n).is_ok_and(|b| b.static_storage),
                Expr::AddressIndex(n, i) => {
                    checker
                        .binding(n)
                        .is_ok_and(|b| b.static_storage && b.array)
                        && valid(checker, i, false)
                }
                Expr::Index(n, i) => {
                    address
                        && checker
                            .binding(n)
                            .is_ok_and(|b| b.static_storage && b.array)
                        && valid(checker, i, false)
                }
                _ => false,
            }
        }
        if valid(self, e, false) {
            Ok(())
        } else {
            Err("static initializer must be a constant expression or static-storage address".into())
        }
    }
    fn fold_sizeofs(&mut self, e: &mut Expr) -> R<()> {
        if let Expr::SizeOf(value) = e {
            // Preflight already checked every operand. sizeof never evaluates it.
            let size = match value.as_ref() {
                Expr::Text(text) => text.len() as u32 + 1,
                Expr::V(name) if self.binding(name).is_ok_and(|b| b.array) => {
                    self.binding(name).unwrap().bytes
                }
                _ => self.expr(value)?.ty.size(),
            };
            *e = Expr::N(size as i64);
            return Ok(());
        }
        match e {
            Expr::Cast(_, v)
            | Expr::Unary(_, v)
            | Expr::Change(v, _, _)
            | Expr::Index(_, v)
            | Expr::AddressIndex(_, v)
            | Expr::Set(_, v) => self.fold_sizeofs(v)?,
            Expr::Bin(_, a, b)
            | Expr::Store(a, b)
            | Expr::Modify(a, _, b)
            | Expr::SetIndex(_, a, b) => {
                self.fold_sizeofs(a)?;
                self.fold_sizeofs(b)?;
            }
            Expr::Conditional(test, yes, no) => {
                for branch in [test, yes, no] {
                    self.fold_sizeofs(branch)?;
                }
            }
            Expr::Call(_, args) => {
                for arg in args {
                    self.fold_sizeofs(arg)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    fn binding(&self, name: &str) -> R<Binding> {
        self.scopes
            .iter()
            .rev()
            .find_map(|s| s.get(root(name)))
            .copied()
            .ok_or_else(|| format!("undeclared variable {name}"))
    }
    fn variable(&self, name: &str) -> R<Value> {
        let b = self.binding(name)?;
        if b.array {
            Ok(Value::rvalue(if b.read_only {
                b.ty.const_pointer()
            } else {
                b.ty.pointer()
            }))
        } else {
            Ok(Value {
                ty: b.ty,
                read_only: Some(b.read_only),
                null: false,
            })
        }
    }
    fn integer(v: Value) -> R<()> {
        v.require_value()?;
        if v.ty.pointee().is_some() {
            Err("expected integer, got script pointer".into())
        } else {
            Ok(())
        }
    }
    fn place(&mut self, e: &Expr) -> R<Value> {
        let value = self.expr(e)?;
        if value.read_only.is_none() {
            Err("expression is not an assignable object".into())
        } else {
            Ok(value)
        }
    }
    fn address(&mut self, e: &Expr) -> R<Value> {
        let place = self.place(e)?;
        if place.ty.pointee().is_some() {
            return Err("pointers to pointers are not supported".into());
        }
        Ok(Value::rvalue(if place.read_only == Some(true) {
            place.ty.const_pointer()
        } else {
            place.ty.pointer()
        }))
    }
    fn expr(&mut self, e: &Expr) -> R<Value> {
        use IntType::{I32, U32};
        let scalar = |ty| Ok(Value::rvalue(ty));
        match e {
            Expr::N(n) => Ok(Value {
                ty: if *n > i32::MAX as i64 { U32 } else { I32 },
                read_only: None,
                null: *n == 0,
            }),
            Expr::Text(_) => scalar(IntType::PtrI8), // C literals permit char*, but their owned storage remains immutable.
            Expr::V(n) => self.variable(n),
            Expr::Cast(ty, v) => {
                let v = self.expr(v)?;
                if *ty != IntType::Void {
                    v.require_value()?;
                }
                Ok(Value {
                    ty: *ty,
                    read_only: None,
                    null: v.null,
                })
            }
            Expr::SizeOf(v) => {
                self.expr(v)?.require_value()?;
                scalar(U32)
            }
            Expr::Index(n, i) | Expr::SetIndex(n, i, _) | Expr::AddressIndex(n, i) => {
                Self::integer(self.expr(i)?)?;
                let pointer = self.variable(n)?.ty;
                let ty = pointer
                    .pointee()
                    .ok_or("index requires a pointer or array")?;
                let value = Value {
                    ty,
                    read_only: Some(pointer.pointee_read_only()),
                    null: false,
                };
                if let Expr::SetIndex(_, _, v) = e {
                    value.writable()?;
                    let actual = self.expr(v)?;
                    convert(ty, actual, "assignment")?;
                    scalar(ty)
                } else if matches!(e, Expr::AddressIndex(..)) {
                    scalar(pointer)
                } else {
                    Ok(value)
                }
            }
            Expr::Address(n) => self.address(&Expr::V(n.clone())),
            Expr::Unary(op, v) => {
                if op == "&" {
                    return self.address(v);
                }
                let v = self.expr(v)?.require_value()?;
                match op.as_str() {
                    "*" => Ok(Value {
                        ty: v.ty.pointee().ok_or("dereference requires a pointer")?,
                        read_only: Some(v.ty.pointee_read_only()),
                        null: false,
                    }),
                    "!" => scalar(I32),
                    _ => {
                        Self::integer(v)?;
                        scalar(v.ty.promote())
                    }
                }
            }
            Expr::Store(target, value) => {
                let target = self.place(target)?.writable()?;
                let value = self.expr(value)?;
                convert(target.ty, value, "assignment")?;
                scalar(target.ty)
            }
            Expr::Modify(target, op, rhs) => {
                let target = self.place(target)?.writable()?;
                let rhs = self.expr(rhs)?.require_value()?;
                let result = Self::binary_values(op, target.require_value()?, rhs)?;
                convert(target.ty, result, "compound assignment")?;
                scalar(target.ty)
            }
            Expr::Change(target, _, _) => scalar(self.place(target)?.writable()?.ty),
            Expr::Set(n, v) => self.expr(&Expr::Store(Box::new(Expr::V(n.clone())), v.clone())),
            Expr::Post(n, _) => scalar(self.variable(n)?.writable()?.ty),
            Expr::Bin(op, a, b) => self.binary(op, a, b),
            Expr::Conditional(test, yes, no) => {
                let condition = self.expr(test)?.require_value()?.ty;
                let yes = self.expr(yes)?.require_value()?.ty;
                let no = self.expr(no)?.require_value()?.ty;
                if [condition, yes, no]
                    .into_iter()
                    .any(|ty| ty.pointee().is_some())
                {
                    return Err("conditional expressions require integer operands".into());
                }
                scalar(yes.common(no))
            }
            Expr::Call(name, args) => {
                if self.binding(name).is_ok() {
                    return Err(format!("{name}: variable is not callable"));
                }
                let actual = args
                    .iter()
                    .map(|e| self.expr(e)?.require_value())
                    .collect::<R<Vec<_>>>()?;
                if let Some(f) = self.p.signatures.get(name) {
                    if f.parameters.len() != actual.len() {
                        return Err(format!("{name}: wrong argument count"));
                    }
                    for (i, (expected, actual)) in f.parameters.iter().zip(actual).enumerate() {
                        convert(*expected, actual, &format!("{name} argument {}", i + 1))?;
                    }
                    return scalar(f.result);
                }
                if let Some(signature) = crate::api::api_signature(name) {
                    if !(signature.min_args..=signature.parameters.len()).contains(&actual.len()) {
                        return Err(format!("{name}: wrong argument count"));
                    }
                    for (i, (expected, actual)) in
                        signature.parameters.iter().zip(actual).enumerate()
                    {
                        use crate::api::ApiArgument::*;
                        let valid = match expected {
                            Integer(_) => {
                                actual.ty.pointee().is_none() && actual.ty != IntType::Void
                            }
                            Text => matches!(actual.ty.pointee(), Some(IntType::I8 | IntType::U8)),
                            DfpMessageValue => {
                                actual.ty != IntType::Void
                                    && matches!(
                                        actual.ty.pointee(),
                                        None | Some(IntType::I8 | IntType::U8)
                                    )
                            }
                            ReadU32 => actual.ty.pointee() == Some(U32),
                            WriteU32 => {
                                actual.ty.pointee() == Some(U32) && !actual.ty.pointee_read_only()
                            }
                        };
                        if !valid {
                            return Err(format!(
                                "{name} argument {}: expected {expected:?}, got {:?}",
                                i + 1,
                                actual.ty
                            ));
                        }
                    }
                    scalar(signature.result)
                } else {
                    scalar(I32)
                }
            }
        }
    }
    fn binary(&mut self, op: &str, a: &Expr, b: &Expr) -> R<Value> {
        let a = self.expr(a)?.require_value()?;
        let b = self.expr(b)?.require_value()?;
        Self::binary_values(op, a, b)
    }
    fn binary_values(op: &str, a: Value, b: Value) -> R<Value> {
        use IntType::I32;
        let ty = if a.ty.pointee().is_some() || b.ty.pointee().is_some() {
            match (op, a.ty.pointee(), b.ty.pointee()) {
                ("+" | "-", Some(_), None) => a.ty,
                ("+", None, Some(_)) => b.ty,
                ("-", Some(x), Some(y)) if x == y => I32,
                ("==" | "!=", Some(x), Some(y)) if x == y => I32,
                ("==" | "!=", Some(_), None) if b.null => I32,
                ("==" | "!=", None, Some(_)) if a.null => I32,
                ("<" | ">" | "<=" | ">=", Some(x), Some(y)) if x == y => I32,
                ("&&" | "||", _, _) => I32,
                _ => return Err("invalid pointer operands".into()),
            }
        } else {
            match op {
                "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||" => I32,
                "<<" | ">>" => a.ty.promote(),
                _ => a.ty.common(b.ty),
            }
        };
        Ok(Value::rvalue(ty))
    }
    fn stmt(&mut self, s: &Stmt) -> R<()> {
        match s {
            Stmt::Block(body) => {
                self.scopes.push(Rc::new(BTreeMap::new()));
                for s in body {
                    self.stmt(s)?;
                }
                self.scopes.pop();
            }
            Stmt::Decls(body) => {
                let arrays = Self::array_sizes(body);
                for s in body {
                    self.declare_array(s, &arrays);
                    self.stmt(s)?;
                }
            }
            Stmt::Decl(d) => {
                self.declare(d);
                let actual = self.expr(&d.value)?;
                convert(d.ty, actual, &format!("initializer for {}", d.name))?;
            }
            Stmt::CompileCheck(values) => {
                for value in values {
                    self.expr(value)?;
                }
            }
            Stmt::Switch(condition, prefix, arms) => {
                Self::integer(self.expr(condition)?)?;
                self.scopes.push(Rc::new(BTreeMap::new()));
                self.switches += 1;
                for s in prefix {
                    self.stmt(s)?;
                }
                for arm in arms {
                    if let Some((_, label)) = &arm.label {
                        Self::integer(self.expr(label)?)?;
                    }
                    for s in &arm.body {
                        self.stmt(s)?;
                    }
                }
                self.switches -= 1;
                self.scopes.pop();
            }
            Stmt::Eval(e) => {
                self.expr(e)?;
            }
            Stmt::Return(Some(e)) => {
                let actual = self.expr(e)?;
                convert(self.result, actual, "return")?;
            }
            Stmt::Return(None) if self.result != IntType::Void => {
                return Err("non-void function requires a return value".into())
            }
            Stmt::Return(None) => {}
            Stmt::If(e, a, b) => {
                self.expr(e)?.require_value()?;
                self.stmt(a)?;
                if let Some(b) = b {
                    self.stmt(b)?;
                }
            }
            Stmt::While(e, b) | Stmt::Do(b, e) => {
                self.expr(e)?.require_value()?;
                self.loops += 1;
                self.stmt(b)?;
                self.loops -= 1;
            }
            Stmt::For(i, e, step, b) => {
                self.scopes.push(Rc::new(BTreeMap::new()));
                self.stmt(i)?;
                self.expr(e)?.require_value()?;
                self.expr(step)?;
                self.loops += 1;
                self.stmt(b)?;
                self.loops -= 1;
                self.scopes.pop();
            }
            Stmt::Break if self.loops == 0 && self.switches == 0 => {
                return Err("break outside loop or switch".into())
            }
            Stmt::Continue if self.loops == 0 => return Err("continue outside loop".into()),
            Stmt::Break | Stmt::Continue => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Bus {
        calls: usize,
        writes: Vec<i64>,
    }
    impl Host for Bus {
        fn call(&mut self, name: &str, args: &[i64]) -> R<i64> {
            self.calls += 1;
            if name == "PROBEX_RISCV_DMI_WriteReg" {
                self.writes.push(args[1]);
            }
            Ok(if name == "PROBEX_DMI_Read" { 0x1234 } else { 0 })
        }
    }
    #[test]
    fn const_qualifiers_are_checked_in_all_branches_and_conversions() {
        for source in [
            "const U32 g=1; int f(void) {if(0) g=3;return 0;}",
            "int f(void) {const U8 a[]={1,2};a[1]++;return 0;}",
            "int f(const U32 value) {value+=1;return value;}",
            "int f(void) {U32 a=1;const U32 *p=&a;*p=4;return 0;}",
            "int f(void) {U32 a=1;U32 *const p=&a;p=0;return 0;}",
            "int f(void) {const U32 a=1;U32 *p=&a;return 0;}",
            "int take(U32 *p) {return *p;} int f(void) {const U32 a=1;return take(&a);}",
            "U32 *f(const U32 *p) {return p;}",
            "int f(void) {const U32 a[2]={1,2};return PROBEX_RISCV_DMI_ReadRegMultiple(4,a,2);}",
            "int f(void) {U32 x=0;const U32 *p=&x;return PROBEX_RISCV_DMI_ReadReg(4,p);}",
        ] {
            assert!(
                Program::parse(source).is_err(),
                "accepted invalid const use: {source}"
            );
        }
    }
    #[test]
    fn const_pointer_and_const_object_are_independent() {
        let p = Program::parse(
            r#"
            const U32 constants[]={3,4};
            int sum(const U32 *p) {return p[0]+p[1];}
            int f(void) {
                U32 value=1; U32 *const fixed=&value;
                *fixed=8;
                const U32 *view=&value;view=constants;
                U32 const a=2,b=3;
                return value+sum(view)+a+b;
            }
        "#,
        )
        .unwrap();
        assert_eq!(p.run("f", &mut Bus::default()).unwrap(), 20);
    }
    #[test]
    fn casting_away_const_cannot_mutate_owned_storage_or_start_dmi_io() {
        for body in [
            "*p=7;return 0;",
            "return PROBEX_RISCV_DMI_ReadReg(4,p);",
            "return PROBEX_RISCV_DMI_ReadRegMultiple(4,p,2);",
        ] {
            let source = format!("const U32 a[2]={{1,2}};int f(void) {{U32 *p=(U32*)a;{body}}}");
            let p = Program::parse(&source).unwrap();
            let mut bus = Bus::default();
            let mut state = None;
            assert!(p
                .run_with_state("f", &[], &mut bus, &mut state)
                .unwrap_err()
                .contains("read-only"));
            assert_eq!(
                bus.calls, 0,
                "invalid buffer must be refused before hardware access"
            );
            assert_eq!(state.unwrap()["a[0]"], 1);
        }
        let p =
            Program::parse("int f(void) {const U32 a=4;U32 *p=(U32*)&a;(*p)++;return 0;}").unwrap();
        assert!(p
            .run("f", &mut Bus::default())
            .unwrap_err()
            .contains("read-only"));
    }
    #[test]
    fn dmi_can_read_const_input_buffers_and_write_mutable_output_buffers() {
        let p = Program::parse(
            r#"
            const U32 input[]={0x1111,0x2222};
            int send(const U32 *p) {return PROBEX_RISCV_DMI_WriteRegMultiple(4,p,2);}
            int f(void) {
                U32 output[2];
                if (PROBEX_RISCV_DMI_ReadRegMultiple(4,output,2)!=0) return -1;
                if (output[0]!=0x1234 || output[1]!=0x1234) return -2;
                return send(input);
            }
        "#,
        )
        .unwrap();
        let mut bus = Bus::default();
        assert_eq!(p.run("f", &mut bus).unwrap(), 0);
        assert_eq!(bus.writes, vec![0x1111, 0x2222]);
        assert_eq!(bus.calls, 4);
    }
    #[test]
    fn static_locals_keep_identity_across_helpers_host_calls_hooks_and_recursion() {
        let p=Program::parse(r#"
            U32 *saved=0;
            static U32 *counter(void) {static U32 n=5;return &n;}
            int other(void) {static U32 n=20;return ++n;}
            int recursive(int n) {static U32 visits=0;visits++;if(n) return recursive(n-1);return visits;}
            int first(void) {
                static U8 table[]={1,2};table[0]++;
                saved=counter();(*saved)++;
                PROBEX_GetTime();
                if (counter()!=saved || *counter()!=6) return -1;
                {static U32 n=99;if(++n!=100) return -2;}
                {U32 n=7;if(n!=7) return -3;}
                if (other()!=21 || table[0]!=2 || recursive(2)!=3) return -4;
                return 0;
            }
            int second(void) {
                static U32 zero;
                if (counter()!=saved || *saved!=6 || other()!=22+zero || recursive(0)!=4+zero) return -1;
                return ++zero;
            }
        "#).unwrap();
        let mut state = None;
        let mut bus = Bus::default();
        assert_eq!(
            p.run_with_state("first", &[], &mut bus, &mut state)
                .unwrap(),
            0
        );
        assert_eq!(
            p.run_with_state("second", &[], &mut bus, &mut state)
                .unwrap(),
            1
        );
        assert_eq!(
            p.run_with_state("second", &[], &mut bus, &mut state)
                .unwrap(),
            2
        );
    }
    #[test]
    fn static_initializers_run_once_before_dynamic_global_initializers() {
        let p = Program::parse(
            "int get(void) {static U32 n=7;return ++n;} int g=get();int f(void) {return g+get();}",
        )
        .unwrap();
        let mut state = None;
        let mut bus = Bus::default();
        assert_eq!(
            p.run_with_state("f", &[], &mut bus, &mut state).unwrap(),
            17
        );
        assert_eq!(
            p.run_with_state("f", &[], &mut bus, &mut state).unwrap(),
            18
        );
    }
    #[test]
    fn static_initializers_use_sizeof_without_evaluating_automatic_objects() {
        let p = Program::parse(
            r#"
            U32 table[]={1,2,3};
            int f(U8 arg) {
                U16 local[7];
                static U32 bytes=sizeof(local)+sizeof(arg)+sizeof(const U32 *);
                static U32 self[2]={sizeof(self),sizeof(PROBEX_GetTime())};
                static U32 *offset=table+1;
                return bytes+self[0]+self[1]+*offset;
            }
        "#,
        )
        .unwrap();
        let mut bus = Bus::default();
        assert_eq!(
            p.run_with_state("f", &[0], &mut bus, &mut None).unwrap(),
            33
        );
        assert_eq!(bus.calls, 0);
    }
    #[test]
    fn static_state_survives_a_failed_hook_without_reinitializing() {
        let p=Program::parse("int helper(void) {static U32 n=0;return ++n;} int fail(void) {helper();return 1/0;} int retry(void) {return helper();}").unwrap();
        let mut state = None;
        assert!(p
            .run_with_state("fail", &[], &mut Bus::default(), &mut state)
            .is_err());
        assert_eq!(
            p.run_with_state("retry", &[], &mut Bus::default(), &mut state)
                .unwrap(),
            2
        );
    }
    #[test]
    fn comma_declarators_start_their_scopes_in_order_despite_reserved_storage() {
        let p=Program::parse("U8 later=7;int f(void) {static U32 bytes=sizeof(later),later=3;return bytes+later;} int g(void) {U32 a=later,later=2;return a+later;}").unwrap();
        assert_eq!(p.run("f", &mut Bus::default()).unwrap(), 4);
        assert_eq!(p.run("g", &mut Bus::default()).unwrap(), 9);
        assert!(Program::parse(
            "int helper(void) {return 1;}int f(void) {U32 helper=7;return helper();}"
        )
        .is_err());
    }
    #[test]
    fn static_storage_does_not_leak_scope_and_rejects_dynamic_initializers() {
        for source in [
            "int f(void) {{static U32 n=1;}return n;}",
            "int f(U32 arg) {static U32 n=arg;return n;}",
            "int f(void) {U32 local=2;static U32 *p=&local;return 0;}",
            "U32 value=7;int f(void) {U32 value=2;static U32 *p=&value;return 0;}",
            "U32 a[2];int f(void) {U32 a[2];static U32 *p=a;return 0;}",
            "U32 value=7;U32 *p=&value;int f(void) {static U32 *q=&p[0];return 0;}",
            "static U32 value=PROBEX_GetTime();int f(void) {return value;}",
            "int f(void) {static U32 n=PROBEX_GetTime();return n;}",
            "int f(void) {static U32 n=1;static U32 n=2;return n;}",
        ] {
            assert!(Program::parse(source).is_err(), "{source}");
        }
        let p=Program::parse("U32 value=7;int f(void) {static U32 *p=&value;static const U32 a[]={1,2};return *p+a[1];}").unwrap();
        assert_eq!(p.run("f", &mut Bus::default()).unwrap(), 9);
    }
    #[test]
    fn public_api_and_helper_types_are_checked_even_in_unexecuted_code() {
        for source in [
            "int f(void) {U32 x=0;if(0)PROBEX_MEM_ReadU32(&x);return 0;}",
            "int f(void) {return PROBEX_SYS_Report(7);}",
            "int f(void) {U16 x=0;return PROBEX_RISCV_DMI_ReadReg(4,&x);}",
            "int f(void) {I32 x=0;return PROBEX_RISCV_DMI_ReadReg(4,&x);}",
            "int f(void) {char text[]=\"abc\";return PROBEX_RISCV_DMI_WriteRegMultiple(4,text,1);}",
            "int take(U32 *p) {return *p;} int f(void) {return take(7);}",
            "U32 *f(void) {return 7;}",
            "int f(void) {U32 x=0;return &x;}",
        ] {
            assert!(Program::parse(source).is_err(), "{source}");
        }
    }
    #[test]
    fn api_result_width_matches_the_signature_used_by_arithmetic() {
        struct Wide;
        impl Host for Wide {
            fn call(&mut self, _: &str, _: &[i64]) -> R<i64> {
                Ok(0xffffffff)
            }
        }
        let p=Program::parse("int f(void) {if(PROBEX_MEM_ReadU8(0)!=255)return -1;if(PROBEX_MEM_ReadU16(0)!=65535)return -2;return PROBEX_MEM_ReadU32(0)>1;}").unwrap();
        assert_eq!(p.run("f", &mut Wide).unwrap(), 1);
    }
}

#[cfg(test)]
mod declaration_tests {
    use super::*;
    use crate::Script;
    #[derive(Default)]
    struct NoIo {
        calls: Vec<(String, Vec<i64>)>,
    }
    impl Host for NoIo {
        fn call(&mut self, n: &str, args: &[i64]) -> R<i64> {
            self.calls.push((n.into(), args.into()));
            Ok(0x1234)
        }
    }
    #[test]
    fn prototypes_match_definitions_and_array_parameters_decay_to_qualified_pointers() {
        let p = Program::parse(
            r#"
            static void add(U32 *, U32);
            U32 sum(const U32[], U32);
            U32 sum(const U32 *values, U32 count);
            void add(U32 *const output, U32 value) {*output+=value;return;}
            U32 sum(const U32 values[3],U32 count) {
                U32 total=0;
                for(U32 i=0;i<count;i++) add(&total,values[i]);
                return total;
            }
            int f(void) {const U32 values[]={1,2,3};return sum(values,3);}
        "#,
        )
        .unwrap();
        let mut io = NoIo::default();
        assert_eq!(p.run("f", &mut io).unwrap(), 6);
        assert!(io.calls.is_empty());
    }
    #[test]
    fn mutual_recursion_and_declarations_after_definitions_share_one_signature() {
        let p=Program::parse("int odd(U32);int even(U32 n) {if(n)return odd(n-1);return 1;}int even(U32);int odd(U32 n) {if(n)return even(n-1);return 0;}int f(void) {return even(10)+odd(9);}").unwrap();
        assert_eq!(p.run("f", &mut NoIo::default()).unwrap(), 2);
    }
    #[test]
    fn a_declaration_is_not_an_empty_executable_callback() {
        let script = Script::parse("int SetupTarget(void);int other(U32);").unwrap();
        assert!(!script.has("SetupTarget"));
        for source in [
            "int missing(U32);int SetupTarget(void) {if(0)missing(1);return 0;}",
            "void missing(void);int SetupTarget(void) {missing();return 0;}",
            "int f(void) return 0;",
            "int f(U32) {return 0;}",
        ] {
            assert!(Script::parse(source).is_err(), "{source}");
        }
    }
    #[test]
    fn conflicting_or_invalid_declarations_fail_before_execution() {
        for source in [
            "int f(U32);U32 f(U32 n) {return n;}",
            "int f(U32);int f(U16 n) {return n;}",
            "int f(U32);int f(U32 n,U32 m) {return n+m;}",
            "int f(const U32*);int f(U32 *p) {return *p;}",
            "int f(void);void f(void) {}",
            "int f(void);U32 f=1;",
            "int f(void) {return 0;}int f(void) {return 1;}",
            "int f(void named);",
            "int f(void*);",
            "void *f(void);",
            "int f(U32 a[1025]);",
            "int f(U32 a[0]);",
            "int f(U32 int);",
        ] {
            assert!(Program::parse(source).is_err(), "{source}");
        }
    }
    #[test]
    fn public_api_prototypes_preserve_the_predefined_signature() {
        let s = Script::parse(
            r#"
            U8 PROBEX_MEM_ReadU8(U32);
            int PROBEX_RISCV_DMI_ReadReg(U32,U32*);
            int PROBEX_RISCV_DMI_WriteRegMultiple(U32,const U32[],U32);
            int PROBEX_SYS_Report(const char*);
            int SetupTarget(void) {return 0;}
        "#,
        )
        .unwrap();
        assert!(s.has("SetupTarget"));
        for source in [
            "U32 PROBEX_MEM_ReadU8(U32);",
            "U8 PROBEX_MEM_ReadU8(U8);",
            "int PROBEX_RISCV_DMI_ReadReg(U32,const U32*);",
            "int PROBEX_RISCV_DMI_WriteRegMultiple(U32,U32*,U32);",
            "int PROBEX_SYS_Report(char*);",
            "int PROBEX_MEM_ReadU32(U32 n) {return n;}",
            "int JLINK_SYS_Report(const char*);",
            "void AfterHalt(void);",
        ] {
            assert!(Script::parse(source).is_err(), "{source}");
        }
    }
    #[test]
    fn void_helpers_return_or_fall_through_and_explicit_casts_discard_values() {
        let p = Program::parse(
            r#"
            U32 counter=0;
            void tick(void) {counter++;}
            void early(U32 n) {if(n)return;counter+=100;return;}
            U32 value(void) {counter+=10;return 77;}
            void forward(void) {return (void)value();}
            int f(void) {
                for(tick();counter<4;tick()) {}
                early(1);forward();(void)early(1);
                return counter;
            }
        "#,
        )
        .unwrap();
        assert_eq!(p.run("f", &mut NoIo::default()).unwrap(), 14);
    }
    #[test]
    fn void_expressions_cannot_supply_values_in_any_context() {
        for body in [
            "U32 n=empty();return 0;",
            "U32 a[1]={empty()};return 0;",
            "return empty();",
            "if(empty())return 1;return 0;",
            "while(empty()){}return 0;",
            "do{}while(empty());return 0;",
            "for(;empty();){}return 0;",
            "return !empty();",
            "return empty()+1;",
            "return empty() && 1;",
            "return sizeof(empty());",
            "return (U32)empty();",
            "return PROBEX_MEM_ReadU32(empty());",
            "if(0)return;return 0;",
            "void variable;return 0;",
            "return sizeof(void);",
        ] {
            let source = format!("void empty(void) {{return;}}int f(void) {{{body}}}");
            assert!(Program::parse(&source).is_err(), "{source}");
        }
        assert!(Program::parse("void empty(void) {return 1;}").is_err());
    }
    #[test]
    fn declared_host_and_api_arguments_use_declared_widths() {
        let p = Program::parse(
            "U8 external(U8);int f(void) {PROBEX_MEM_WriteU8(0,0x123);return external(0x345);}",
        )
        .unwrap();
        let mut io = NoIo::default();
        assert_eq!(p.run("f", &mut io).unwrap(), 0x34);
        assert_eq!(
            io.calls,
            vec![
                ("PROBEX_MEM_WriteU8".into(), vec![0, 0x23]),
                ("external".into(), vec![0x45])
            ]
        );
    }
}
