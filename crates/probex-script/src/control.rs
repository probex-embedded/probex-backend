// SPDX-License-Identifier: BSD-3-Clause
//! Compile-time integer constants, lexical enum names and switch parsing.
use super::*;

impl Parser {
    pub(super) fn reserve_names(&mut self, name: &str, count: usize) -> R<()> {
        self.expanded_name_bytes = self
            .expanded_name_bytes
            .checked_add(
                (name.len() + 8)
                    .checked_mul(count)
                    .ok_or("declaration expansion is too large")?,
            )
            .ok_or("declaration expansion is too large")?;
        if self.expanded_name_bytes > 4 * 1024 * 1024 {
            return Err("expanded declaration names exceed 4 MiB".into());
        }
        Ok(())
    }
    pub(super) fn bounded_expression(expr: &Expr) -> R<()> {
        let mut pending = vec![(expr, 1)];
        while let Some((expr, depth)) = pending.pop() {
            if depth > 64 {
                return Err("expression tree nesting limit exceeded".into());
            }
            let mut push = |child| pending.push((child, depth + 1));
            match expr {
                Expr::Cast(_, v)
                | Expr::Unary(_, v)
                | Expr::SizeOf(v)
                | Expr::Set(_, v)
                | Expr::Change(v, _, _)
                | Expr::Index(_, v)
                | Expr::AddressIndex(_, v) => push(v.as_ref()),
                Expr::Bin(_, a, b)
                | Expr::Store(a, b)
                | Expr::Modify(a, _, b)
                | Expr::SetIndex(_, a, b) => {
                    push(a.as_ref());
                    push(b.as_ref());
                }
                Expr::Conditional(test, yes, no) => {
                    for branch in [test, yes, no] {
                        push(branch.as_ref());
                    }
                }
                Expr::Call(_, args) => {
                    for arg in args {
                        push(arg);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
    pub(super) fn binding(&self, name: &str) -> Option<ParsedBinding> {
        self.scopes
            .iter()
            .rev()
            .find_map(|s| s.names.get(name))
            .copied()
    }
    pub(super) fn bind_variable(&mut self, name: &str, ty: IntType, array: Option<u32>) -> R<()> {
        let scope = self.scopes.last_mut().unwrap();
        if scope.names.contains_key(name) {
            return Err(format!("duplicate declaration {name}"));
        }
        scope.names.insert(
            name.into(),
            ParsedBinding {
                ty,
                array,
                constant: None,
                function: false,
            },
        );
        Ok(())
    }
    pub(super) fn bind_function(&mut self, name: &str, ty: IntType) -> R<()> {
        let scope = self.scopes.last_mut().unwrap();
        if scope.names.get(name).is_some_and(|b| !b.function) {
            return Err(format!(
                "{name}: function conflicts with variable or enumerator"
            ));
        }
        scope.names.insert(
            name.into(),
            ParsedBinding {
                ty,
                array: None,
                constant: None,
                function: true,
            },
        );
        Ok(())
    }
    pub(super) fn block(&mut self, new_scope: bool) -> R<Stmt> {
        self.need("{")?;
        if new_scope {
            self.scopes.push(ParseScope::default());
        }
        let mut body = vec![];
        while !self.eat("}") {
            if self.peek().is_empty() {
                return Err("unterminated block".into());
            }
            body.push(self.stmt()?);
        }
        if new_scope {
            self.scopes.pop();
        }
        Ok(Stmt::Block(body))
    }
    pub(super) fn enum_ahead(&self) -> bool {
        let mut i = self.i;
        while self
            .t
            .get(i)
            .is_some_and(|t| matches!(t.as_str(), "const" | "static"))
        {
            i += 1;
        }
        self.t.get(i).is_some_and(|t| t == "enum")
            && (self.t.get(i + 1).is_some_and(|t| t == "{")
                || self.t.get(i + 2).is_some_and(|t| t == "{"))
    }
    pub(super) fn enum_declaration(&mut self) -> R<Stmt> {
        let mut read_only = false;
        let mut static_storage = false;
        while matches!(self.peek(), "const" | "static") {
            if self.eat("const") {
                read_only = true;
            } else {
                self.need("static")?;
                static_storage = true;
            }
        }
        self.need("enum")?;
        let tag = if self.peek() != "{" {
            let name = self.name()?;
            if self
                .scopes
                .last_mut()
                .unwrap()
                .tags
                .insert(name.clone(), IntType::I32)
                .is_some()
            {
                return Err(format!("duplicate enum tag {name}"));
            }
            Some(name)
        } else {
            None
        };
        self.need("{")?;
        if self.peek() == "}" {
            return Err("an enum needs at least one enumerator".into());
        }
        let mut checks = vec![];
        let mut next = Some(0i64);
        let mut underlying = IntType::I32;
        loop {
            let name = self.name()?;
            let (value, check) = if self.eat("=") {
                let expr = self.expr(0)?;
                let value = self.constant(&expr)?;
                if !(i32::MIN as i64..=u32::MAX as i64).contains(&value) {
                    return Err("enumerator value exceeds 32 bits".into());
                }
                (value, Some(expr))
            } else {
                (next.ok_or("enumerator increment exceeds 32 bits")?, None)
            };
            let scope = self.scopes.last_mut().unwrap();
            if scope.names.contains_key(&name) {
                return Err(format!("duplicate declaration {name}"));
            }
            scope.names.insert(
                name,
                ParsedBinding {
                    ty: if value > i32::MAX as i64 {
                        IntType::U32
                    } else {
                        IntType::I32
                    },
                    array: None,
                    constant: Some(value),
                    function: false,
                },
            );
            if value > i32::MAX as i64 {
                underlying = IntType::U32;
            }
            next = value.checked_add(1).filter(|v| *v <= u32::MAX as i64);
            if let Some(check) = check {
                checks.push(check);
            }
            if self.eat("}") {
                break;
            }
            self.need(",")?;
            if self.eat("}") {
                break;
            }
        }
        if let Some(tag) = tag {
            self.scopes.last_mut().unwrap().tags.insert(tag, underlying);
        }
        let mut group = vec![Stmt::CompileCheck(checks)];
        if !self.eat(";") {
            self.base_read_only = read_only;
            self.last_read_only = read_only;
            self.last_static = static_storage;
            let ty = self.declarator_type(underlying)?;
            let name = self.name()?;
            group.extend(self.declarations(name, ty)?);
        }
        Ok(Stmt::Decls(group))
    }
    pub(super) fn switch_statement(&mut self) -> R<Stmt> {
        self.need("(")?;
        let condition = self.expr(0)?;
        self.need(")")?;
        self.need("{")?;
        self.scopes.push(ParseScope::default());
        let mut prefix = vec![];
        let mut arms: Vec<SwitchArm> = vec![];
        let mut labels = std::collections::BTreeSet::new();
        let mut default = false;
        while !self.eat("}") {
            if self.peek().is_empty() {
                return Err("unterminated switch".into());
            }
            if self.eat("case") {
                let expr = self.expr(0)?;
                let value = self.constant(&expr)? as u32;
                self.need(":")?;
                if !labels.insert(value) {
                    return Err(format!("duplicate switch case {value:#x}"));
                }
                arms.push(SwitchArm {
                    label: Some((value, expr)),
                    body: vec![],
                });
            } else if self.eat("default") {
                self.need(":")?;
                if default {
                    return Err("duplicate switch default".into());
                }
                default = true;
                arms.push(SwitchArm {
                    label: None,
                    body: vec![],
                });
            } else {
                let statement = self.stmt()?;
                if let Some(arm) = arms.last_mut() {
                    arm.body.push(statement);
                } else {
                    prefix.push(statement);
                }
            }
        }
        self.scopes.pop();
        Ok(Stmt::Switch(condition, prefix, arms))
    }
    fn expression_type(&self, expr: &Expr) -> R<IntType> {
        use IntType::{I32, U32};
        Ok(match expr {
            Expr::N(n) => {
                if *n > i32::MAX as i64 {
                    U32
                } else {
                    I32
                }
            }
            Expr::Cast(ty, _) => *ty,
            Expr::V(n) => {
                let b = self
                    .binding(n)
                    .filter(|b| !b.function)
                    .ok_or_else(|| format!("unknown variable in sizeof: {n}"))?;
                if b.array.is_some() {
                    b.ty.pointer()
                } else {
                    b.ty
                }
            }
            Expr::Text(_) => IntType::PtrI8,
            Expr::Index(n, _) => {
                let b = self.binding(n).ok_or("unknown array in sizeof")?;
                if b.array.is_some() {
                    b.ty
                } else {
                    b.ty.pointee().ok_or("index requires a pointer or array")?
                }
            }
            Expr::Address(n) => self.expression_type(&Expr::V(n.clone()))?.pointer(),
            Expr::AddressIndex(n, _) => self.expression_type(&Expr::V(n.clone()))?,
            Expr::SizeOf(_) => U32,
            Expr::Call(n, _) => self
                .binding(n)
                .filter(|b| b.function)
                .map(|b| b.ty)
                .or_else(|| crate::api::api_signature(n).map(|s| s.result))
                .ok_or_else(|| {
                    format!("declare {n} before using its result type in a constant expression")
                })?,
            Expr::Set(n, _) | Expr::Post(n, _) => self.expression_type(&Expr::V(n.clone()))?,
            Expr::SetIndex(n, _, _) => {
                self.expression_type(&Expr::Index(n.clone(), Box::new(Expr::N(0))))?
            }
            Expr::Store(a, _) | Expr::Modify(a, _, _) | Expr::Change(a, _, _) => {
                self.expression_type(a)?
            }
            Expr::Unary(op, a) => match op.as_str() {
                "!" => I32,
                "&" => self.expression_type(a)?.pointer(),
                "*" => self
                    .expression_type(a)?
                    .pointee()
                    .ok_or("dereference requires a pointer")?,
                _ => self.expression_type(a)?.promote(),
            },
            Expr::Conditional(_, yes, no) => {
                self.expression_type(yes)?.common(self.expression_type(no)?)
            }
            Expr::Bin(op, a, b) => {
                let a = self.expression_type(a)?;
                let b = self.expression_type(b)?;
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
        })
    }
    fn sizeof(&self, expr: &Expr) -> R<u32> {
        if let Expr::V(name) = expr {
            if let Some(binding) = self.binding(name) {
                if let Some(length) = binding.array {
                    if length == 0 {
                        return Err("sizeof an incomplete array".into());
                    }
                    return Ok(length * binding.ty.size());
                }
            }
        }
        if let Expr::Text(text) = expr {
            return Ok(text.len() as u32 + 1);
        }
        let ty = self.expression_type(expr)?;
        if ty == IntType::Void {
            return Err("sizeof a void expression is not supported".into());
        }
        Ok(ty.size())
    }
    pub(super) fn constant(&self, expr: &Expr) -> R<i64> {
        fn fold(parser: &Parser, expr: &Expr) -> R<Expr> {
            Ok(match expr {
                Expr::N(n) => Expr::N(*n),
                Expr::Cast(ty, e) if *ty != IntType::Void && ty.pointee().is_none() => {
                    Expr::Cast(*ty, Box::new(fold(parser, e)?))
                }
                Expr::Unary(op, e) if matches!(op.as_str(), "+" | "-" | "~" | "!") => {
                    Expr::Unary(op.clone(), Box::new(fold(parser, e)?))
                }
                Expr::Bin(op, a, b) => Expr::Bin(
                    op.clone(),
                    Box::new(fold(parser, a)?),
                    Box::new(fold(parser, b)?),
                ),
                Expr::Conditional(test, yes, no) => Expr::Conditional(
                    Box::new(fold(parser, test)?),
                    Box::new(fold(parser, yes)?),
                    Box::new(fold(parser, no)?),
                ),
                Expr::SizeOf(e) => {
                    Expr::Cast(IntType::U32, Box::new(Expr::N(parser.sizeof(e)? as i64)))
                }
                _ => return Err("expected an integer constant expression".into()),
            })
        }
        struct NoHost;
        impl Host for NoHost {
            fn call(&mut self, _: &str, _: &[i64]) -> R<i64> {
                Err("host calls are forbidden in constant expressions".into())
            }
        }
        let expr = fold(self, expr)?;
        let mut host = NoHost;
        let program = Program::default();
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
            next_local: 0x10000000,
            reserved: Default::default(),
        };
        runtime.expr(&expr)
    }
}

impl<H: Host + ?Sized> Runtime<'_, H> {
    pub(super) fn declare_local(&mut self, d: &Declaration, reserve: bool) -> R<()> {
        let frame = self.frames.len() - 1;
        let scope = self.frames[frame].len() - 1;
        let key = (frame, scope, d.name.clone());
        if self.frames[frame][scope].contains_key(&d.name) {
            if !reserve && self.reserved.remove(&key) {
                return Ok(());
            }
            return Err(format!("duplicate local {}", d.name));
        }
        self.frames[frame][scope].insert(d.name.clone(), 0);
        self.types[frame][scope].insert(d.name.clone(), d.ty);
        self.allocate_local(&d.name, d.ty, d.read_only)?;
        if reserve {
            self.reserved.insert(key);
        }
        Ok(())
    }
    pub(super) fn reserve_switch(&mut self, s: &Stmt) -> R<()> {
        self.tick()?;
        match s {
            Stmt::Decl(d) => self.declare_local(d, true)?,
            Stmt::Decls(body) => {
                for s in body {
                    self.reserve_switch(s)?;
                }
            }
            Stmt::If(_, a, b) => {
                self.reserve_switch(a)?;
                if let Some(b) = b {
                    self.reserve_switch(b)?;
                }
            }
            Stmt::While(_, body) | Stmt::Do(body, _) => self.reserve_switch(body)?,
            _ => {} // Blocks, for loops and nested switches own another scope.
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Script;
    #[derive(Default)]
    struct NoHardware {
        calls: usize,
    }
    impl Host for NoHardware {
        fn call(&mut self, _: &str, _: &[i64]) -> R<i64> {
            self.calls += 1;
            Err("unexpected hardware access".into())
        }
    }
    #[test]
    fn enums_define_constants_tags_variables_and_constant_array_bounds() {
        let p = Program::parse(
            r#"
            enum Mode {Off, Ready=3, Active, Last=Active+2,};
            enum Mode mode=Ready;
            enum {Count=(1<<2), Bytes=sizeof(U16)*Count};
            U8 global[Bytes];
            int sum(const U32 a[Count-1]) {return a[0]+a[1]+a[2];}
            int f(void) {
                enum Local {Neg=-3, Next, Size=sizeof(global)} local=Next;
                const enum Mode copy=mode;
                U32 a[Count-1]={1,2,3};
                enum {LocalBytes=sizeof(a)};
                if(sizeof(enum Local)!=4 || sizeof(copy)!=4 || Size!=Bytes) return -1;
                return sum(a)+local+Last+LocalBytes;
            }
        "#,
        )
        .unwrap();
        let mut host = NoHardware::default();
        assert_eq!(p.run("f", &mut host).unwrap(), 22);
        assert_eq!(host.calls, 0);
    }
    #[test]
    fn enumerators_and_tags_follow_lexical_scope_and_separate_namespaces() {
        let p = Program::parse(
            r#"
            enum Mode {Limit=3};
            U32 Mode=9;
            int argument(U32 Limit) {return Limit;}
            int f(void) {
                U32 total=0;
                {enum Mode {Limit=7};enum Mode m=Limit;total+=m;}
                for(U32 Limit=0;Limit<2;Limit++) total+=Limit;
                enum Mode m=Limit;
                return total+m+argument(4)+Mode;
            }
        "#,
        )
        .unwrap();
        assert_eq!(p.run("f", &mut NoHardware::default()).unwrap(), 24);
        for source in [
            "enum {A=1,A=2};",
            "enum {A=1};U32 A=3;",
            "enum {A=1};int A(void) {return 1;}",
            "enum Mode {A};enum Mode {B};",
            "int f(U32 A) {enum {A=1};return A;}",
            "int f(void) {{enum Local {A};}enum Local value;return 0;}",
            "int f(void) {{enum {A=1};}return A;}",
            "enum {PROBEX_GetTime=1};int f(void) {return PROBEX_GetTime();}",
        ] {
            assert!(Program::parse(source).is_err(), "{source}");
        }
    }
    #[test]
    fn enum_values_and_bounds_have_checked_integer_constant_semantics() {
        let p = Program::parse(
            "enum {N=0x3u};U32 a[N*2-1];int f(void) {U16 b[sizeof(a)/4];return sizeof(b)+N;}",
        )
        .unwrap();
        assert_eq!(p.run("f", &mut NoHardware::default()).unwrap(), 13);
        for source in [
            "enum Empty {};",
            "enum {A=PROBEX_GetTime()};",
            "enum {A=1/0};",
            "enum {A=0xffffffff,B};",
            "U32 n=2;enum {A=n};",
            "enum {N=1025};U8 a[N];",
            "enum {N=-1};U8 a[N];",
            "enum {N=1};int f(void) {N=2;return 0;}",
            "enum {N=1};int f(void) {return &N;}",
        ] {
            assert!(Program::parse(source).is_err(), "{source}");
        }
    }
    #[test]
    fn riscv_high_bit_flags_and_unsigned_enum_storage_keep_all_32_bits() {
        let p=Program::parse("enum Flags {Low=0x7fffffff,High,All=0xffffffff,Zero=0};enum Flags value=All;int f(void) {if(High!=0x80000000 || High<0)return -1;if(sizeof(enum Flags)!=4)return -2;switch(value) {case All:return 7;default:return -3;}return -4;}").unwrap();
        assert_eq!(p.run("f", &mut NoHardware::default()).unwrap(), 7);
    }
    #[test]
    fn switch_evaluates_once_matches_before_default_and_falls_through() {
        let p = Program::parse(
            r#"
            U32 counter=0;
            int f(void) {
                U32 value=0;
                switch(counter++) {
                    case 0:value+=1;
                    case 1:value+=2;break;
                    default:value=10;
                    case 2:value+=4;
                }
                return value*10+counter;
            }
        "#,
        )
        .unwrap();
        let mut state = None;
        let mut host = NoHardware::default();
        for expected in [31, 22, 43, 144] {
            assert_eq!(
                p.run_with_state("f", &[], &mut host, &mut state).unwrap(),
                expected
            );
        }
        assert_eq!(host.calls, 0);
        let p = Program::parse("int f(void) {switch(7) {}switch(7) {case 1:return -1;}return 4;}")
            .unwrap();
        assert_eq!(p.run("f", &mut host).unwrap(), 4);
    }
    #[test]
    fn nested_switch_and_loop_break_continue_and_return_choose_the_right_owner() {
        let p = Program::parse(
            r#"
            int f(void) {
                U32 total=0;
                for(U32 i=0;i<4;i++) {
                    switch(i) {
                        case 0:continue;
                        case 1:
                            for(U32 j=0;j<3;j++) {if(j==1)break;total+=10;}
                            break;
                        case 2:
                            switch(9) {default:total+=20;break;}
                            total+=2;break;
                        default:total+=3;
                    }
                }
                return total;
            }
        "#,
        )
        .unwrap();
        assert_eq!(p.run("f", &mut NoHardware::default()).unwrap(), 35);
    }
    #[test]
    fn switch_reserves_skipped_objects_without_running_their_initializers() {
        let p = Program::parse(
            r#"
            int f(void) {
                switch(2) {
                    U32 value=PROBEX_MEM_ReadU32(0);
                    case 1:U32 array[2]={PROBEX_MEM_ReadU32(0),PROBEX_MEM_ReadU32(4)};
                    case 2:value=5;array[0]=7;return value+array[0]+sizeof(array);
                }
                return -1;
            }
        "#,
        )
        .unwrap();
        let mut host = NoHardware::default();
        assert_eq!(p.run("f", &mut host).unwrap(), 20);
        assert_eq!(host.calls, 0);
        let p=Program::parse("int calls=0;int one(void) {U32 local=9;calls++;return 1;}int f(void) {switch(0) {case 0:U32 a[2]={one(),one()};case 1:return a[0]+a[1]+calls;}return -1;}").unwrap();
        assert_eq!(p.run("f", &mut host).unwrap(), 4);
    }
    #[test]
    fn switch_storage_and_static_initializers_keep_their_lifetimes() {
        let p=Program::parse("enum {Base=3};U32 *saved=0;int capture(void) {switch(1) {U32 value;case 1:value=7;saved=&value;break;}return 0;}int access(void) {switch(1) {U32 value;case 1:value=9;return *saved;}return 0;}int count(void) {switch(1) {case 1:static U32 n=Base;return ++n;}return 0;}").unwrap();
        let mut host = NoHardware::default();
        let mut state = None;
        assert_eq!(
            p.run_with_state("capture", &[], &mut host, &mut state)
                .unwrap(),
            0
        );
        assert!(p
            .run_with_state("access", &[], &mut host, &mut state)
            .unwrap_err()
            .contains("expired"));
        assert_eq!(
            p.run_with_state("count", &[], &mut host, &mut state)
                .unwrap(),
            4
        );
        assert_eq!(
            p.run_with_state("count", &[], &mut host, &mut state)
                .unwrap(),
            5
        );
    }
    #[test]
    fn all_constant_operands_remain_subject_to_type_symbol_and_api_preflight() {
        for source in [
            "enum {N=sizeof(PROBEX_MEM_ReadU32(\"bad\"))};",
            "U32 a[sizeof(PROBEX_MEM_ReadU32(\"bad\"))];",
            "int f(void) {enum {N=sizeof(PROBEX_MEM_ReadU32(\"bad\"))};return N;}",
            "int f(void) {U8 a[sizeof(PROBEX_MEM_ReadU32(\"bad\"))];return 0;}",
            "int f(U32 a[sizeof(PROBEX_MEM_ReadU32(\"bad\"))]);",
            "int f(void) {switch(1) {case sizeof(PROBEX_MEM_ReadU32(\"bad\")):return 0;}return 0;}",
            "int unknown(void);enum {N=sizeof(unknown())};",
            "int unknown(void);int f(U32 a[sizeof(unknown())]);",
            "int f(void) {const U32 a=1;enum {N=sizeof(a=2)};return N;}",
        ] {
            assert!(Script::parse(source).is_err(), "{source}");
        }
        let p=Program::parse("U32 hardware(void) {return PROBEX_MEM_ReadU32(0);}enum {N=sizeof(hardware())};int f(void) {switch(4) {case sizeof(hardware()):return N;}return -1;}").unwrap();
        let mut host = NoHardware::default();
        assert_eq!(p.run("f", &mut host).unwrap(), 4);
        assert_eq!(host.calls, 0);
    }
    #[test]
    fn invalid_switch_labels_types_and_control_flow_fail_preflight() {
        for source in [
            "int f(void) {switch(1) {case 1:return 0;case 1:return 1;}return 0;}",
            "enum {N=1};int f(void) {switch(1) {case N:return 0;case 1:return 1;}return 0;}",
            "int f(void) {switch(-1) {case -1:return 0;case 0xffffffff:return 1;}return 0;}",
            "int f(void) {switch(1) {default:return 0;default:return 1;}return 0;}",
            "int f(void) {U32 n=1;switch(n) {case n:return 0;}return 0;}",
            "int f(void) {switch(1) {case PROBEX_GetTime():return 0;}return 0;}",
            "int f(void) {U32 n=0;switch(&n) {case 1:return 0;}return 0;}",
            "void empty(void) {}int f(void) {switch(empty()) {}return 0;}",
            "int f(void) {switch(1) {case 1:continue;}return 0;}",
            "int f(void) {if(0)break;return 0;}",
            "int f(void) {case 1:return 0;}",
        ] {
            assert!(Program::parse(source).is_err(), "{source}");
        }
        let p = Program::parse(
            "int f(void) {I8 n=-1;switch(n) {case 0xffffffff:return 7;default:return 0;}return 0;}",
        )
        .unwrap();
        assert_eq!(p.run("f", &mut NoHardware::default()).unwrap(), 7);
    }
    #[test]
    fn large_label_scans_are_charged_to_the_instruction_budget() {
        let labels = (0..1000).map(|n| format!("case {n}:;")).collect::<String>();
        let p = Program::parse(&format!(
            "int f(void) {{while(1) {{switch(2000) {{{labels}}}}}return 0;}}"
        ))
        .unwrap();
        assert!(p
            .run("f", &mut NoHardware::default())
            .unwrap_err()
            .contains("budget"));
    }
    #[test]
    fn long_flat_constant_trees_fail_before_recursive_passes_or_drop_can_overflow() {
        for prefix in ["enum {N=", "U32 array["] {
            let suffix = if prefix.starts_with("enum") {
                "};"
            } else {
                "];"
            };
            let source = format!("{prefix}0{}{suffix}", "+1".repeat(50000));
            assert!(Program::parse(&source).unwrap_err().contains("nesting"));
        }
    }
}
