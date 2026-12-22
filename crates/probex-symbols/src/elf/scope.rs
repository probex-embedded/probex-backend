// SPDX-License-Identifier: BSD-3-Clause
//! Resolve simple scalar locations at the current RISC-V PC without executing
//! arbitrary DWARF expressions or following pointers on the target.
use super::paths::{Path as WatchPath, Projection, Types};
use super::*;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FrameValue {
    Register(u16, Scalar),
    Constant(u64, Scalar),
    Stack(Location),
    Aggregate(&'static str),
    Unavailable(&'static str),
}

#[derive(Debug, PartialEq)]
pub struct FrameVariable {
    pub name: String,
    pub parameter: bool,
    pub value: FrameValue,
    /// For each explicit dereference, add this field offset to the preceding
    /// pointer and check the complete aligned transfer before reading.
    pub indirect: Vec<Location>,
}

struct Frame {
    pc: u64,
    sp: u64,
    fp: Option<u64>,
    cfa: Option<u64>,
    base: Option<u64>,
    width: u64,
}

fn at_pc<'a>(
    dwarf: &dw::Dwarf<Reader<'a>>,
    unit: &dw::Unit<Reader<'a>>,
    attr: AttributeValue<Reader<'a>>,
    pc: u64,
) -> Result<Option<dw::Expression<Reader<'a>>>, SymbolError> {
    if let AttributeValue::Exprloc(expr) = attr {
        return Ok(Some(expr));
    }
    if let Some(mut list) = dwarf.attr_locations(unit, attr)? {
        while let Some(item) = list.next()? {
            if (item.range.begin..item.range.end).contains(&pc) {
                return Ok(Some(item.data));
            }
        }
    }
    Ok(None)
}

fn covers(
    dwarf: &dw::Dwarf<Reader<'_>>,
    unit: &dw::Unit<Reader<'_>>,
    entry: &Entry<'_, '_, '_>,
    pc: u64,
) -> Result<bool, SymbolError> {
    let mut ranges = dwarf.die_ranges(unit, entry)?;
    while let Some(range) = ranges.next()? {
        if (range.begin..range.end).contains(&pc) {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Frame {
    fn address(&self, op: Operation<Reader<'_>>) -> Option<u64> {
        match op {
            Operation::CallFrameCFA => self.cfa,
            Operation::FrameOffset { offset } => self.base?.checked_add_signed(offset),
            Operation::RegisterOffset {
                register, offset, ..
            } => match register.0 {
                2 => self.sp.checked_add_signed(offset),
                8 => self.fp?.checked_add_signed(offset),
                _ => None,
            },
            _ => None,
        }
    }

    fn frame_base(&self, expr: dw::Expression<Reader<'_>>, encoding: dw::Encoding) -> Option<u64> {
        let mut ops = expr.operations(encoding);
        let op = ops.next().ok()??;
        if ops.next().ok()?.is_some() {
            return None;
        }
        match op {
            Operation::Register { register } => match register.0 {
                2 => Some(self.sp),
                8 => self.fp,
                _ => None,
            },
            _ => self.address(op),
        }
    }

    fn location(
        &self,
        expr: dw::Expression<Reader<'_>>,
        encoding: dw::Encoding,
        mut field: Location,
        parameter: bool,
    ) -> Result<FrameValue, SymbolError> {
        use FrameValue::*;
        let scalar = field.scalar;
        let mut ops = expr.operations(encoding);
        let Some(op) = ops.next()? else {
            return Ok(Unavailable("optimized_out"));
        };
        let value = match ops.next()? {
            None => false,
            Some(Operation::StackValue) if ops.next()?.is_none() => true,
            _ => return Ok(Unavailable("unsupported_expression")),
        };
        Ok(match op {
            Operation::Register { register }
                if !value && register.0 < 32 && scalar.size() <= self.width =>
            {
                Register(register.0, scalar)
            }
            Operation::UnsignedConstant { value: n } if value => Constant(n, scalar),
            Operation::SignedConstant { value: n } if value => Constant(n as u64, scalar),
            Operation::FrameOffset { .. }
            | Operation::RegisterOffset { .. }
            | Operation::CallFrameCFA => {
                let Some(addr) = self.address(op) else {
                    return Ok(Unavailable("missing_frame_base"));
                };
                if value {
                    return Ok(Constant(addr, scalar));
                }
                let Some(cfa) = self.cfa else {
                    return Ok(Unavailable("missing_cfa"));
                };
                // Only the current stack frame and bounded incoming stack arguments.
                let limit = cfa.saturating_add(if parameter { 256 } else { 0 });
                if addr < self.sp || addr >= limit {
                    return Ok(Unavailable("outside_frame"));
                }
                let Some(addr) = addr.checked_add(field.address) else {
                    return Ok(Unavailable("outside_frame"));
                };
                field.address = addr;
                let loc = field;
                if addr
                    .checked_add(scalar.size())
                    .is_none_or(|end| end > limit)
                    || addr > u32::MAX as u64
                    || loc.words().0 < self.sp
                    || loc.words().1 > limit
                {
                    Unavailable("outside_frame")
                } else {
                    Stack(loc)
                }
            }
            _ => Unavailable("unsupported_expression"),
        })
    }
}

impl ElfImage {
    /// Innermost live RISC-V scope. Supply the CFA from unwind_riscv_with_cfa
    /// for this same stop. Missing locations must never fall back to ABI guesses.
    pub fn riscv_frame_variables(
        &self,
        pc: u64,
        sp: u64,
        fp: u64,
        cfa: Option<u64>,
    ) -> Result<Vec<FrameVariable>, SymbolError> {
        let context = RiscvFrame {
            pc,
            sp,
            fp: Some(fp),
            cfa,
            caller: false,
            saved: Vec::new(),
        };
        self.riscv_scopes(&[(&context, &ScopeSelection::default())])?
            .pop()
            .unwrap()
    }

    /// Share the loaded DWARF sections across all requested physical frames.
    pub fn riscv_scopes(
        &self,
        requests: &[(&RiscvFrame, &ScopeSelection<'_>)],
    ) -> Result<Vec<Result<Vec<FrameVariable>, SymbolError>>, SymbolError> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let elf = self.object()?;
        if self.is_arm() {
            return Err(SymbolError::UnsupportedFormat("expected RISC-V ELF".into()));
        }
        let sections = dw::DwarfSections::load(|id| {
            elf.section_by_name(id.name())
                .map_or(Ok(Cow::Borrowed(&[][..])), |section| {
                    section.uncompressed_data()
                })
        })?;
        let dwarf = sections.borrow(|s| Reader::new(s, LittleEndian));
        let mut pending: Vec<_> = requests.iter().map(|_| None).collect();
        let mut units = dwarf.units();
        // Decode a compilation unit once even if several callers belong to it.
        while pending.iter().any(Option::is_none) {
            let Some(header) = units.next()? else {
                break;
            };
            let unit = dwarf.unit(header)?;
            for (slot, (context, selection)) in pending.iter_mut().zip(requests) {
                if slot.is_some() {
                    continue;
                }
                *slot = scope_in_unit(
                    &dwarf,
                    &unit,
                    context,
                    selection,
                    if elf.is_64() { 8 } else { 4 },
                )
                .transpose();
            }
        }
        Ok(pending
            .into_iter()
            .map(|slot| slot.unwrap_or_else(|| Ok(Vec::new())))
            .collect())
    }
}

fn scope_in_unit<'a>(
    dwarf: &dw::Dwarf<Reader<'a>>,
    unit: &dw::Unit<Reader<'a>>,
    context: &RiscvFrame,
    selection: &ScopeSelection<'_>,
    width: u64,
) -> Result<Option<Vec<FrameVariable>>, SymbolError> {
    let pc = context.pc;
    let mut frame = Frame {
        pc,
        sp: context.sp,
        fp: context.fp,
        cfa: context.cfa,
        base: None,
        width,
    };
    let mut entries = unit.entries();
    let mut depth = 0;
    let mut function = None;
    let mut skip = None;
    let mut vars = Declarations::new();
    while let Some((delta, entry)) = entries.next_dfs()? {
        depth += delta;
        if function.is_some_and(|d| depth <= d) {
            break;
        }
        if skip.is_some_and(|d| depth > d) {
            continue;
        }
        skip = None;
        let tag = entry.tag();
        if tag == dw::DW_TAG_compile_unit
            && (entry.attr_value(dw::DW_AT_ranges)?.is_some()
                || entry.attr_value(dw::DW_AT_high_pc)?.is_some())
            && !covers(dwarf, unit, entry, pc)?
        {
            break;
        }
        if tag == dw::DW_TAG_subprogram {
            if function.is_some() || !covers(dwarf, unit, entry, pc)? {
                skip = Some(depth);
                continue;
            }
            function = Some(depth);
            if let Some(attr) = entry.attr_value(dw::DW_AT_frame_base)? {
                frame.base = at_pc(dwarf, unit, attr, pc)?
                    .and_then(|expr| frame.frame_base(expr, unit.encoding()));
            }
            continue;
        }
        if function.is_none() {
            continue;
        }
        if matches!(
            tag,
            dw::DW_TAG_lexical_block | dw::DW_TAG_inlined_subroutine
        ) {
            if (tag == dw::DW_TAG_inlined_subroutine
                || entry.attr_value(dw::DW_AT_ranges)?.is_some()
                || entry.attr_value(dw::DW_AT_low_pc)?.is_some())
                && !covers(dwarf, unit, entry, pc)?
            {
                skip = Some(depth);
            } else if tag == dw::DW_TAG_inlined_subroutine {
                function = Some(depth);
                vars.clear();
            }
            continue;
        }
        let parameter = tag == dw::DW_TAG_formal_parameter;
        if !parameter && tag != dw::DW_TAG_variable {
            continue;
        }
        let origin = match entry.attr_value(dw::DW_AT_abstract_origin)? {
            Some(AttributeValue::UnitRef(offset)) => Some(unit.entry(offset)?),
            _ => None,
        };
        let decl = origin.as_ref().unwrap_or(entry);
        let Some(name) = die_name(dwarf, unit, decl) else {
            continue;
        };
        // Siblings in the outer scope can follow the nested block in
        // DIE order. Never replace a shadowing declaration with one
        // at a shallower depth, even if the inner one was optimized out.
        if vars.get(&name).is_some_and(|d| d.depth > depth) {
            continue;
        }
        vars.insert(
            name,
            Declaration {
                depth,
                parameter,
                entry: entry.offset(),
                decl: decl.offset(),
            },
        );
    }

    if function.is_none() {
        return Ok(None);
    }
    Scope {
        dwarf,
        unit,
        frame: &frame,
        context,
    }
    .select(&vars, selection)
    .map(Some)
}

/// Omitted groups list roots. Explicit paths can select individual members,
/// array indices or the immediate children of a struct (`.*`) or array (`[*]`).
#[derive(Default, Debug)]
pub struct ScopeSelection<'a> {
    pub parameters: Option<Vec<&'a str>>,
    pub locals: Option<Vec<&'a str>>,
}

impl ScopeSelection<'_> {
    pub fn valid(&self) -> bool {
        [&self.parameters, &self.locals]
            .into_iter()
            .flatten()
            .flatten()
            .all(|path| WatchPath::parse(path).is_some())
    }
}

struct Scope<'a, 'u> {
    dwarf: &'u dw::Dwarf<Reader<'a>>,
    unit: &'u dw::Unit<Reader<'a>>,
    frame: &'u Frame,
    context: &'u RiscvFrame,
}

impl Scope<'_, '_> {
    fn select(
        &self,
        vars: &Declarations,
        selection: &ScopeSelection<'_>,
    ) -> Result<Vec<FrameVariable>, SymbolError> {
        let mut out = Vec::new();
        for (parameter, filter) in [(true, &selection.parameters), (false, &selection.locals)] {
            // Preserve request / numeric index order until after truncation.
            let mut group = Vec::<FrameVariable>::new();
            let unavailable = |path: &str, code| FrameVariable {
                name: path.to_owned(),
                parameter,
                value: FrameValue::Unavailable(code),
                indirect: vec![],
            };
            let types = Types {
                unit: self.unit,
                dwarf: self.dwarf,
            };
            let paths: Vec<_> = match filter {
                Some(paths) => paths.clone(),
                None => vars
                    .iter()
                    .filter(|(_, d)| d.parameter == parameter)
                    .take(17)
                    .map(|(n, _)| n.as_str())
                    .collect(),
            };
            for path in paths {
                if group.len() > 16 {
                    break;
                }
                let Some(parsed) = WatchPath::parse(path) else {
                    continue;
                };
                let Some(d) = vars.get(parsed.name).filter(|d| d.parameter == parameter) else {
                    group.push(unavailable(path, "not_in_scope"));
                    continue;
                };
                let entry = self.unit.entry(d.entry)?;
                let decl = self.unit.entry(d.decl)?;
                let Some(paths) = types.expand(&decl, &parsed) else {
                    group.push(unavailable(path, "invalid_expansion"));
                    continue;
                };
                for name in paths {
                    if group.len() > 16 {
                        break;
                    }
                    if group.iter().any(|v| v.name == name) {
                        continue;
                    }
                    let Some(plan) = WatchPath::parse(&name).and_then(|p| types.project(&decl, &p))
                    else {
                        group.push(unavailable(
                            &name,
                            if name == parsed.name {
                                "unsupported_type"
                            } else {
                                "invalid_path"
                            },
                        ));
                        continue;
                    };
                    let (value, indirect) = match plan {
                        Projection::Aggregate(kind) => (FrameValue::Aggregate(kind), vec![]),
                        Projection::Scalar {
                            root,
                            indirect,
                            direct,
                        } => (
                            self.resolve(&entry, parameter, root, direct)
                                .unwrap_or(FrameValue::Unavailable("invalid_location")),
                            indirect,
                        ),
                    };
                    group.push(FrameVariable {
                        name,
                        parameter,
                        value,
                        indirect,
                    });
                }
            }
            out.extend(group);
        }
        Ok(out)
    }

    fn resolve(
        &self,
        entry: &Entry<'_, '_, '_>,
        parameter: bool,
        field: Location,
        direct: bool,
    ) -> Result<FrameValue, SymbolError> {
        use FrameValue::*;
        let unit = self.unit;
        let scalar = field.scalar;
        if let Some(attr) = entry.attr_value(dw::DW_AT_location)? {
            let Some(expr) = at_pc(self.dwarf, unit, attr, self.frame.pc)? else {
                return Ok(Unavailable("not_live_at_pc"));
            };
            let value = self
                .frame
                .location(expr, unit.encoding(), field, parameter)?;
            return Ok(match value {
                Register(..) | Constant(..) if !direct => Unavailable("unsupported_expression"),
                Register(n, _) if self.context.caller => self.context.recover(n, scalar),
                other => other,
            });
        }
        if direct {
            if let Some(attr) = entry.attr(dw::DW_AT_const_value)? {
                if let Some(n) = attr
                    .udata_value()
                    .or_else(|| attr.sdata_value().map(|n| n as u64))
                {
                    return Ok(Constant(n, scalar));
                }
            }
        }
        Ok(Unavailable("optimized_out"))
    }
}

impl RiscvFrame {
    fn recover(&self, n: u16, scalar: Scalar) -> FrameValue {
        // Only register values proven by this frame's unwind may be used.
        match n {
            0 => FrameValue::Constant(0, scalar),
            2 => FrameValue::Constant(self.sp, scalar),
            8 if self.fp.is_some() => FrameValue::Constant(self.fp.unwrap(), scalar),
            _ => match self.saved.iter().find(|(r, _)| *r == n) {
                Some(&(_, address)) => FrameValue::Stack(Location {
                    address,
                    scalar,
                    bit_width: None,
                    bit_offset: None,
                }),
                None => FrameValue::Unavailable("caller_register_unavailable"),
            },
        }
    }
}

struct Declaration {
    depth: isize,
    parameter: bool,
    entry: dw::UnitOffset,
    decl: dw::UnitOffset,
}
type Declarations = std::collections::BTreeMap<String, Declaration>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_addresses_are_bounded_and_expressions_never_dereference() {
        let f = Frame {
            pc: 4,
            sp: 0x1000,
            fp: Some(0x1020),
            cfa: Some(0x1020),
            base: Some(0x1020),
            width: 4,
        };
        let resolve = |bytes: &[u8], parameter| {
            f.location(
                dw::Expression(Reader::new(bytes, LittleEndian)),
                dw::Encoding {
                    format: dw::Format::Dwarf32,
                    version: 4,
                    address_size: 4,
                },
                Location {
                    address: 0,
                    scalar: Scalar::U32,
                    bit_offset: None,
                    bit_width: None,
                },
                parameter,
            )
            .unwrap()
        };
        let fb = dw::DW_OP_fbreg.0;
        assert!(matches!(
            resolve(&[fb, 0x7c], false),
            FrameValue::Stack(Location {
                address: 0x101c,
                ..
            })
        ));
        assert!(matches!(
            resolve(&[fb, 0], false),
            FrameValue::Unavailable("outside_frame")
        ));
        assert!(matches!(
            resolve(&[fb, 0], true),
            FrameValue::Stack(Location {
                address: 0x1020,
                ..
            })
        ));
        assert!(matches!(
            resolve(&[fb, 0x5c], true),
            FrameValue::Unavailable("outside_frame")
        ));
        assert!(matches!(
            resolve(&[fb, 0x7c, dw::DW_OP_deref.0], false),
            FrameValue::Unavailable("unsupported_expression")
        ));
        assert!(matches!(
            resolve(&[dw::DW_OP_lit7.0, dw::DW_OP_stack_value.0], false),
            FrameValue::Constant(7, Scalar::U32)
        ));
    }
}
