// SPDX-License-Identifier: BSD-3-Clause
//! Compile explicit DWARF paths into a root and relative, typed pointer hops.
//! No target reads here. The consumer must validate each resolved address.
use super::scope::{FrameValue, FrameVariable};
use super::*;

const MAX_HOPS: usize = 3;
const TREE_DEPTH: usize = 4;

pub(super) struct Path<'a> {
    pub name: &'a str,
    root: Vec<Selector<'a>>,
    hops: Vec<Vec<Selector<'a>>>,
    expansion: Option<&'static str>,
    base: &'a str,
}

impl<'a> Path<'a> {
    pub fn parse(path: &'a str) -> Option<Self> {
        let (base, expansion) = if let Some(s) = path.strip_suffix("[*]") {
            (s, Some("array"))
        } else if let Some(s) = path.strip_suffix(".**") {
            (s, Some("tree"))
        } else if let Some(s) = path.strip_suffix(".*") {
            (s, Some("struct"))
        } else if path.ends_with("->**") {
            (&path[..path.len() - 2], Some("tree"))
        } else if path.ends_with("->*") {
            (&path[..path.len() - 1], Some("struct"))
        } else {
            (path, None)
        };
        let direct = base.starts_with('*');
        if (direct && expansion.is_some())
            || (base.ends_with("->") && !path.ends_with("->*") && !path.ends_with("->**"))
        {
            return None;
        }
        let text = base.strip_prefix('*').unwrap_or(base);
        if text.contains('*') {
            return None;
        }
        let mut segments = text.strip_suffix("->").unwrap_or(text).split("->");
        let (name, root) = parse_path(segments.next()?)?;
        let mut hops = Vec::new();
        for s in segments {
            if s.is_empty() {
                return None;
            }
            let (member, rest) = parse_path(s)?;
            let mut parts = vec![Selector::Member(member)];
            parts.extend(rest);
            hops.push(parts);
        }
        if direct {
            hops.push(Vec::new());
        }
        if name.contains([']', '>'])
            || hops.len() + usize::from(base.ends_with("->")) > MAX_HOPS
            || root.len() + hops.iter().map(Vec::len).sum::<usize>() > 16
            || root
                .iter()
                .chain(hops.iter().flatten())
                .any(|s| matches!(s,Selector::Member(n) if n.contains([']','>'])))
        {
            return None;
        }
        Some(Self {
            name,
            root,
            hops,
            expansion,
            base,
        })
    }
}

pub(super) struct Types<'a, 'u> {
    pub dwarf: &'u dw::Dwarf<Reader<'a>>,
    pub unit: &'u dw::Unit<Reader<'a>>,
}

pub(super) enum Projection {
    Aggregate(&'static str),
    Scalar {
        root: Location,
        indirect: Vec<Location>,
        direct: bool,
    },
}

impl<'a> Types<'a, '_> {
    fn pointer(&self, ty: dw::UnitOffset) -> Option<dw::UnitOffset> {
        let ptr = self.unit.entry(ty).ok()?;
        if ptr.tag() != dw::DW_TAG_pointer_type {
            return None;
        }
        base_type(self.unit, type_ref(&ptr)?)
    }

    fn fields(&self, decl: &Entry<'a, '_, '_>, path: &Path<'_>) -> Option<Vec<Field>> {
        let mut field = select_type(self.dwarf, self.unit, decl, &path.root)?;
        let mut fields = Vec::new();
        for parts in &path.hops {
            let ty = self.pointer(field.ty)?;
            fields.push(field);
            field = select_from(self.dwarf, self.unit, ty, parts)?;
        }
        fields.push(field);
        Some(fields)
    }

    pub fn project(&self, decl: &Entry<'a, '_, '_>, path: &Path<'_>) -> Option<Projection> {
        let fields = self.fields(decl, path)?;
        let mut locations = Vec::new();
        for field in fields {
            let ty = self.unit.entry(field.ty).ok()?;
            let scalar = match ty.tag() {
                dw::DW_TAG_array_type => return Some(Projection::Aggregate("array")),
                dw::DW_TAG_structure_type | dw::DW_TAG_union_type | dw::DW_TAG_class_type => {
                    return Some(Projection::Aggregate("struct"))
                }
                dw::DW_TAG_pointer_type => match self.unit.encoding().address_size {
                    4 => Scalar::U32,
                    8 => Scalar::U64,
                    _ => return None,
                },
                _ => scalar_type(self.unit, field.ty)?,
            };
            locations.push(field.location(0, scalar)?);
        }
        let root = locations.remove(0);
        Some(Projection::Scalar {
            root,
            indirect: locations,
            direct: path.root.is_empty(),
        })
    }

    pub fn expand(&self, decl: &Entry<'a, '_, '_>, path: &Path<'_>) -> Option<Vec<String>> {
        let Some(kind) = path.expansion else {
            return Some(vec![path.base.to_owned()]);
        };
        let mut ty = self.fields(decl, path)?.last()?.ty;
        if path.base.ends_with("->") {
            ty = self.pointer(ty)?;
        }
        let mut out = Vec::new();
        self.walk(
            ty,
            path.base,
            kind,
            if kind == "tree" { TREE_DEPTH } else { 1 },
            &mut out,
        )?;
        (!out.is_empty()).then_some(out)
    }

    fn walk(
        &self,
        ty: dw::UnitOffset,
        base: &str,
        kind: &str,
        depth: usize,
        out: &mut Vec<String>,
    ) -> Option<()> {
        if out.len() >= 17 {
            return Some(());
        }
        let mut tree = self.unit.entries_tree(Some(ty)).ok()?;
        let root = tree.root().ok()?;
        let tag = root.entry().tag();
        let mut children = root.children();
        if depth == 0
            || !matches!(
                tag,
                dw::DW_TAG_structure_type
                    | dw::DW_TAG_union_type
                    | dw::DW_TAG_class_type
                    | dw::DW_TAG_array_type
            )
        {
            if depth > 0 && (kind != "tree" || depth == TREE_DEPTH) {
                return None;
            }
            // A pointer here is itself a leaf, never an implicit dereference.
            out.push(base.to_owned());
        } else if tag == dw::DW_TAG_array_type {
            if kind == "struct" || base.ends_with("->") {
                return None;
            }
            let dim = children.next().ok()??;
            if dim.entry().tag() != dw::DW_TAG_subrange_type {
                return None;
            }
            let count = array_count(dim.entry())?;
            if children.next().ok()?.is_some() {
                return None;
            }
            let element = base_type(self.unit, type_ref(&self.unit.entry(ty).ok()?)?)?;
            for i in 0..count.min(17) {
                self.walk(element, &format!("{base}[{i}]"), kind, depth - 1, out)?;
                if out.len() >= 17 {
                    break;
                }
            }
        } else {
            if kind == "array" {
                return None;
            }
            let sep = if base.ends_with("->") { "" } else { "." };
            while let Some(child) = children.next().ok()? {
                let member = child.entry();
                if member.tag() != dw::DW_TAG_member {
                    continue;
                }
                let Some(name) = die_name(self.dwarf, self.unit, member) else {
                    continue;
                };
                if name.contains(['*', '[', ']', '.', '>']) {
                    continue;
                }
                let field = base_type(self.unit, type_ref(member)?)?;
                self.walk(field, &format!("{base}{sep}{name}"), kind, depth - 1, out)?;
                if out.len() >= 17 {
                    break;
                }
            }
        }
        Some(())
    }
}

impl ElfImage {
    /// Resolve fixed-address breakpoint roots before any control action.
    pub fn riscv_global_paths(&self, paths: &[&str]) -> Result<Vec<FrameVariable>, SymbolError> {
        if paths.is_empty() {
            return Ok(vec![]);
        }
        let parsed = paths
            .iter()
            .map(|name| {
                Path::parse(name).ok_or_else(|| {
                    SymbolError::TypeMismatch(format!("invalid variable path '{name}'"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let elf = self.object()?;
        let sections = dw::DwarfSections::load(|id| {
            elf.section_by_name(id.name())
                .map_or(Ok(Cow::Borrowed(&[][..])), |s| s.uncompressed_data())
        })?;
        let dwarf = sections.borrow(|s| Reader::new(s, LittleEndian));
        let mut results: Vec<Option<Vec<FrameVariable>>> = parsed.iter().map(|_| None).collect();
        let mut units = dwarf.units();
        while let Some(header) = units.next()? {
            let unit = dwarf.unit(header)?;
            let types = Types {
                dwarf: &dwarf,
                unit: &unit,
            };
            let mut entries = unit.entries();
            while let Some((_, entry)) = entries.next_dfs()? {
                if entry.tag() != dw::DW_TAG_variable {
                    continue;
                }
                let Some(addr) = fixed_address(&dwarf, &unit, entry) else {
                    continue;
                };
                for (i, path) in parsed.iter().enumerate() {
                    if ![dw::DW_AT_name, dw::DW_AT_linkage_name]
                        .iter()
                        .any(|key| name_is(&dwarf, &unit, entry, *key, path.name))
                    {
                        continue;
                    }
                    let Some(names) = types.expand(entry, path) else {
                        continue;
                    };
                    let mut vars = Vec::new();
                    for name in names {
                        let Some(projection) =
                            Path::parse(&name).and_then(|p| types.project(entry, &p))
                        else {
                            continue;
                        };
                        let (value, indirect) = match projection {
                            Projection::Aggregate(kind) => (FrameValue::Aggregate(kind), vec![]),
                            Projection::Scalar {
                                mut root, indirect, ..
                            } => {
                                root.address = addr
                                    .checked_add(root.address)
                                    .ok_or_else(|| SymbolError::TypeMismatch(name.clone()))?;
                                if !address_is_loaded(&elf, root) {
                                    return Err(SymbolError::TypeMismatch(format!(
                                        "{name}: aligned read outside ELF"
                                    )));
                                }
                                (FrameValue::Stack(root), indirect)
                            }
                        };
                        vars.push(FrameVariable {
                            name,
                            parameter: false,
                            value,
                            indirect,
                        });
                    }
                    if vars.is_empty() {
                        continue;
                    }
                    if results[i].as_ref().is_some_and(|old| old != &vars) {
                        return Err(SymbolError::AmbiguousSymbol {
                            name: paths[i].to_owned(),
                            count: 2,
                        });
                    }
                    results[i] = Some(vars);
                }
            }
        }
        let mut out = Vec::<FrameVariable>::new();
        for (name, vars) in paths.iter().zip(results) {
            for v in vars.ok_or_else(|| SymbolError::SymbolNotFound((*name).to_owned()))? {
                if out.len() < 17 && !out.iter().any(|old| old.name == v.name) {
                    out.push(v);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_paths_require_explicit_arrows() {
        for good in [
            "v.**",
            "v.inner.values[0]",
            "p->**",
            "p->*",
            "*n.ptr",
            "*p->next",
            "p->n->n->a[*]",
        ] {
            assert!(Path::parse(good).is_some(), "{good}");
        }
        for bad in [
            "*",
            "**p",
            "p->",
            "p->->x",
            "p.*.n",
            "p[*].x",
            "p->n->n->n->x",
            "p->n->n->n->**",
            "*p->n->n->x",
        ] {
            assert!(Path::parse(bad).is_none(), "{bad}");
        }
    }
}
