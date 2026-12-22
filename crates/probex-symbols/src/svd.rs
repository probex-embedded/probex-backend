// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};

use crate::SymbolError;

const MAX_SVD_BYTES: u64 = 64 * 1024 * 1024;

/// Side effect performed by hardware when a register or field is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadAction {
    None,
    Clear,
    Set,
    Modify,
    ModifyExternal,
}

/// Access permissions declared by CMSIS-SVD.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldAccess {
    ReadOnly,
    WriteOnly,
    ReadWrite,
    WriteOnce,
    ReadWriteOnce,
}

impl FieldAccess {
    pub fn writable(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }
}

/// Hardware behavior when software writes this field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModifiedWriteValues {
    #[default]
    None,
    OneToClear,
    OneToSet,
    OneToToggle,
    ZeroToClear,
    ZeroToSet,
    ZeroToToggle,
    Clear,
    Set,
    Modify,
}

impl ModifiedWriteValues {
    /// Value that avoids changing an unmentioned sticky field during a read-modify-write.
    pub fn neutral_bit(self) -> Option<bool> {
        match self {
            Self::OneToClear | Self::OneToSet | Self::OneToToggle => Some(false),
            Self::ZeroToClear | Self::ZeroToSet | Self::ZeroToToggle => Some(true),
            Self::Clear | Self::Set | Self::Modify | Self::None => None,
        }
    }
}

/// A field within an SVD register.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDef {
    pub name: String,
    pub lsb: u8,
    pub width: u8,
    pub access: FieldAccess,
    pub read_action: ReadAction,
    pub modified_write_values: ModifiedWriteValues,
    pub description: Option<String>,
    pub enum_values: Vec<(u32, String)>,
}

/// An SVD register after inheritance and dimension expansion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Register {
    pub name: String,
    pub offset: u64,
    pub size_bits: u8,
    pub access: FieldAccess,
    pub read_action: ReadAction,
    #[serde(default)]
    pub modified_write_values: ModifiedWriteValues,
    pub reset_value: Option<u64>,
    #[serde(default)]
    pub has_write_constraint: bool,
    pub fields: Vec<FieldDef>,
}

/// An SVD peripheral and its registers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peripheral {
    pub name: String,
    pub base_address: u64,
    pub registers: BTreeMap<String, Register>,
}

/// A register resolved to an absolute address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRegister {
    pub peripheral: String,
    pub register: String,
    pub address: u64,
    pub size_bits: u8,
    pub access: FieldAccess,
    pub read_action: ReadAction,
    #[serde(default)]
    pub modified_write_values: ModifiedWriteValues,
    #[serde(default)]
    pub has_write_constraint: bool,
    pub fields: Vec<FieldDef>,
}

/// A decoded field value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedField {
    pub name: String,
    pub lsb: u8,
    pub width: u8,
    pub raw: u32,
    pub enum_name: Option<String>,
    pub description: Option<String>,
}

/// A parsed CMSIS-SVD device description.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SvdDevice {
    pub name: String,
    pub peripherals: BTreeMap<String, Peripheral>,
}

impl SvdDevice {
    pub fn load(path: &Path) -> Result<Self, SymbolError> {
        let metadata = std::fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(SymbolError::SvdParse(
                "SVD path must name a regular file".into(),
            ));
        }
        if metadata.len() > MAX_SVD_BYTES {
            return Err(SymbolError::SvdParse(
                "SVD exceeds the 64 MiB input limit".into(),
            ));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        std::fs::File::open(path)?
            .take(MAX_SVD_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_SVD_BYTES {
            return Err(SymbolError::SvdParse(
                "SVD exceeds the 64 MiB input limit".into(),
            ));
        }
        let xml = String::from_utf8(bytes)
            .map_err(|error| SymbolError::SvdParse(format!("SVD is not UTF-8: {error}")))?;
        Self::parse(&xml)
    }

    /// Parse an in-memory CMSIS-SVD document.
    pub fn parse(xml: &str) -> Result<Self, SymbolError> {
        let document = Document::parse(xml.trim_start_matches('\u{feff}'))
            .map_err(|error| SymbolError::SvdParse(error.to_string()))?;
        let device = document.root_element();
        if !device.has_tag_name("device") {
            return Err(SymbolError::SvdParse("expected a CMSIS-SVD device".into()));
        }
        let name = child_text(device, "name")
            .ok_or_else(|| SymbolError::SvdParse("SVD device has no name".into()))?;

        let device_access = child_text(device, "access")
            .map(|s| parse_access(&s))
            .transpose()?;
        let device_size = register_size(device)?;
        let mut raw_peripherals = BTreeMap::new();
        for peripheral in device
            .children()
            .filter(|node| node.has_tag_name("peripherals"))
            .flat_map(|node| node.children())
            .filter(|node| node.has_tag_name("peripheral"))
        {
            for raw in parse_peripheral(peripheral)? {
                if raw_peripherals.insert(raw.name.clone(), raw).is_some() {
                    return Err(SymbolError::SvdParse(
                        "duplicate peripheral name after dimension expansion".into(),
                    ));
                }
            }
        }

        let mut merged = BTreeMap::new();
        let names: Vec<_> = raw_peripherals.keys().cloned().collect();
        for name in names {
            let peripheral = resolve_peripheral(&name, &raw_peripherals, &mut Vec::new())?;
            merged.insert(name, peripheral);
        }

        let mut peripherals = BTreeMap::new();
        for (peripheral_name, raw) in &merged {
            let mut registers = BTreeMap::new();
            for register in &raw.registers {
                let resolved =
                    resolve_register(peripheral_name, register, &merged, &mut Vec::new())?;
                let fields = resolved
                    .fields
                    .iter()
                    .map(|field| {
                        resolve_field(
                            peripheral_name,
                            &resolved.name,
                            field,
                            &merged,
                            &mut Vec::new(),
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let register = Register {
                    name: resolved.name.clone(),
                    offset: resolved.offset.ok_or_else(|| {
                        SymbolError::SvdParse(format!(
                            "{peripheral_name}.{} has no addressOffset",
                            resolved.name
                        ))
                    })?,
                    size_bits: resolved
                        .size_bits
                        .or(raw.size_bits)
                        .or(device_size)
                        .unwrap_or(32),
                    modified_write_values: resolved.modified_write_values.unwrap_or_default(),
                    access: resolved
                        .access
                        .or(raw.access)
                        .or(device_access)
                        .unwrap_or(FieldAccess::ReadWrite),
                    read_action: resolved
                        .read_action
                        .or(raw.read_action)
                        .unwrap_or(ReadAction::None),
                    reset_value: resolved.reset_value,
                    has_write_constraint: resolved.has_write_constraint
                        || fields.iter().any(|field| field.has_write_constraint),
                    fields: fields
                        .into_iter()
                        .map(|field| {
                            Ok(FieldDef {
                                name: field.name,
                                lsb: field.lsb.ok_or_else(|| {
                                    SymbolError::SvdParse("field has no bit position".into())
                                })?,
                                width: field.width.ok_or_else(|| {
                                    SymbolError::SvdParse("field has no bit width".into())
                                })?,
                                access: field
                                    .access
                                    .or(resolved.access)
                                    .or(raw.access)
                                    .or(device_access)
                                    .unwrap_or(FieldAccess::ReadWrite),
                                read_action: field
                                    .read_action
                                    .or(resolved.read_action)
                                    .or(raw.read_action)
                                    .unwrap_or(ReadAction::None),
                                modified_write_values: field
                                    .modified_write_values
                                    .or(resolved.modified_write_values)
                                    .unwrap_or_default(),
                                description: field.description,
                                enum_values: field.enum_values,
                            })
                        })
                        .collect::<Result<_, SymbolError>>()?,
                };
                registers.insert(register.name.clone(), register);
            }
            peripherals.insert(
                peripheral_name.clone(),
                Peripheral {
                    name: raw.name.clone(),
                    base_address: raw.base_address.ok_or_else(|| {
                        SymbolError::SvdParse(format!("{peripheral_name} has no baseAddress"))
                    })?,
                    registers,
                },
            );
        }

        Ok(Self { name, peripherals })
    }

    pub fn resolve_register(&self, path: &str) -> Result<ResolvedRegister, SymbolError> {
        let (peripheral_name, register_name) = path
            .rsplit_once('.')
            .ok_or_else(|| SymbolError::RegisterNotFound(path.into()))?;
        let peripheral = self
            .peripherals
            .get(peripheral_name)
            .or_else(|| {
                self.peripherals
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(peripheral_name))
                    .map(|(_, peripheral)| peripheral)
            })
            .ok_or_else(|| SymbolError::RegisterNotFound(path.into()))?;
        let register = peripheral
            .registers
            .get(register_name)
            .or_else(|| {
                peripheral
                    .registers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(register_name))
                    .map(|(_, register)| register)
            })
            .ok_or_else(|| SymbolError::RegisterNotFound(path.into()))?;
        Ok(ResolvedRegister {
            peripheral: peripheral.name.clone(),
            register: register.name.clone(),
            address: peripheral
                .base_address
                .checked_add(register.offset)
                .ok_or_else(|| SymbolError::SvdParse("register address overflow".into()))?,
            size_bits: register.size_bits,
            access: register.access,
            read_action: register.read_action,
            modified_write_values: register.modified_write_values,
            has_write_constraint: register.has_write_constraint,
            fields: register.fields.clone(),
        })
    }

    pub fn decode_value(&self, reg: &ResolvedRegister, raw: u32) -> Vec<DecodedField> {
        reg.fields
            .iter()
            .map(|field| {
                let value = masked_value(raw, field.lsb, field.width);
                DecodedField {
                    name: field.name.clone(),
                    lsb: field.lsb,
                    width: field.width,
                    raw: value,
                    enum_name: field
                        .enum_values
                        .iter()
                        .find(|(candidate, _)| *candidate == value)
                        .map(|(_, name)| name.clone()),
                    description: field.description.clone(),
                }
            })
            .collect()
    }

    pub fn apply_field_writes(
        &self,
        reg: &ResolvedRegister,
        current: u32,
        writes: &[(String, u32)],
    ) -> Result<u32, SymbolError> {
        let mut value = current;
        if let Some(bit) = reg.modified_write_values.neutral_bit() {
            // Unnamed bits still follow the register-wide write behavior.
            let named = reg
                .fields
                .iter()
                .fold(0, |mask, f| mask | (field_mask(f.width) << f.lsb));
            let unnamed = field_mask(reg.size_bits) & !named;
            if bit {
                value |= unnamed;
            } else {
                value &= !unnamed;
            }
        }
        // A whole-register RMW can otherwise clear/set/toggle sticky fields the
        // caller did not mention. Force every such field to its neutral value
        // before overlaying the explicitly requested fields.
        for field in &reg.fields {
            if writes
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(&field.name))
            {
                continue;
            }
            if let Some(bit) = field.modified_write_values.neutral_bit() {
                let mask = field_mask(field.width) << field.lsb;
                if bit {
                    value |= mask;
                } else {
                    value &= !mask;
                }
            }
        }
        for (name, field_value) in writes {
            let field = reg
                .fields
                .iter()
                .find(|field| field.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| SymbolError::FieldNotFound(name.clone()))?;
            if !field.access.writable() {
                return Err(SymbolError::FieldReadOnly(field.name.clone()));
            }
            if field.width < 32 && *field_value >= (1u32 << field.width) {
                return Err(SymbolError::FieldValueOutOfRange {
                    field: field.name.clone(),
                    value: *field_value,
                    width: field.width,
                });
            }
            let mask = field_mask(field.width);
            value &= !(mask << field.lsb);
            value |= (*field_value & mask) << field.lsb;
        }
        Ok(value)
    }

    pub fn summary_text(&self) -> String {
        let mut lines = vec![self.name.clone()];
        for peripheral in self.peripherals.values() {
            lines.push(format!(
                "{} · {:#010x} · {} registers",
                peripheral.name,
                peripheral.base_address,
                peripheral.registers.len()
            ));
        }
        lines.join("\n")
    }
}

#[derive(Clone, Debug, Default)]
struct RawField {
    name: String,
    derived_from: Option<String>,
    lsb: Option<u8>,
    width: Option<u8>,
    access: Option<FieldAccess>,
    read_action: Option<ReadAction>,
    has_write_constraint: bool,
    modified_write_values: Option<ModifiedWriteValues>,
    description: Option<String>,
    enum_values: Vec<(u32, String)>,
}

#[derive(Clone, Debug, Default)]
struct RawRegister {
    name: String,
    derived_from: Option<String>,
    offset: Option<u64>,
    size_bits: Option<u8>,
    access: Option<FieldAccess>,
    read_action: Option<ReadAction>,
    has_write_constraint: bool,
    modified_write_values: Option<ModifiedWriteValues>,
    reset_value: Option<u64>,
    fields: Vec<RawField>,
}

#[derive(Clone, Debug, Default)]
struct RawPeripheral {
    name: String,
    derived_from: Option<String>,
    base_address: Option<u64>,
    size_bits: Option<u8>,
    access: Option<FieldAccess>,
    read_action: Option<ReadAction>,
    registers: Vec<RawRegister>,
}

fn parse_peripheral(node: Node<'_, '_>) -> Result<Vec<RawPeripheral>, SymbolError> {
    let name = required_child_text(node, "name")?;
    let (dim, increment) = dimension(node)?;
    let mut peripherals = Vec::new();
    for index in 0..dim {
        let mut registers = Vec::new();
        for register in node
            .children()
            .filter(|child| child.has_tag_name("registers"))
            .flat_map(|child| child.children())
            .filter(|child| child.has_tag_name("register"))
        {
            registers.extend(parse_register(register)?);
        }
        peripherals.push(RawPeripheral {
            name: indexed_name(&name, index, dim),
            derived_from: node.attribute("derivedFrom").map(str::to_owned),
            base_address: child_text(node, "baseAddress")
                .map(|value| parse_number(&value))
                .transpose()?
                .map(|base| base.saturating_add(u64::from(index) * increment)),
            size_bits: register_size(node)?,
            access: child_text(node, "access")
                .map(|value| parse_access(&value))
                .transpose()?,
            read_action: child_text(node, "readAction")
                .map(|value| parse_read_action(&value))
                .transpose()?,
            registers,
        });
    }
    Ok(peripherals)
}

fn register_size(node: Node<'_, '_>) -> Result<Option<u8>, SymbolError> {
    child_text(node, "size")
        .map(|value| {
            u8::try_from(parse_number(&value)?).map_err(|_| {
                SymbolError::SvdParse("register size exceeds the supported range".into())
            })
        })
        .transpose()
}

fn parse_register(node: Node<'_, '_>) -> Result<Vec<RawRegister>, SymbolError> {
    let name = required_child_text(node, "name")?;
    let (dim, increment) = dimension(node)?;
    let mut fields = Vec::new();
    for field in node
        .children()
        .filter(|child| child.has_tag_name("fields"))
        .flat_map(|child| child.children())
        .filter(|child| child.has_tag_name("field"))
    {
        fields.extend(parse_field(field)?);
    }
    let mut registers = Vec::new();
    for index in 0..dim {
        registers.push(RawRegister {
            name: indexed_name(&name, index, dim),
            derived_from: node.attribute("derivedFrom").map(str::to_owned),
            offset: child_text(node, "addressOffset")
                .map(|value| parse_number(&value))
                .transpose()?
                .map(|offset| offset.saturating_add(u64::from(index) * increment)),
            size_bits: register_size(node)?,
            has_write_constraint: node
                .children()
                .any(|child| child.has_tag_name("writeConstraint")),
            modified_write_values: child_text(node, "modifiedWriteValues")
                .map(|value| parse_modified_write_values(&value))
                .transpose()?,
            access: child_text(node, "access")
                .map(|value| parse_access(&value))
                .transpose()?,
            read_action: child_text(node, "readAction")
                .map(|value| parse_read_action(&value))
                .transpose()?,
            reset_value: child_text(node, "resetValue")
                .map(|value| parse_number(&value))
                .transpose()?,
            fields: fields.clone(),
        });
    }
    Ok(registers)
}

fn parse_field(node: Node<'_, '_>) -> Result<Vec<RawField>, SymbolError> {
    let name = required_child_text(node, "name")?;
    let (dim, increment) = dimension(node)?;
    let (lsb, width) = field_bits(node)?;
    let mut enum_values = Vec::new();
    for enumerated in node
        .children()
        .filter(|child| child.has_tag_name("enumeratedValues"))
        .flat_map(|child| child.children())
        .filter(|child| child.has_tag_name("enumeratedValue"))
    {
        let Some(name) = child_text(enumerated, "name") else {
            continue;
        };
        let Some(value) = child_text(enumerated, "value") else {
            continue;
        };
        enum_values.push((
            u32::try_from(parse_number(&value)?)
                .map_err(|_| SymbolError::SvdParse("enumeratedValue exceeds u32".into()))?,
            name,
        ));
    }
    let mut fields = Vec::new();
    for index in 0..dim {
        let lsb = if index == 0 {
            lsb
        } else {
            let offset = u64::from(index)
                .checked_mul(increment)
                .and_then(|step| step.checked_add(u64::from(lsb?)))
                .and_then(|value| u8::try_from(value).ok())
                .ok_or_else(|| SymbolError::SvdParse("field array offset out of range".into()))?;
            validate_bits(offset, width.unwrap_or(1))?;
            Some(offset)
        };
        fields.push(RawField {
            name: indexed_name(&name, index, dim),
            derived_from: node.attribute("derivedFrom").map(str::to_owned),
            lsb,
            width,
            access: child_text(node, "access")
                .map(|value| parse_access(&value))
                .transpose()?,
            read_action: child_text(node, "readAction")
                .map(|value| parse_read_action(&value))
                .transpose()?,
            has_write_constraint: node
                .children()
                .any(|child| child.has_tag_name("writeConstraint")),
            modified_write_values: child_text(node, "modifiedWriteValues")
                .map(|value| parse_modified_write_values(&value))
                .transpose()?,
            description: child_text(node, "description"),
            enum_values: enum_values.clone(),
        });
    }
    Ok(fields)
}

fn resolve_peripheral(
    name: &str,
    all: &BTreeMap<String, RawPeripheral>,
    stack: &mut Vec<String>,
) -> Result<RawPeripheral, SymbolError> {
    let key = format!("peripheral:{name}");
    if stack.contains(&key) {
        return Err(SymbolError::SvdParse(format!(
            "derivedFrom cycle at {name}"
        )));
    }
    stack.push(key);
    let raw = all
        .get(name)
        .ok_or_else(|| SymbolError::SvdParse(format!("derivedFrom target {name} not found")))?;
    let mut merged = if let Some(base) = raw.derived_from.as_deref() {
        merge_peripheral(&resolve_peripheral(base, all, stack)?, raw)
    } else {
        raw.clone()
    };
    merged.name = raw.name.clone();
    stack.pop();
    Ok(merged)
}

fn merge_peripheral(base: &RawPeripheral, own: &RawPeripheral) -> RawPeripheral {
    let mut registers = BTreeMap::new();
    for register in &base.registers {
        registers.insert(register.name.clone(), register.clone());
    }
    for register in &own.registers {
        let merged = registers
            .get(&register.name)
            .map_or_else(|| register.clone(), |base| merge_register(base, register));
        registers.insert(register.name.clone(), merged);
    }
    RawPeripheral {
        name: own.name.clone(),
        derived_from: own.derived_from.clone(),
        base_address: own.base_address.or(base.base_address),
        size_bits: own.size_bits.or(base.size_bits),
        access: own.access.or(base.access),
        read_action: own.read_action.or(base.read_action),
        registers: registers.into_values().collect(),
    }
}

fn resolve_register(
    peripheral: &str,
    raw: &RawRegister,
    all: &BTreeMap<String, RawPeripheral>,
    stack: &mut Vec<String>,
) -> Result<RawRegister, SymbolError> {
    let key = format!("register:{peripheral}.{}", raw.name);
    if stack.contains(&key) {
        return Err(SymbolError::SvdParse(format!("derivedFrom cycle at {key}")));
    }
    stack.push(key);
    let merged = if let Some(reference) = raw.derived_from.as_deref() {
        let (target_peripheral, target_register) = split_register_reference(peripheral, reference);
        let base = all
            .get(target_peripheral)
            .and_then(|peripheral| {
                peripheral
                    .registers
                    .iter()
                    .find(|register| register.name == target_register)
            })
            .ok_or_else(|| {
                SymbolError::SvdParse(format!("derivedFrom target {reference} not found"))
            })?;
        let base = resolve_register(target_peripheral, base, all, stack)?;
        merge_register(&base, raw)
    } else {
        raw.clone()
    };
    stack.pop();
    Ok(merged)
}

fn merge_register(base: &RawRegister, own: &RawRegister) -> RawRegister {
    let mut fields = BTreeMap::new();
    for field in &base.fields {
        fields.insert(field.name.clone(), field.clone());
    }
    for field in &own.fields {
        let merged = fields
            .get(&field.name)
            .map_or_else(|| field.clone(), |base| merge_field(base, field));
        fields.insert(field.name.clone(), merged);
    }
    RawRegister {
        name: own.name.clone(),
        derived_from: own.derived_from.clone(),
        offset: own.offset.or(base.offset),
        size_bits: own.size_bits.or(base.size_bits),
        access: own.access.or(base.access),
        read_action: own.read_action.or(base.read_action),
        has_write_constraint: own.has_write_constraint || base.has_write_constraint,
        modified_write_values: own.modified_write_values.or(base.modified_write_values),
        reset_value: own.reset_value.or(base.reset_value),
        fields: fields.into_values().collect(),
    }
}

fn resolve_field(
    peripheral: &str,
    register: &str,
    raw: &RawField,
    all: &BTreeMap<String, RawPeripheral>,
    stack: &mut Vec<String>,
) -> Result<RawField, SymbolError> {
    let key = format!("field:{peripheral}.{register}.{}", raw.name);
    if stack.contains(&key) {
        return Err(SymbolError::SvdParse(format!("derivedFrom cycle at {key}")));
    }
    stack.push(key);
    let merged = if let Some(reference) = raw.derived_from.as_deref() {
        let (target_peripheral, target_register, target_field) =
            split_field_reference(peripheral, register, reference);
        let base = all
            .get(target_peripheral)
            .and_then(|peripheral| {
                peripheral
                    .registers
                    .iter()
                    .find(|register| register.name == target_register)
            })
            .and_then(|register| {
                register
                    .fields
                    .iter()
                    .find(|field| field.name == target_field)
            })
            .ok_or_else(|| {
                SymbolError::SvdParse(format!("derivedFrom target {reference} not found"))
            })?;
        let base = resolve_field(target_peripheral, target_register, base, all, stack)?;
        merge_field(&base, raw)
    } else {
        raw.clone()
    };
    stack.pop();
    Ok(merged)
}

fn merge_field(base: &RawField, own: &RawField) -> RawField {
    RawField {
        name: own.name.clone(),
        derived_from: own.derived_from.clone(),
        lsb: own.lsb.or(base.lsb),
        width: own.width.or(base.width),
        access: own.access.or(base.access),
        read_action: own.read_action.or(base.read_action),
        has_write_constraint: own.has_write_constraint || base.has_write_constraint,
        modified_write_values: own.modified_write_values.or(base.modified_write_values),
        description: own.description.clone().or_else(|| base.description.clone()),
        enum_values: if own.enum_values.is_empty() {
            base.enum_values.clone()
        } else {
            own.enum_values.clone()
        },
    }
}

fn split_register_reference<'a>(peripheral: &'a str, reference: &'a str) -> (&'a str, &'a str) {
    reference
        .rsplit_once('.')
        .map_or((peripheral, reference), |(peripheral, register)| {
            (peripheral, register)
        })
}

fn split_field_reference<'a>(
    peripheral: &'a str,
    register: &'a str,
    reference: &'a str,
) -> (&'a str, &'a str, &'a str) {
    match reference.rsplit_once('.') {
        Some((prefix, field)) if prefix.contains('.') => {
            let (peripheral, register) = prefix.split_once('.').unwrap();
            (peripheral, register, field)
        }
        Some((register, field)) => (peripheral, register, field),
        None => (peripheral, register, reference),
    }
}

fn field_bits(node: Node<'_, '_>) -> Result<(Option<u8>, Option<u8>), SymbolError> {
    if let Some(range) = child_text(node, "bitRange") {
        let (msb, lsb) = range
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split_once(':')
            .ok_or_else(|| SymbolError::SvdParse(format!("invalid bitRange {range}")))?;
        let msb = u8::try_from(parse_number(msb)?)
            .map_err(|_| SymbolError::SvdParse("bitRange msb exceeds u8".into()))?;
        let lsb = u8::try_from(parse_number(lsb)?)
            .map_err(|_| SymbolError::SvdParse("bitRange lsb exceeds u8".into()))?;
        if msb < lsb {
            return Err(SymbolError::SvdParse("bitRange msb is below lsb".into()));
        }
        let width = (msb - lsb)
            .checked_add(1)
            .ok_or_else(|| SymbolError::SvdParse("field width exceeds 32 bits".into()))?;
        validate_bits(lsb, width)?;
        return Ok((Some(lsb), Some(width)));
    }
    if let Some(offset) = child_text(node, "bitOffset") {
        let width = child_text(node, "bitWidth")
            .ok_or_else(|| SymbolError::SvdParse("bitOffset without bitWidth".into()))?;
        let lsb = u8::try_from(parse_number(&offset)?)
            .map_err(|_| SymbolError::SvdParse("SVD bitOffset exceeds u8".into()))?;
        let width = u8::try_from(parse_number(&width)?)
            .map_err(|_| SymbolError::SvdParse("SVD bitWidth exceeds u8".into()))?;
        validate_bits(lsb, width)?;
        return Ok((Some(lsb), Some(width)));
    }
    let (Some(lsb), Some(msb)) = (child_text(node, "lsb"), child_text(node, "msb")) else {
        return Ok((None, None));
    };
    let lsb = u8::try_from(parse_number(&lsb)?)
        .map_err(|_| SymbolError::SvdParse("SVD lsb exceeds u8".into()))?;
    let msb = u8::try_from(parse_number(&msb)?)
        .map_err(|_| SymbolError::SvdParse("SVD msb exceeds u8".into()))?;
    if msb < lsb {
        return Err(SymbolError::SvdParse("SVD msb is below lsb".into()));
    }
    let width = (msb - lsb)
        .checked_add(1)
        .ok_or_else(|| SymbolError::SvdParse("field width exceeds 32 bits".into()))?;
    validate_bits(lsb, width)?;
    Ok((Some(lsb), Some(width)))
}

fn validate_bits(lsb: u8, width: u8) -> Result<(), SymbolError> {
    if width == 0 || u16::from(lsb) + u16::from(width) > 32 {
        return Err(SymbolError::SvdParse(format!(
            "field bits starting at {lsb} with width {width} exceed a 32-bit register"
        )));
    }
    Ok(())
}

fn dimension(node: Node<'_, '_>) -> Result<(u32, u64), SymbolError> {
    let dim = child_text(node, "dim")
        .map(|value| parse_number(&value))
        .transpose()?
        .map(|value| {
            u32::try_from(value).map_err(|_| SymbolError::SvdParse("SVD dim exceeds u32".into()))
        })
        .transpose()?
        .unwrap_or(1)
        .max(1);
    let increment = child_text(node, "dimIncrement")
        .map(|value| parse_number(&value))
        .transpose()?
        .unwrap_or(0);
    Ok((dim, increment))
}

fn indexed_name(name: &str, index: u32, dim: u32) -> String {
    if dim <= 1 {
        name.to_owned()
    } else {
        name.replace("%s", &index.to_string())
            .replace("%d", &index.to_string())
    }
}

fn masked_value(raw: u32, lsb: u8, width: u8) -> u32 {
    let mask = field_mask(width);
    (raw >> lsb) & mask
}

fn field_mask(width: u8) -> u32 {
    if width >= 32 {
        u32::MAX
    } else {
        (1u32 << width) - 1
    }
}

fn parse_access(value: &str) -> Result<FieldAccess, SymbolError> {
    let normalized = value.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match normalized.as_str() {
        "readonly" => Ok(FieldAccess::ReadOnly),
        "writeonly" => Ok(FieldAccess::WriteOnly),
        "readwrite" => Ok(FieldAccess::ReadWrite),
        "writeonce" => Ok(FieldAccess::WriteOnce),
        "readwriteonce" => Ok(FieldAccess::ReadWriteOnce),
        _ => Err(SymbolError::SvdParse(format!(
            "unknown SVD access value {value}"
        ))),
    }
}

fn parse_read_action(value: &str) -> Result<ReadAction, SymbolError> {
    let normalized = value.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match normalized.as_str() {
        "none" => Ok(ReadAction::None),
        "clear" => Ok(ReadAction::Clear),
        "set" => Ok(ReadAction::Set),
        "modify" => Ok(ReadAction::Modify),
        "modifyexternal" => Ok(ReadAction::ModifyExternal),
        _ => Err(SymbolError::SvdParse(format!(
            "unknown SVD readAction value {value}"
        ))),
    }
}

fn parse_modified_write_values(value: &str) -> Result<ModifiedWriteValues, SymbolError> {
    let normalized = value.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match normalized.as_str() {
        "onetoclear" => Ok(ModifiedWriteValues::OneToClear),
        "onetoset" => Ok(ModifiedWriteValues::OneToSet),
        "onetotoggle" => Ok(ModifiedWriteValues::OneToToggle),
        "zerotoclear" => Ok(ModifiedWriteValues::ZeroToClear),
        "zerotoset" => Ok(ModifiedWriteValues::ZeroToSet),
        "zerototoggle" => Ok(ModifiedWriteValues::ZeroToToggle),
        "clear" => Ok(ModifiedWriteValues::Clear),
        "set" => Ok(ModifiedWriteValues::Set),
        "modify" => Ok(ModifiedWriteValues::Modify),
        _ => Err(SymbolError::SvdParse(format!(
            "unknown SVD modifiedWriteValues value {value}"
        ))),
    }
}

fn parse_number(value: &str) -> Result<u64, SymbolError> {
    let value = value.trim();
    if let Some(binary) = value.strip_prefix('#') {
        let binary = binary.replace(['x', 'X'], "0");
        u64::from_str_radix(&binary, 2)
            .map_err(|_| SymbolError::SvdParse(format!("invalid SVD number {value}")))
    } else if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
            .map_err(|_| SymbolError::SvdParse(format!("invalid SVD number {value}")))
    } else {
        value
            .parse()
            .map_err(|_| SymbolError::SvdParse(format!("invalid SVD number {value}")))
    }
}

fn child_text(node: Node<'_, '_>, tag: &str) -> Option<String> {
    node.children()
        .find(|child| child.has_tag_name(tag))
        .and_then(|child| child.text())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn required_child_text(node: Node<'_, '_>, tag: &str) -> Result<String, SymbolError> {
    child_text(node, tag)
        .ok_or_else(|| SymbolError::SvdParse(format!("missing <{tag}> in SVD element")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"
        <device>
          <name>Demo</name>
          <peripherals>
            <peripheral>
              <name>GPIO</name>
              <baseAddress>0x40000000</baseAddress>
              <access>read-write</access>
              <registers>
                <register>
                  <name>CTRL</name>
                  <addressOffset>0x10</addressOffset>
                  <size>32</size>
                  <readAction>clear</readAction>
                  <fields>
                    <field>
                      <name>MODE</name>
                      <bitRange>[7:4]</bitRange>
                      <modifiedWriteValues>oneToClear</modifiedWriteValues>
                      <enumeratedValues>
                        <enumeratedValue><name>OFF</name><value>0</value></enumeratedValue>
                        <enumeratedValue><name>RUN</name><value>3</value></enumeratedValue>
                      </enumeratedValues>
                    </field>
                    <field>
                      <name>LOCK</name>
                      <lsb>0</lsb><msb>0</msb><access>read-only</access>
                    </field>
                  </fields>
                </register>
                <register derivedFrom="CTRL">
                  <name>CTRL_COPY</name>
                  <addressOffset>0x18</addressOffset>
                </register>
                <register>
                  <name>STATUS</name>
                  <addressOffset>0x14</addressOffset>
                  <fields>
                    <field>
                      <name>READY</name>
                      <bitOffset>8</bitOffset><bitWidth>1</bitWidth>
                    </field>
                  </fields>
                </register>
              </registers>
            </peripheral>
            <peripheral derivedFrom="GPIO">
              <name>GPIO_ALIAS</name>
              <baseAddress>0x50000000</baseAddress>
            </peripheral>
          </peripherals>
        </device>
    "#;

    #[test]
    fn read_action_and_derived_registers_are_inherited() {
        let device = SvdDevice::parse(FIXTURE).unwrap();
        let register = device.resolve_register("GPIO_ALIAS.CTRL").unwrap();
        assert_eq!(register.address, 0x5000_0010);
        assert_eq!(register.read_action, ReadAction::Clear);
        assert_eq!(register.fields[0].name, "MODE");
        assert_eq!(register.fields[0].width, 4);
        assert_eq!(register.fields[0].read_action, ReadAction::Clear);
        assert_eq!(
            register.fields[0].modified_write_values,
            ModifiedWriteValues::OneToClear
        );
        assert!(device.summary_text().contains("GPIO_ALIAS"));
        let copy = device.resolve_register("GPIO.CTRL_COPY").unwrap();
        assert_eq!(copy.address, 0x4000_0018);
        assert_eq!(copy.read_action, ReadAction::Clear);
        assert_eq!(
            copy.fields
                .iter()
                .find(|field| field.name == "MODE")
                .unwrap()
                .width,
            4
        );
    }

    #[test]
    fn bitfields_decode_and_write_checks_preserve_other_bits() {
        let device = SvdDevice::parse(FIXTURE).unwrap();
        let register = device.resolve_register("GPIO.CTRL").unwrap();
        let decoded = device.decode_value(&register, 0x34);
        let mode = decoded.iter().find(|field| field.name == "MODE").unwrap();
        assert_eq!(mode.raw, 3);
        assert_eq!(mode.enum_name.as_deref(), Some("RUN"));
        let status = device.resolve_register("GPIO.STATUS").unwrap();
        assert_eq!(device.decode_value(&status, 1 << 8)[0].raw, 1);
        assert_eq!(
            device
                .apply_field_writes(&register, 0xFFFF_FFFF, &[("MODE".into(), 2)])
                .unwrap(),
            0xFFFF_FF2F
        );
        assert!(matches!(
            device.apply_field_writes(&register, 0, &[("LOCK".into(), 1)]),
            Err(SymbolError::FieldReadOnly(_))
        ));
        assert!(matches!(
            device.apply_field_writes(&register, 0, &[("MODE".into(), 16)]),
            Err(SymbolError::FieldValueOutOfRange { .. })
        ));
    }

    #[test]
    fn peripheral_and_register_dimensions_expand_names_and_offsets() {
        let device = SvdDevice::parse(
            r#"
            <device><name>Arrays</name><peripherals>
              <peripheral>
                <name>UART%s</name><dim>2</dim><dimIncrement>0x1000</dimIncrement>
                <baseAddress>0x40000000</baseAddress><registers>
                  <register>
                    <name>DATA%s</name><dim>2</dim><dimIncrement>4</dimIncrement>
                    <addressOffset>0</addressOffset>
                  </register>
                </registers>
              </peripheral>
            </peripherals></device>
            "#,
        )
        .unwrap();
        assert_eq!(
            device.resolve_register("UART1.DATA1").unwrap().address,
            0x4000_1004
        );
    }

    #[test]
    fn load_rejects_non_regular_files_and_oversized_inputs() {
        let directory = tempfile::tempdir().unwrap();
        assert!(SvdDevice::load(directory.path()).is_err());

        #[cfg(unix)]
        {
            let device_path = Path::new("/dev/null");
            if device_path.exists() {
                assert!(SvdDevice::load(device_path).is_err());
            }
        }

        let oversized = directory.path().join("oversized.svd");
        let file = std::fs::File::create(&oversized).unwrap();
        file.set_len(MAX_SVD_BYTES + 1).unwrap();
        assert!(SvdDevice::load(&oversized).is_err());
    }
    #[test]
    fn inherited_register_rules_protect_unnamed_bits_and_field_arrays() {
        for (rule, current, expected) in [("oneToClear", 0xffu32, 4), ("zeroToClear", 0, 0xfb)] {
            let xml = format!(
                r#"<device><name>D</name><access>read-only</access><size>8</size>
              <peripherals><peripheral><name>P</name><baseAddress>0</baseAddress><registers>
                <register><name>STATUS</name><addressOffset>0</addressOffset><access>read-write</access>
                <modifiedWriteValues>{rule}</modifiedWriteValues><fields><field><name>F%s</name>
                <dim>3</dim><dimIncrement>1</dimIncrement><bitOffset>0</bitOffset><bitWidth>1</bitWidth>
                </field></fields></register>
                <register derivedFrom="STATUS"><name>COPY</name><addressOffset>1</addressOffset></register>
                <register><name>LOCK</name><addressOffset>2</addressOffset></register>
              </registers></peripheral></peripherals></device>"#
            );
            let device = SvdDevice::parse(&xml).unwrap();
            let copy = device.resolve_register("P.COPY").unwrap();
            assert_eq!(copy.size_bits, 8);
            assert_eq!(
                device.resolve_register("P.LOCK").unwrap().access,
                FieldAccess::ReadOnly
            );
            assert_eq!(copy.fields[2].lsb, 2);
            let bit = u32::from(rule == "oneToClear");
            assert_eq!(
                device
                    .apply_field_writes(&copy, current, &[("F2".into(), bit)])
                    .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn rmw_preserves_unmentioned_sticky_fields() {
        let device = SvdDevice::parse(
            r#"
            <device><name>Sticky</name><peripherals>
              <peripheral><name>IRQ</name><baseAddress>0x40000000</baseAddress><registers>
                <register><name>STATUS</name><addressOffset>0</addressOffset><fields>
                  <field><name>ENABLE</name><lsb>0</lsb><msb>0</msb></field>
                  <field><name>PENDING</name><lsb>1</lsb><msb>1</msb>
                    <modifiedWriteValues>oneToClear</modifiedWriteValues></field>
                </fields></register>
              </registers></peripheral>
            </peripherals></device>
            "#,
        )
        .unwrap();
        let register = device.resolve_register("IRQ.STATUS").unwrap();
        let written = device
            .apply_field_writes(&register, 0xffff_ffff, &[("ENABLE".into(), 1)])
            .unwrap();
        assert_eq!(
            written & 0x2,
            0,
            "oneToClear sticky bit must be neutralized"
        );
        assert_eq!(written & 0x1, 1, "explicit field must still be applied");
    }
}
