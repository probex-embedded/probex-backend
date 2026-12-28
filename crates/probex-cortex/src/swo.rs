// SPDX-License-Identifier: BSD-3-Clause
//! Execute bundled DFP TraceStart in the HPScript VM with a restricted SWD host.
//! Each reversible edit retains its AP and bus width through restoration.
mod clock;
mod context;
mod legacy;
mod sequence;
mod wire;
use crate::{
    catalog::{Catalog, Device},
    debug_mcu::Core,
};
use probex_core::{swo_target, ProberError, Session, SwoDriver};
use probex_script::{Host, Script};
use sequence::Sequence;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use wire::Wire;

#[derive(Debug, Clone, Deserialize)]
pub struct Selection {
    pub vendor: String,
    pub device: String,
    pub processor: Option<String>,
    pub ap: u8,
    pub clock: u32,
}
#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct Field {
    pub ap: u8,
    pub width: u8,
    pub address: u32,
    pub mask: u32,
    pub value: u32,
}

fn core(d: &Device) -> Option<Core> {
    [Core::M3, Core::M4, Core::M7, Core::M33]
        .into_iter()
        .find(|c| c.name() == d.core)
}
/// Hint for the clock entry label. Only prepare() admits a concrete sequence.
pub fn clock_label(d: &Device) -> Option<&'static str> {
    let source = d.script.as_ref()?.as_ref().ok()?;
    if source.contains("PERI_PCLK_GROUP7_DIV_CMD") {
        return Some("PERI_PCLK GR7");
    }
    match d.vendor.as_str() {
        "Microchip" if source.contains("TracePCK3") => Some("MCK"),
        "Infineon"
            if source.contains("PERI_PCLK_GROUP0_DIV_CMD")
                || source.contains("HSIOM_PRT1_PORT_SEL0") =>
        {
            Some("PERI_PCLK GR0")
        }
        _ => None,
    }
}
pub fn candidate(d: &Device) -> bool {
    core(d).is_some()
        && d.debug_route(d.ap).is_ok()
        && (sequence::overlay(d).is_some()
            || d.apv2.is_some()
            || d.script
                .as_ref()
                .and_then(|v| v.as_ref().ok())
                .is_some_and(|s| s.contains("U64 DFP_TraceStart(")))
}

/// Catalog visibility is stricter than discovery. Compile each shared route
/// once per catalog export. Live preview still validates the actual clocks.
#[derive(Default)]
pub struct Availability<'a> {
    routes: BTreeMap<(&'a str, &'a str, u8, &'a str, bool, bool), bool>,
}

impl<'a> Availability<'a> {
    pub fn supports(&mut self, d: &'a Device) -> bool {
        if !candidate(d) {
            return false;
        }
        let key = (
            d.vendor.as_str(),
            d.script_file.as_deref().unwrap_or(&d.name),
            d.ap,
            d.core.as_str(),
            sequence::overlay(d).is_some(),
            d.apv2.is_some(),
        );
        *self
            .routes
            .entry(key)
            .or_insert_with(|| DfpSwo::prepare(d, 48_000_000, 2_000_000).is_ok())
    }
}

type Result<T> = std::result::Result<T, String>;
#[derive(Clone, Copy)]
struct Port {
    apid: i64,
    ap: u8,
    base: Option<u64>,
}
impl Port {
    fn trace_start(self, script: &Script, host: &mut dyn Host) -> Result<i64> {
        if script.has("DfpTraceStart") {
            script.run_with_host("DfpTraceStart", &[], host, &mut None)
        } else {
            // Older catalog scripts use the legacy selector. AccessEx must
            // still match the full selected component address.
            script.run_with_host(
                "DFP_TraceStart",
                &[0, self.ap.into(), self.apid, 0],
                host,
                &mut None,
            )
        }
    }
    fn access(self, name: &str, args: &[i64]) -> Result<(bool, u32, u32, Bus)> {
        let (op, ap, a, v) = match (name, args, self.base) {
            ("PROBEX_DFP_Access", [op, 0, ap, 0, a, v], None)
            | ("PROBEX_DFP_AccessEx", [op, 0, ap, 5, 0, a, v], None) => {
                (*op, u8::try_from(*ap).map_err(|_| "Invalid APSEL")?, *a, *v)
            }
            ("PROBEX_DFP_AccessEx", [op, 0, ap, 6, 0, a, v], Some(base)) if *ap as u64 == base => {
                (*op, self.ap, *a, *v)
            }
            ("PROBEX_DFP_AccessEx", _, _) => {
                return Err("Unresolved or different ADIv6 trace route".into())
            }
            _ => return Err(format!("Unsupported DFP trace operation {name}")),
        };
        let address = u32::try_from(a).map_err(|_| "Invalid trace address")?;
        let width = match op {
            4 | 5 => 8,
            6 | 7 => 16,
            8 | 9 => 32,
            _ => return Err("Expected a scalar memory operation".into()),
        };
        // A shared debug control register may be on a system AP while
        // the core's ITM, TPIU, authentication and GPIO stay on its own AP.
        if ap != self.ap && !(ap == 0 && matches!(address, 0xe0042004 | 0xe0044004)) {
            return Err(format!("Unsupported cross-AP trace register {address:#x}"));
        }
        if address % (u32::from(width) / 8) != 0 || (width != 32 && address >= 0xe0000000) {
            return Err("Invalid trace access width or alignment".into());
        }
        let bus = Bus { ap, width };
        Ok((op % 2 == 0, address, v as u32 & bus.mask(), bus))
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Bus {
    ap: u8,
    width: u8,
}
impl Bus {
    fn mask(self) -> u32 {
        u32::MAX >> (32 - self.width)
    }
}
impl Field {
    fn bus(&self) -> Bus {
        Bus {
            ap: self.ap,
            width: self.width,
        }
    }
}
const AUTH: u32 = 0xe000efb8;
struct Model {
    auth: bool,
    port: Port,
    seed: u32,
    buses: BTreeMap<u32, Bus>,
    values: BTreeMap<u32, u32>,
    reads: BTreeSet<u32>,
    writes: Vec<u32>,
}
impl Model {
    fn new(port: Port, seed: u32) -> Self {
        Self {
            port,
            seed,
            auth: false,
            buses: BTreeMap::new(),
            values: BTreeMap::new(),
            reads: BTreeSet::new(),
            writes: vec![],
        }
    }
    fn get(&self, a: u32) -> u32 {
        self.values.get(&a).copied().unwrap_or(self.seed)
    }
}
impl Host for Model {
    fn report(&mut self, _: &str, _: Option<u32>) -> Result<()> {
        Ok(())
    }
    fn call(&mut self, name: &str, args: &[i64]) -> Result<i64> {
        match (name, args) {
            ("PROBEX_DFP_Protocol", [flags]) => Ok((flags & !0xffff) | 2),
            _ => {
                let (read, a, val, bus) = self.port.access(name, args)?;
                if read && a == AUTH {
                    self.auth = true;
                    return Ok(0xf0);
                }
                if !((0x40000000..0x60000000).contains(&a) || matches!(a, 0xe0042004 | 0xe0044004))
                {
                    return Err(format!("Unsupported DFP trace register {a:#x}"));
                }
                if self.buses.insert(a, bus).is_some_and(|b| b != bus) {
                    return Err("Trace AP or width changed".into());
                }
                if read {
                    self.reads.insert(a);
                    return Ok((self.get(a) & bus.mask()).into());
                }
                if !self.reads.remove(&a) || self.writes.contains(&a) || self.writes.len() >= 32 {
                    return Err(format!(
                        "Trace write requires one reversible read/modify/write at {a:#x}"
                    ));
                }
                self.writes.push(a);
                self.values.insert(a, val);
                Ok(0)
            }
        }
    }
}

fn simulate(script: &Script, port: Port, seed: u32) -> Result<Model> {
    let mut model = Model::new(port, seed);
    if port.trace_start(script, &mut model)? != 0 {
        return Err("DFP TraceStart failed".into());
    }
    Ok(model)
}

// Infer a candidate projection on a shadow register file. The live VM must
// independently reproduce each masked value before it can be committed.
fn plan(script: &Script, port: Port) -> Result<Vec<Field>> {
    let zero = simulate(script, port, 0)?;
    let ones = simulate(script, port, u32::MAX)?;
    let mut fields = Vec::new();
    for &a in zero.writes.iter().chain(&ones.writes) {
        if fields.iter().any(|f: &Field| f.address == a) {
            continue;
        }
        let bus = zero
            .buses
            .get(&a)
            .or_else(|| ones.buses.get(&a))
            .copied()
            .ok_or("Missing trace route")?;
        if [&zero, &ones]
            .iter()
            .any(|m| m.buses.get(&a).is_some_and(|b| *b != bus))
        {
            return Err("Inconsistent trace bus".into());
        }
        let value = zero.get(a);
        let mask = (value | !ones.get(a)) & bus.mask();
        if value & !ones.get(a) != 0 || mask == bus.mask() || mask == 0 {
            return Err(format!("Non-masked trace write at {a:#x}"));
        }
        fields.push(Field {
            ap: bus.ap,
            width: bus.width,
            address: a,
            mask,
            value,
        });
    }
    for (i, f) in fields.iter().enumerate() {
        let end = |x: &Field| x.address + u32::from(x.width) / 8;
        if fields[..i]
            .iter()
            .any(|g| g.address < end(f) && f.address < end(g))
        {
            return Err("Overlapping trace edits".into());
        }
    }
    if fields.is_empty() {
        return Err("DFP has no SWO pin or clock setup".into());
    }
    for seed in [0x55555555, 0xaaaaaaaa, 0x31abc0de] {
        let m = simulate(script, port, seed)?;
        if fields.iter().any(|f| {
            m.buses.get(&f.address).is_some_and(|b| *b != f.bus())
                || m.get(f.address) & f.bus().mask() != (seed & f.bus().mask() & !f.mask) | f.value
        }) || m
            .writes
            .iter()
            .any(|a| !fields.iter().any(|f| f.address == *a))
        {
            return Err("DFP trace path depends on register contents".into());
        }
    }
    Ok(fields)
}

pub struct DfpSwo {
    hz: u32,
    ap: u8,
    core: Core,
    baud: u32,
    div: u32,
    route: Option<crate::apv2::Route>,
    script: Option<(Script, Port)>,
    sequence: Sequence,
    active: bool,
    clock: Option<clock::Clock>,
    mapping: Option<context::Mapping>,
    checks: Vec<[u32; 4]>,
    fields: Vec<Field>,
    undo: Vec<swo_target::Edit>,
}
impl Selection {
    pub fn prepare(&self, baud: u32, hz: u32) -> Result<DfpSwo> {
        let catalog = Catalog::bundled_shared();
        let mut found = catalog.devices.iter().filter(|d| {
            d.vendor == self.vendor
                && d.name == self.device
                && d.ap == self.ap
                && d.processor == self.processor
        });
        let d = found.next().ok_or("Missing bundled DFP trace target")?;
        if found.next().is_some() {
            return Err("Ambiguous DFP target".into());
        }
        if hz == 0 {
            return Err("Invalid SWD clock".into());
        }
        let mut route = DfpSwo::prepare(d, self.clock, baud)?;
        route.hz = hz;
        Ok(route)
    }
}
impl DfpSwo {
    fn prepare(d: &Device, clock: u32, baud: u32) -> Result<Self> {
        if !candidate(d) || baud < 10_000 || clock == 0 || clock % baud != 0 {
            return Err("Need a supported SWO sequence and exact TPIU divisor".into());
        }
        // This driver only emits SWD commands. Secure mappings are checked
        // against DAUTHSTATUS before the first write and before restoration.
        let mut route = d.debug_route(d.ap)?;
        let mut managed = None;
        let (script, sequence, fields, div) = if let Some(src) = sequence::overlay(d) {
            let (seq, fields, div) = Sequence::compile(src, clock, baud, d.ap)?;
            (None, seq, fields, div)
        } else if d.script.as_ref().is_some_and(|s| s.is_err()) {
            return Err("Invalid catalog trace script".into());
        } else if route.is_some()
            && !d
                .script
                .as_ref()
                .and_then(|s| s.as_ref().ok())
                .is_some_and(|s| s.contains("U64 DFP_TraceStart("))
        {
            // Only CoreSight configuration. Caller must confirm external routing.
            (None, Sequence::default(), vec![], clock / baud)
        } else {
            let mut script = d.default_script()?.ok_or("Missing DFP script")?;
            let port = Port {
                apid: legacy::resolve(d, &script, &mut route)?,
                ap: d.ap,
                base: route.map(|r| r.base),
            };
            let mut bound = script.clone();
            bound.program.bind_swo(clock, baud)?;
            if let Some(plan) = clock::Clock::compile(d, &bound, port, clock / baud)? {
                if (clock / baud) % plan.divisor != 0 {
                    return Err(format!(
                        "{} requires an exact divisor after /{}",
                        plan.source, plan.divisor
                    ));
                }
                let div = clock / baud / plan.divisor;
                let fields = plan.fields(d.ap);
                managed = Some(plan);
                (None, Sequence::default(), fields, div)
            } else {
                let unconditional = !simulate(&script, port, 0)?.writes.is_empty()
                    || !simulate(&script, port, u32::MAX)?.writes.is_empty();
                if unconditional && !script.has("DFP_TraceStop") {
                    return Err("DFP writes without an enabled SWO sink".into());
                }
                script = bound;
                let fields = plan(&script, port)?;
                if unconditional {
                    // Fixed SWO pin mux scripts may have identical start and stop
                    // sequences. Require a matching, reversible single-bit pair.
                    if fields.len() != 2
                        || fields[0].mask != fields[1].mask
                        || !fields[0].mask.is_power_of_two()
                        || fields[0].bus() != fields[1].bus()
                        || fields[0].value == fields[1].value
                        || fields
                            .iter()
                            .any(|f| f.address >= 0x60000000 || f.ap != port.ap)
                    {
                        return Err("Unqualified unconditional trace writes".into());
                    }
                    for seed in [0, u32::MAX, 0x55555555, 0xaaaaaaaa] {
                        let mut stop = Model::new(port, seed);
                        if script.run_with_host(
                            "DFP_TraceStop",
                            &[0, port.ap.into(), port.apid, 0],
                            &mut stop,
                            &mut None,
                        )? != 0
                        {
                            return Err("Invalid fixed trace mux".into());
                        }
                        let start = simulate(&script, port, seed)?;
                        if stop.values != start.values
                            || stop.buses != start.buses
                            || stop.writes != start.writes
                        {
                            return Err("Ambiguous fixed trace mux".into());
                        }
                    }
                }
                (
                    Some((script, port)),
                    Sequence::default(),
                    fields,
                    clock / baud,
                )
            }
        };
        if !(1..=8192).contains(&div) {
            return Err("Invalid TPIU divisor".into());
        }
        let mut checks = sequence.preflight();
        if let Some(c) = &managed {
            checks.extend(c.preflight())
        }
        if route.and_then(|r| r.debug_state()).is_some() {
            checks.insert(0, [AUTH, 0x30, 0x30, 0x30]);
        }
        if let Some((script, port)) = &script {
            if simulate(script, *port, 0)?.auth {
                checks.push([AUTH, 0xf0, 0xf0, 0xf0])
            }
        }
        Ok(Self {
            checks,
            hz: 0,
            ap: d.ap,
            core: core(d).unwrap(),
            baud,
            div,
            route,
            sequence,
            active: false,
            clock: managed,
            mapping: None,
            script,
            fields,
            undo: vec![],
        })
    }
    pub fn clock_input(&self) -> Option<(&'static str, u32)> {
        self.clock.as_ref().map(|c| (c.source, c.divisor))
    }
    fn pending(&self) -> bool {
        !self.undo.is_empty() || self.clock.as_ref().is_some_and(clock::Clock::pending)
    }
    pub fn apv2_base(&self) -> Option<u64> {
        self.route.map(|r| r.base)
    }
    pub fn checks(&self) -> &[[u32; 4]] {
        &self.checks
    }
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }
}

trait Words {
    fn register(&mut self, _offset: u32, _value: Option<u32>) -> Result<u32> {
        Err("No AP register transport".into())
    }
    fn read(&mut self, address: u32) -> Result<u32>;
    fn write(&mut self, address: u32, value: u32) -> Result<()>;
}
fn apply(
    io: &mut dyn Words,
    undo: &mut Vec<swo_target::Edit>,
    edit: swo_target::Edit,
) -> Result<()> {
    apply_alias(io, undo, edit, None)
}
fn apply_alias(
    io: &mut dyn Words,
    undo: &mut Vec<swo_target::Edit>,
    edit: swo_target::Edit,
    alias: Option<u32>,
) -> Result<()> {
    let a = edit.address;
    let current = io.read(a)?;
    if current != edit.before {
        return Err(format!("Trace register changed before write at {a:#x}"));
    }
    if current == edit.after {
        return Ok(());
    }
    let (after, mask) = (edit.after, edit.mask);
    undo.push(edit);
    if let Some(set) = alias {
        io.write(set, mask)?
    } else {
        io.write(a, after)?
    }
    if (io.read(a)? ^ after) & mask != 0 {
        return Err(format!("Trace write failed at {a:#x}"));
    }
    Ok(())
}
struct Live<'a> {
    io: &'a mut dyn Words,
    port: Port,
    fields: &'a [Field],
    reads: BTreeMap<u32, u32>,
    written: BTreeSet<u32>,
    undo: &'a mut Vec<swo_target::Edit>,
}
impl Host for Live<'_> {
    fn report(&mut self, _: &str, _: Option<u32>) -> Result<()> {
        Ok(())
    }
    fn call(&mut self, name: &str, args: &[i64]) -> Result<i64> {
        match (name, args) {
            ("PROBEX_DFP_Protocol", [flags]) => Ok((flags & !0xffff) | 2),
            _ => {
                let (read, address, val, bus) = self.port.access(name, args)?;
                if read && address == AUTH {
                    let auth = self.io.read(AUTH)?;
                    if auth == u32::MAX || auth & 0xf0 != 0xf0 {
                        return Err("DFP secure trace route unavailable".into());
                    }
                    return Ok(auth.into());
                }
                let field = self
                    .fields
                    .iter()
                    .find(|f| f.address == address && f.bus() == bus)
                    .ok_or("Unplanned trace access")?;
                if read {
                    let v = self.io.read(address)?;
                    if v == u32::MAX
                        || (address == 0xe0042004 && v & 0xe0 != 0)
                        || (address == 0xe0044004 && v & 0xf0 != 0)
                    {
                        return Err(format!("Trace routing busy or unreadable at {address:#x}"));
                    }
                    self.reads.insert(address, v);
                    return Ok(v.into());
                }
                let before = self.reads.remove(&address).ok_or("Unpaired trace write")?;
                let after = val;
                if after != ((before & !field.mask) | field.value) || !self.written.insert(address)
                {
                    return Err("TraceStart changed its write plan".into());
                }
                apply(
                    self.io,
                    self.undo,
                    swo_target::Edit {
                        name: "DFP TraceStart".into(),
                        address,
                        mask: field.mask,
                        before,
                        after,
                    },
                )?;
                Ok(0)
            }
        }
    }
}
const DHCSR: u32 = 0xe000edf0;
const DEMCR: u32 = 0xe000edfc;
const TCR: u32 = 0xe0000e80;
const TER: u32 = 0xe0000e00;
impl DfpSwo {
    fn setup(&mut self, io: &mut dyn Words, baud: u32) -> Result<()> {
        if self.clock.as_ref().is_some_and(clock::Clock::contextual) {
            let mut mapping = None;
            let result = context::run(io, &mut mapping, |scope| self.setup_words(scope, baud));
            self.mapping = mapping;
            return result;
        }
        self.setup_words(io, baud)
    }
    fn setup_words(&mut self, io: &mut dyn Words, baud: u32) -> Result<()> {
        if self.baud != baud || !self.core.matches(io.read(0xe000ed00)?) {
            return Err("Trace target or receiver changed".into());
        }
        for &[a, m, l, h] in &self.checks {
            let v = io.read(a)?;
            if v == u32::MAX || !(l..=h).contains(&(v & m)) {
                return Err(format!("Trace preflight failed at {a:#x}"));
            }
        }
        let _baseline = io.read(DHCSR)?;
        self.sequence.execute(false, io, &mut self.undo)?;
        if let Some(gate) = swo_target::trace_gate(io.read(DEMCR)?)? {
            apply(io, &mut self.undo, gate)?
        }
        if io.read(TCR)? & 0x800c1f != 0 || io.read(TER)? != 0 || io.read(0xe0000fb4)? & 2 != 0 {
            return Err("ITM busy or locked".into());
        }
        if let Some(c) = &mut self.clock {
            c.start(io, &mut self.undo)?
        }
        if let Some((script, port)) = &self.script {
            let mut host = Live {
                io,
                port: *port,
                fields: &self.fields,
                undo: &mut self.undo,
                reads: BTreeMap::new(),
                written: BTreeSet::new(),
            };
            if port.trace_start(script, &mut host)? != 0 {
                return Err("TraceStart failed".into());
            }
            for field in &self.fields {
                if io.read(field.address)? & field.mask != field.value {
                    return Err("Incomplete DFP trace route".into());
                }
            }
        }
        let snapshot = swo_target::Snapshot {
            demcr: io.read(DEMCR)?,
            dbg_cr: 0,
            acpr: io.read(0xe0040010)?,
            sppr: io.read(0xe00400f0)?,
            ffcr: io.read(0xe0040304)?,
            tcr: io.read(TCR)?,
            ter: io.read(TER)?,
            lsr: io.read(0xe0000fb4)?,
            devid: io.read(0xe0040fc8)?,
        };
        let mut edits = swo_target::coresight_edits(snapshot, self.div)?;
        // Enable port 0 last so rollback disables it before waiting for ITM.
        edits.sort_by_key(|e| e.address == TER);
        let late = edits.partition_point(|e| !matches!(e.address, TCR | TER));
        let enables = edits.split_off(late);
        for edit in edits {
            apply(io, &mut self.undo, edit)?
        }
        self.sequence.execute(true, io, &mut self.undo)?;
        for edit in enables {
            apply(io, &mut self.undo, edit)?
        }
        self.active = true;
        Ok(())
    }
    fn rollback(self, io: &mut dyn Words) -> Result<()> {
        if !self.pending() {
            return Ok(());
        }
        if self.mapping.is_some() {
            let mut mapping = self.mapping;
            return context::run(io, &mut mapping, |scope| self.rollback_words(scope));
        }
        self.rollback_words(io)
    }
    fn rollback_words(self, io: &mut dyn Words) -> Result<()> {
        if io.read(DHCSR)? & (1 << 25) != 0 {
            return Err("Target reset during SWO".into());
        }
        for &[a, m, low, high] in &self.checks {
            if a == AUTH {
                let word = io.read(a)?;
                if word == u32::MAX || !(low..=high).contains(&(word & m)) {
                    return Err("Trace debug authorization changed".into());
                }
            }
        }
        if self.active {
            self.sequence.verify(io)?;
            if let Some(c) = &self.clock {
                c.verify(io)?
            }
        }
        // Undo exactly the attempted prefix, including an unacknowledged write.
        // TraceStop alone cannot recover the application's original pin mux.
        for edit in self.undo.into_iter().rev() {
            let a = edit.address;
            if a == TCR {
                let mut polls = 0;
                while io.read(a)? & (1 << 23) != 0 {
                    polls += 1;
                    if polls == 100 {
                        return Err("ITM still busy".into());
                    }
                }
            }
            let now = io.read(a)?;
            let mask = edit.mask;
            if now == u32::MAX {
                return Err(format!("Unreadable trace register at {a:#x}"));
            }
            if now & mask == edit.before & mask {
                continue;
            }
            if (now ^ edit.after) & mask != 0 {
                return Err(format!("Trace field changed at {a:#x}"));
            }
            if let Some(clear) = self.sequence.clear_alias(a) {
                io.write(clear, mask)?
            } else {
                io.write(a, (now & !mask) | (edit.before & mask))?
            }
            if (io.read(a)? ^ edit.before) & mask != 0 {
                return Err(format!("Trace rollback failed at {a:#x}"));
            }
        }
        if let Some(c) = &self.clock {
            c.restore(io)?
        }
        Ok(())
    }
}
impl SwoDriver for DfpSwo {
    fn configure(&mut self, s: &mut Session, baud: u32) -> std::result::Result<(), ProberError> {
        let buses = self.fields.iter().map(|f| (f.address, f.bus())).collect();
        let mut io = Wire(s, self.ap, self.hz, self.route, buses);
        io.verify().map_err(ProberError::Protocol)?;
        self.setup(&mut io, baud).map_err(ProberError::Protocol)
    }
    fn restore(self, s: &mut Session) -> std::result::Result<(), ProberError> {
        let buses = self.fields.iter().map(|f| (f.address, f.bus())).collect();
        let mut io = Wire(s, self.ap, self.hz, self.route, buses);
        if self.pending() {
            io.verify().map_err(ProberError::Protocol)?;
        }
        self.rollback(&mut io).map_err(ProberError::Protocol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Mock {
        regs: BTreeMap<u32, u32>,
        writes: usize,
        fail: usize,
        never_ready: bool,
        fault: Option<(u32, u32)>,
        csw: u32,
        tar: u32,
    }
    impl Words for Mock {
        fn register(&mut self, offset: u32, v: Option<u32>) -> Result<u32> {
            let result = match (offset, v) {
                (0xdfc, None) => Ok(0x10005),
                (0xd00, None) => Ok(self.csw),
                (0xd00, Some(v)) => {
                    self.csw = v;
                    Ok(0)
                }
                (0xd04, None) => Ok(self.tar),
                (0xd04, Some(v)) => {
                    self.tar = v;
                    Ok(0)
                }
                (0xd0c, None) => self.read(self.tar),
                (0xd0c, Some(v)) => self.write(self.tar, v).map(|_| 0),
                _ => Err("Unexpected AP transfer".into()),
            };
            if self.fault == Some((offset, v.unwrap_or(self.tar))) {
                self.fault = None;
                return Err("AP fault".into());
            }
            result
        }

        fn read(&mut self, a: u32) -> Result<u32> {
            if self.never_ready && a == 0x400e0668 {
                return Ok(0);
            }
            Ok(self.regs.get(&a).copied().unwrap_or(0))
        }
        fn write(&mut self, a: u32, v: u32) -> Result<()> {
            match a {
                0x400e06e4 => {
                    assert_eq!(v & !1, 0x504d4300);
                    self.regs.insert(a, v & 1);
                }
                0x400e0600 | 0x400e0604 => {
                    assert_eq!(self.regs[&0x400e06e4], 0);
                    assert_eq!(v, 1 << 11);
                    for reg in [0x400e0608, 0x400e0668] {
                        let word = self.regs.entry(reg).or_default();
                        if a == 0x400e0600 {
                            *word |= v
                        } else {
                            *word &= !v
                        }
                    }
                }
                0x400e064c => {
                    assert_eq!(self.regs[&0x400e06e4], 0);
                    assert_eq!(self.regs[&0x400e0608] & 0x800, 0);
                    self.regs.insert(a, v);
                }
                0x4204e000 | 0x5204e000 => {
                    let div = self.regs.entry(a + 0x1800).or_default();
                    match v {
                        0x83ff0200 => *div |= 1,
                        0x40000200 => *div &= !1,
                        _ => panic!("unexpected clock command"),
                    }
                }
                0x42040000 | 0x40040000 => {
                    let div = self.regs.entry(a + 0x1c00).or_default();
                    match v {
                        0x83ff0300 => *div |= 1,
                        0x40000300 => *div &= !1,
                        _ => panic!("bad divider command"),
                    }
                }
                0x42041c00 | 0x40041c00 => {
                    assert_eq!(self.regs[&a] & 1, 0);
                    self.regs.insert(a, v);
                }
                0x50000220 => *self.regs.entry(0x50000200).or_default() |= v,
                0x50000240 => *self.regs.entry(0x50000200).or_default() &= !v,
                _ => {
                    self.regs.insert(a, v);
                }
            }
            self.writes += 1;
            if self.writes == self.fail {
                return Err("lost write ACK".into());
            }
            Ok(())
        }
    }
    fn exercise(d: &Device, baud: u32, fail: usize) -> Result<usize> {
        let mut driver = DfpSwo::prepare(d, 48_000_000, baud)?;
        let mut io = Mock {
            fail,
            ..Default::default()
        };
        io.regs.insert(
            0xe000ed00,
            match driver.core {
                Core::M3 => 0x410fc231,
                Core::M4 => 0x410fc241,
                Core::M33 => 0x410fd214,
                _ => 0x410fc271,
            },
        );
        io.regs.insert(0xe0040fc8, 0x800);
        for f in driver.fields() {
            io.regs.insert(
                f.address,
                (if f.width == 32 { 0x5a5a0000 } else { 0x5a }) & f.bus().mask() & !f.mask,
            );
        }
        if sequence::overlay(d).is_some() {
            io.regs.extend([
                (0x50000ffc, 0x5209a0),
                (0x50000268, 7),
                (0x50000308, 0x40000000),
                (0x50116088, 0x100),
            ]);
        }
        io.regs.insert(AUTH, 0xf0);
        if io.regs.contains_key(&0xe0044004) {
            io.regs.insert(0xe0044004, 0);
        }
        if let Some((source, _)) = driver.clock_input() {
            if source == "MCK" {
                io.regs.extend([
                    (0x400e06e4, 1),
                    (0x400e064c, 0x123),
                    (0x400e0608, 0x100),
                    (0x400e0668, 0x100),
                ]);
            } else if source == "PERI_PCLK GR7" {
                io.csw = 0x43800052;
                io.tar = 0x21000004;
                io.regs.extend([
                    (0x52025000, 0x4204e000),
                    (0x52026000, 12 << 24),
                    (0x52021000, 4),
                    (0x52022000, 1),
                    (0x4204f800, 0x1238),
                    (0x4204ec00, 0x3ff),
                    (0xe0088000, 0x300),
                ]);
            } else if io.regs.contains_key(&0x40041c00) {
                io.regs.extend([
                    (0x40041c00, 0x1238),
                    (0x40040c00, 0x3ff),
                    (0x40400010, 0x19181700),
                    (0x404100c4, 0xabcde008),
                    (0x40410080, 0xff),
                ]);
            } else {
                io.regs.extend([
                    (0x42041c00, 0x1238),
                    (0x42040c00, 0x3ff),
                    (0xe0088000, 0x300),
                ]);
            }
        }
        let before = io.regs.clone();
        let ap = (io.csw, io.tar);
        let r = driver.setup(&mut io, baud);
        assert_eq!(ap, (io.csw, io.tar));
        let count = io.writes;
        if fail == 0 {
            r?;
            assert_eq!(io.read(0xe0040010)?, driver.div - 1);
            if let Some(c) = &driver.clock {
                c.verify(&mut io)?;
                if io.regs.contains_key(&0x40400010) {
                    assert_eq!(io.regs[&0x40400010], 0x1918171d);
                    assert_eq!(io.regs[&0x404100c4], 0xabcde006);
                    assert_eq!(io.regs[&0x40410080], 0xff);
                }
            }
            if let Some(wp) = io.regs.get(&0x400e06e4) {
                assert_eq!(*wp, 1)
            }
            assert_eq!(io.read(TER)?, 1);
        } else {
            assert_eq!(r.unwrap_err(), "lost write ACK")
        }
        driver.rollback(&mut io)?;
        assert_eq!(ap, (io.csw, io.tar));
        for (a, v) in io.regs {
            assert_eq!(
                v,
                before.get(&a).copied().unwrap_or(0),
                "{} at {a:x}",
                d.name
            )
        }
        Ok(count)
    }
    #[test]
    fn simulated_capture_and_lost_ack() {
        let catalog = Catalog::bundled_shared();
        for name in [
            "PSE812GMS2DFNC4",
            "CYW20829B0000",
            "ATSAME70J19",
            "PIC32CZ1038CA70064",
            "PSC3M3EDABQ1",
            "PSC3M6FDS2ACQ1",
            "MCXN947VDF",
            "STM32U535CBTx",
            "STM32H503CBTx",
            "MSP432P4011",
            "STM32L552CCTx",
            "CY8C6016BZI-F04",
            "STM32F401CB",
            "STM32F205RB",
        ] {
            let d = catalog
                .devices
                .iter()
                .find(|d| d.name == name && candidate(d))
                .unwrap();
            for baud in if name == "PSC3M6FDS2ACQ1" {
                [8_000_000, 2_000_000]
            } else {
                [8_000_000, 9_600_000]
            } {
                let n = exercise(d, baud, 0).unwrap();
                for fail in 1..=n {
                    exercise(d, baud, fail).unwrap();
                }
            }
        }
    }
    #[test]
    fn rejects_non_swo_and_unsafe_access() {
        let catalog = Catalog::bundled_shared();
        let d = catalog
            .devices
            .iter()
            .find(|d| d.name == "CY8C624ABZI-D44" && d.ap == 2)
            .unwrap();
        assert!(DfpSwo::prepare(d, 48_000_000, 2_000_000).is_err());
        let mut model = Model::new(
            Port {
                ap: 2,
                base: None,
                apid: 0,
            },
            0,
        );
        for args in [
            [9, 0, 2, 0, 0x40000000, 1],
            [8, 0, 1, 0, 0x40000000, 0],
            [8, 0, 2, 0, 0x20000000, 0],
            [8, 0, 2, 0, 0x40000001, 0],
        ] {
            assert!(model.call("PROBEX_DFP_Access", &args).is_err());
        }
        assert!(model.writes.is_empty());
    }
    #[test]
    fn converted_apv2_trace_uses_apid_not_selector() {
        let xml=roxmltree::Document::parse(r#"<device>
          <accessportV2 __apid="19" address="0x100003000"/>
          <debug __apid="19" __ap="3"/>
          <sequences><sequence name="TraceStart">
          <control if="__traceout &amp; 1"><block>Write32(0x40000004, Read32(0x40000004) | 0x40);</block></control>
          </sequence></sequences></device>"#).unwrap();
        let desc = crate::dfp::describe(&[xml.root_element()], None);
        let mut d = Catalog::bundled_shared()
            .devices
            .iter()
            .find(|d| d.name == "Pico2-RP2350")
            .unwrap()
            .clone();
        d.ap = 3;
        d.apv2 = desc.apv2;
        d.script = Some(Ok(desc.script.unwrap().unwrap().into()));
        let plan = DfpSwo::prepare(&d, 48_000_000, 8_000_000).unwrap();
        assert_eq!(plan.apv2_base(), Some(0x100003000));
        assert_eq!(
            plan.fields(),
            [Field {
                ap: 3,
                width: 32,
                address: 0x40000004,
                mask: 64,
                value: 64
            }]
        );
        exercise(&d, 8_000_000, 0).unwrap();
        d.apv2 = Some(crate::apv2::Mapping::Direct(crate::apv2::Route::direct(
            0, 0x3000,
        )));
        assert!(DfpSwo::prepare(&d, 48_000_000, 8_000_000).is_err());
    }
    #[test]
    fn secure_apv2_rejects_missing_authorization_before_writes() {
        let catalog = Catalog::bundled_shared();
        let d = catalog
            .devices
            .iter()
            .find(|d| d.name == "Pico2-RP2350")
            .unwrap();
        let mut driver = DfpSwo::prepare(d, 48_000_000, 8_000_000).unwrap();
        let mut io = Mock::default();
        io.regs.insert(0xe000ed00, 0x410fd214);
        for status in [0, 0x20, u32::MAX] {
            io.regs.insert(AUTH, status);
            assert!(driver
                .setup(&mut io, 8_000_000)
                .unwrap_err()
                .contains("preflight"));
            assert_eq!(io.writes, 0);
        }
    }
    #[test]
    fn trace_overlay_clocks_and_pin_rollback() {
        let catalog = Catalog::bundled_shared();
        let d = catalog
            .devices
            .iter()
            .find(|d| d.name == "MCXN947VDF" && candidate(d))
            .unwrap();
        let mut driver = DfpSwo::prepare(d, 150_000_000, 5_000_000).unwrap();
        assert_eq!(driver.div, 15);
        assert_eq!(
            driver
                .fields()
                .iter()
                .find(|f| f.address == 0x50000308)
                .unwrap()
                .value,
            1
        );
        for baud in [8_000_000, 9_600_000] {
            assert!(DfpSwo::prepare(d, 150_000_000, baud).is_err())
        }
        let mut io = Mock::default();
        io.regs.extend([
            (AUTH, 0xf0),
            (0xe000ed00, 0x410fd214),
            (0x50000ffc, 0x5209a0),
            (0x50000268, 7),
            (0x50000308, 0x40000000),
        ]);
        assert!(driver.setup(&mut io, 5_000_000).is_err());
        assert_eq!(io.writes, 1);
        driver.rollback(&mut io).unwrap();
        assert_eq!(io.read(0x50000200).unwrap(), 0);
    }
    fn ap_mock() -> Mock {
        let mut io = Mock {
            csw: 0x43800052,
            tar: 0x20000000,
            ..Default::default()
        };
        // Match region 33 to exercise the second attribute word.
        io.regs.extend([
            (0x52025084, 0x4204e000),
            (0x52026084, 12 << 24),
            (0x52021084, 4),
            (0x52022004, 0),
            (0x5204ec00, 123),
            (0x4204ec00, 456),
        ]);
        io
    }
    #[test]
    fn context_routes_and_rechecks_permissions() {
        let mut io = ap_mock();
        let mut saved = None;
        context::run(&mut io, &mut saved, |scope| {
            assert_eq!(scope.read(0x4204ec00)?, 123);
            scope.write(0x4204ec00, 42)
        })
        .unwrap();
        assert_eq!(io.regs[&0x5204ec00], 42);
        assert_eq!(io.regs[&0x4204ec00], 456);
        io.regs.insert(0x52022004, 2);
        assert!(context::run(&mut io, &mut saved, |_| panic!()).is_err());
        io.csw = 0x43000052;
        context::run(&mut io, &mut None, |scope| {
            assert_eq!(scope.read(0x4204ec00)?, 456);
            Ok(())
        })
        .unwrap();
        io.regs.insert(0x52022004, 0);
        assert!(context::run(&mut io, &mut None, |_| panic!()).is_err());
        assert_eq!((io.csw, io.tar), (0x43000052, 0x20000000));
    }
    #[test]
    fn context_denials_and_uncertain_transfers() {
        for (a, v) in [
            (0x52021084, 0),
            (0x52026084, 0),
            (0x52026084, 10 << 24),
            (0x52026084, u32::MAX),
        ] {
            let mut io = ap_mock();
            io.regs.insert(a, v);
            assert!(context::run(&mut io, &mut None, |_| panic!()).is_err());
            assert_eq!(io.writes, 0);
            assert_eq!((io.csw, io.tar), (0x43800052, 0x20000000));
        }
        for f in [
            (0xd00, 0x0b800042),
            (0xd0c, 0x52021084),
            (0xd04, 0x20000000),
            (0xd00, 0x43800052),
        ] {
            let mut io = ap_mock();
            io.fault = Some(f);
            assert!(context::run(&mut io, &mut None, |_| Ok(())).is_err());
            assert!(io.fault.is_none());
            assert_eq!((io.csw, io.tar), (0x43800052, 0x20000000));
        }
    }
    #[test]
    fn group7_exact_clock() {
        let cat = Catalog::bundled_shared();
        let d = cat
            .devices
            .iter()
            .find(|d| d.name == "PSE812GMS2DFNC4" && candidate(d))
            .unwrap();
        for (freq, baud, first, last) in [(56, 2, 7, 4), (48, 2, 8, 3), (48, 8, 6, 1)] {
            let plan = DfpSwo::prepare(d, freq * 1_000_000, baud * 1_000_000).unwrap();
            assert_eq!(plan.clock_input(), Some(("PERI_PCLK GR7", first)));
            assert_eq!(plan.div, last);
        }
    }
    #[test]
    fn command_guards_and_prescalers() {
        let catalog = Catalog::bundled_shared();
        let device = |n: &str| {
            catalog
                .devices
                .iter()
                .find(|d| d.name == n && candidate(d))
                .unwrap()
        };
        let psc = device("PSC3M6FDS2ACQ1");
        assert!(DfpSwo::prepare(psc, 48_000_000, 9_600_000).is_err());
        let plan = DfpSwo::prepare(psc, 48_000_000, 8_000_000).unwrap();
        assert_eq!(
            (plan.div, plan.clock_input()),
            (1, Some(("PERI_PCLK GR0", 6)))
        );
        let mut c = plan.clock.unwrap();
        let mut io = Mock::default();
        for (a, v) in [(0x42040000, 0x80000000), (0x42041c00, 1), (0xe0088000, 1)] {
            io.regs.insert(a, v);
            assert!(c.start(&mut io, &mut vec![]).is_err());
            io.regs.insert(a, 0);
            assert_eq!(io.writes, 0);
        }
        let mut pin = DfpSwo::prepare(device("CYW20829B0000"), 48_000_000, 8_000_000)
            .unwrap()
            .clock
            .unwrap();
        io.regs.insert(0x40400010, 5);
        assert!(pin.start(&mut io, &mut vec![]).is_err());
        assert_eq!(io.writes, 0);
        for lock in [0, 1] {
            let mut c = DfpSwo::prepare(device("ATSAME70J19"), 48_000_000, 8_000_000)
                .unwrap()
                .clock
                .unwrap();
            io.regs
                .extend([(0x400e06e4, lock), (0x400e0608, 0), (0x400e064c, 2)]);
            c.start(&mut io, &mut vec![]).unwrap();
            assert_eq!(io.regs[&0x400e06e4], lock);
            assert_eq!(io.regs[&0x400e064c], 4);
            c.restore(&mut io).unwrap();
            assert_eq!(io.regs[&0x400e06e4], lock);
            assert_eq!(io.regs[&0x400e064c], 2);
        }
    }
    #[test]
    fn pmc_timeout_and_restore_ack_loss() {
        let catalog = Catalog::bundled_shared();
        let d = catalog
            .devices
            .iter()
            .find(|d| d.name == "ATSAME70J19" && candidate(d))
            .unwrap();
        // Timeout during start, then lost disable or relock ACK during stop.
        for offset in [0, 2, 4] {
            let mut c = DfpSwo::prepare(d, 48_000_000, 8_000_000)
                .unwrap()
                .clock
                .unwrap();
            let mut io = Mock {
                never_ready: offset == 0,
                ..Default::default()
            };
            io.regs
                .extend([(0x400e06e4, 1), (0x400e0608, 0), (0x400e064c, 2)]);
            assert_eq!(c.start(&mut io, &mut vec![]).is_err(), offset == 0);
            assert_eq!(io.regs[&0x400e06e4], 1);
            io.fail = io.writes + offset;
            assert_eq!(c.restore(&mut io).is_err(), offset != 0);
            assert_eq!(io.regs[&0x400e06e4], 1);
            assert_eq!(io.regs[&0x400e0608], 0);
            assert_eq!(io.regs[&0x400e064c], 2);
        }
    }
    #[test]
    fn legacy_apid_is_resolved_without_running_attach() {
        let catalog = Catalog::bundled_shared();
        for name in ["PSC3M3EDABQ1", "PSE812GMS2DFNC4"] {
            let d = catalog
                .devices
                .iter()
                .find(|d| d.name == name && candidate(d))
                .unwrap();
            let mut route = d.debug_route(d.ap).unwrap();
            let script = d.default_script().unwrap().unwrap();
            assert_eq!(legacy::resolve(d, &script, &mut route).unwrap(), 1);
            assert_eq!(route.unwrap().base, 0xf0002000);
            DfpSwo::prepare(d, 48_000_000, 2_000_000).unwrap();
        }
    }
    #[test]
    fn bus_is_bound_to_each_field() {
        let catalog = Catalog::bundled_shared();
        for (name, addr, ap, width) in [
            ("STM32H503CBTx", 0xe0044004, 0, 32),
            ("MSP432P4011", 0x40004d2a, 0, 8),
        ] {
            let d = catalog
                .devices
                .iter()
                .find(|d| d.name == name && candidate(d))
                .unwrap();
            let driver = DfpSwo::prepare(d, 48_000_000, 2_000_000).unwrap();
            let f = driver.fields.iter().find(|f| f.address == addr).unwrap();
            assert_eq!((f.ap, f.width), (ap, width));
            assert!(driver
                .fields
                .iter()
                .filter(|f| f.address != addr)
                .all(|f| f.ap == d.ap));
        }
        let mut m = Model::new(
            Port {
                ap: 1,
                apid: 0,
                base: None,
            },
            0,
        );
        m.call("PROBEX_DFP_Access", &[8, 0, 0, 0, 0xe0044004, 0])
            .unwrap();
        assert!(m
            .call("PROBEX_DFP_Access", &[9, 0, 1, 0, 0xe0044004, 16])
            .is_err());
        m.call("PROBEX_DFP_Access", &[4, 0, 1, 0, 0x40000000, 0])
            .unwrap();
        assert!(m
            .call("PROBEX_DFP_Access", &[9, 0, 1, 0, 0x40000000, 16])
            .is_err());
        assert!(m.writes.is_empty());
    }
    #[test]
    fn bundled_swo_inventory() {
        let catalog = Catalog::bundled_shared();
        let mut availability = Availability::default();
        let mut scripts = BTreeMap::new();
        let mut ok = 0;
        let mut eligible = 0;
        for d in catalog.devices.iter().filter(|d| candidate(d)) {
            eligible += 1;
            let k = (
                d.script_file.as_deref().unwrap_or(&d.name),
                d.ap,
                d.core.as_str(),
                sequence::overlay(d).is_some(),
                d.apv2.is_some(),
            );
            let passed = *scripts.entry(k).or_insert_with(|| {
                let r = exercise(d, 2_000_000, 0);
                println!("{} AP{} {:?}", d.name, d.ap, r);
                r.is_ok()
            });
            assert_eq!(availability.supports(d), passed, "{}", d.name);
            if passed {
                ok += 1
            }
        }
        println!(
            "DFP SWO {ok}/{eligible} catalog rows, {}/{} script routes",
            scripts.values().filter(|v| **v).count(),
            scripts.len()
        );
        assert!(ok > 0);
    }
    #[test]
    #[ignore = "Per-device SWO audit, including all shared scripts"]
    fn catalog_details() {
        let catalog = Catalog::bundled_shared();
        let devices: Vec<_> = catalog.devices.iter().filter(|d| candidate(d)).collect();
        std::thread::scope(|scope| {
            for group in devices.chunks(devices.len().div_ceil(6).max(1)) {
                scope.spawn(move || {
                    for d in group {
                        let result = exercise(d, 2_000_000, 0);
                        if result.is_ok() {
                            let selection = Selection {
                                vendor: d.vendor.clone(),
                                device: d.name.clone(),
                                processor: d.processor.clone(),
                                ap: d.ap,
                                clock: 48_000_000,
                            };
                            selection.prepare(2_000_000, 20_000_000).unwrap();
                        }
                        println!(
                            "ROW\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                            d.vendor,
                            d.name,
                            d.processor.as_deref().unwrap_or(""),
                            d.ap,
                            d.core,
                            d.script_file.as_deref().unwrap_or(""),
                            result.err().unwrap_or_else(|| "OK".into())
                        );
                    }
                });
            }
        });
    }
}
