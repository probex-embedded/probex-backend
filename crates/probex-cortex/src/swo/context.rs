// SPDX-License-Identifier: BSD-3-Clause
//! Scoped APv2 word access. Never forward arbitrary script CSW or DP writes.
use super::*;
const CSW: u32 = 0xd00;
const TAR: u32 = 0xd04;
const DRW: u32 = 0xd0c;
const DEVICE: u32 = 1 << 6;
const SECURE: u32 = 1 << 23;
const NS: u32 = 1 << 30;
const CACHE: u32 = 0x0b000002;
const ATTR: u32 = 0x4b000037;
pub(super) const GROUP: u32 = 0x4204e000;
const ALIAS: u32 = 0x10000000;
const PPC: u32 = 0x52020000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Mapping {
    alias: u32,
    region: u32,
    view: u32,
    base: u32,
    size: u32,
}

struct Scope<'a> {
    io: &'a mut dyn Words,
    original: u32,
    tar: u32,
    current: u32,
    routes: BTreeMap<u32, (u32, u32)>,
}
impl Scope<'_> {
    fn select(&mut self, value: u32) -> Result<()> {
        if self.current != value {
            self.io.register(CSW, Some(value))?;
            let actual = self.io.register(CSW, None)?;
            if (actual ^ value) & (ATTR | DEVICE | SECURE) != 0 {
                return Err("AP rejected trace access attributes".into());
            }
            self.current = value;
        }
        Ok(())
    }
    fn transfer(&mut self, a: u32, v: Option<u32>, csw: u32) -> Result<u32> {
        self.select(csw)?;
        self.io.register(TAR, Some(a))?;
        self.io.register(DRW, v)
    }
    fn word(&mut self, a: u32, v: Option<u32>) -> Result<u32> {
        if let Some(&(physical, attributes)) = self.routes.get(&a) {
            self.transfer(physical, v, attributes)
        } else {
            self.transfer(a, v, (self.original & !0x37) | 2)
        }
    }
    fn restore(&mut self) -> Result<()> {
        let mut errors = vec![];
        for (reg, value) in [(TAR, self.tar), (CSW, self.original)] {
            for _ in 0..2 {
                let result = self
                    .io
                    .register(reg, Some(value))
                    .and_then(|_| self.io.register(reg, None));
                match result {
                    Ok(v) if v == value => break,
                    other => errors.push(format!("AP restore {reg:#x}: {other:?}")),
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join(", "))
        }
    }
}
impl Words for Scope<'_> {
    fn read(&mut self, a: u32) -> Result<u32> {
        self.word(a, None)
    }
    fn write(&mut self, a: u32, v: u32) -> Result<()> {
        self.word(a, Some(v)).map(|_| ())
    }
}

// Follow the pack's first matching region and PC2 selection. An absent
// region or failed metadata read is not evidence of secure access.
fn resolve(csw: u32, mut read: impl FnMut(u32) -> Result<u32>) -> Result<Mapping> {
    let view = if csw & SECURE != 0 { 0 } else { NS };
    let mut found = [None; 3];
    for i in 0..0x13f {
        let base = read(PPC + 0x5000 + i * 4)? & !3;
        let attr = read(PPC + 0x6000 + i * 4)?;
        if attr == u32::MAX {
            return Err("Unreadable PPC region".into());
        }
        let n = (attr >> 24) & 31;
        if n == 0 {
            continue;
        }
        for (slot, a) in found.iter_mut().zip([GROUP, GROUP + 0xc00, GROUP + 0x1800]) {
            if slot.is_none() && a >= base && u64::from(a - base) + 4 <= 2u64 << n {
                *slot = Some(i)
            }
        }
        if found.iter().all(Option::is_some) {
            if found[0] != found[1] || found[0] != found[2] {
                return Err("Split trace clock permissions".into());
            }
            if read(PPC + 0x1000 + i * 4)? & 4 == 0 {
                return Err("PPC denies PC2 trace access".into());
            }
            let alias = if read(PPC + 0x2000 + i / 32 * 4)? & (1 << (i % 32)) != 0 {
                0
            } else {
                ALIAS
            };
            if alias != 0 && view != 0 {
                return Err("Secure trace region unavailable".into());
            }
            return Ok(Mapping {
                region: i,
                base,
                size: n,
                alias,
                view,
            });
        }
    }
    Err("Missing trace clock region".into())
}
pub(super) fn run(
    io: &mut dyn Words,
    expected: &mut Option<Mapping>,
    action: impl FnOnce(&mut dyn Words) -> Result<()>,
) -> Result<()> {
    use crate::types::ApViewControl;
    if ApViewControl::from_idr(io.register(0xdfc, None)?)?.non_secure_mask() != NS {
        return Err("Unsupported trace AP view".into());
    }
    let original = io.register(CSW, None)?;
    if original == u32::MAX || original & DEVICE == 0 {
        return Err("Unavailable trace AP".into());
    }
    scoped(io, original, |scope| {
        let mapped = (original & !ATTR) | CACHE | if original & SECURE == 0 { NS } else { 0 };
        let mapping = resolve(original, |a| scope.transfer(a, None, mapped))?;
        if expected.is_some_and(|old| old != mapping) {
            return Err("Trace access context changed".into());
        }
        *expected = Some(mapping);
        for a in [GROUP, GROUP + 0xc00, GROUP + 0x1800] {
            scope.routes.insert(a, (a | mapping.alias, mapped));
        }
        action(scope)
    })
}

// A transaction owns the AP only for the duration of this callback.
// Routes are local to it. Neither capture nor concurrent reads inherit them.
fn scoped(
    io: &mut dyn Words,
    original: u32,
    action: impl FnOnce(&mut Scope<'_>) -> Result<()>,
) -> Result<()> {
    let tar = io.register(TAR, None)?;

    let mut scope = Scope {
        io,
        original,
        tar,
        current: original,
        routes: BTreeMap::new(),
    };
    let result = action(&mut scope);
    match (result, scope.restore()) {
        (r, Ok(())) => r,
        (Ok(()), Err(e)) => Err(e),
        (Err(e), Err(r)) => Err(format!("{e}; {r}")),
    }
}

// Shadow execution verifies both alias branches before lowering to a gate.
struct Capture {
    port: Port,
    csw: u32,
    alias: u32,
    seed: u32,
    ops: Vec<(u32, u32)>,
    step: usize,
}
impl Host for Capture {
    fn report(&mut self, _: &str, _: Option<u32>) -> Result<()> {
        Ok(())
    }
    fn call(&mut self, name: &str, args: &[i64]) -> Result<i64> {
        if let ("PROBEX_DFP_Protocol", [flags]) = (name, args) {
            return Ok((flags & !0xffff) | 2);
        }
        if name == "PROBEX_DFP_TimeUs" && args.is_empty() {
            return Ok(0);
        }
        let ("PROBEX_DFP_AccessEx", [op, 0, ap, 6, flag, a, v]) = (name, args) else {
            return Err(format!("Unsupported context operation {name}"));
        };
        if Some(*ap as u64) != self.port.base {
            return Err("Different trace AP".into());
        }
        let a = u32::try_from(*a).map_err(|_| "Invalid context address")?;
        let v = u32::try_from(*v).map_err(|_| "Invalid context value")?;
        let val = match (self.step, *op, *flag, a) {
            (0, 2, 0, CSW) => self.csw,
            (1, 3, 0, CSW) if v == CACHE | (self.csw & NS) => 0,
            (2, 8, 1, 0x52025000) => GROUP,
            (3, 8, 1, 0x52026000) => 12 << 24,
            (4, 8, 1, 0x52021000) => 4,
            (5, 8, 1, 0x52022000) => u32::from(self.alias == 0),
            (6..=9, 9, 1, _) => {
                self.ops.push((a ^ self.alias, v));
                0
            }
            (10, 8, 0, 0xe0088000) => self.seed,
            (11, 9, 0, 0xe0088000) if v == self.seed | 0x50 => 0,
            _ => return Err(format!("Unplanned context step {} {args:?}", self.step)),
        };
        self.step += 1;
        Ok(val.into())
    }
}
pub(super) fn validate(port: Port, script: &Script) -> Result<()> {
    for (csw, alias, seed) in [
        (DEVICE | SECURE, ALIAS, 0),
        (DEVICE | NS, 0, 0xaaaa5555),
        (DEVICE | SECURE, 0, u32::MAX),
    ] {
        let mut host = Capture {
            port,
            csw,
            alias,
            seed,
            ops: vec![],
            step: 0,
        };
        if port.trace_start(script, &mut host)? != 0
            || host.step != 12
            || host.ops
                != [
                    (GROUP, 0x40000200),
                    (GROUP + 0x1800, 0x600),
                    (GROUP, 0x83ff0200),
                    (GROUP + 0xc00, 0x200),
                ]
        {
            return Err(format!("Unexpected contextual clock plan {:?}", host.ops));
        }
    }
    Ok(())
}
