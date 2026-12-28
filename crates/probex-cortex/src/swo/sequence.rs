// SPDX-License-Identifier: BSD-3-Clause
//! Declarative TraceStart overlays. The VM builds a bounded sequence before USB START.
use super::*;
pub(super) fn overlay(d: &Device) -> Option<&'static str> {
    match (
        d.vendor.as_str(),
        d.name.as_str(),
        d.processor.as_deref(),
        d.ap,
        d.core.as_str(),
    ) {
        (
            "NXP",
            "MCXN947" | "MCXN947T" | "MCXN947TVAB" | "MCXN947TVDF" | "MCXN947TVKL" | "MCXN947TVPB"
            | "MCXN947VAB" | "MCXN947VDF" | "MCXN947VKL" | "MCXN947VNL" | "MCXN947VPB",
            Some("cm33_core0"),
            0,
            "Cortex-M33",
        ) => Some(include_str!("mcxn947.hpscript")),
        _ => None,
    }
}
enum Step {
    Check(u32, u32, u32, u32),
    Edit(Field),
}
#[derive(Default)]
pub(super) struct Sequence {
    ap: u8,
    steps: Vec<Step>,
    split: Option<usize>,
    stable: Vec<(u32, u32, u32)>,
    aliases: BTreeMap<u32, (u32, u32)>,
    prescaler: Option<u32>,
}
impl Sequence {
    pub fn preflight(&self) -> Vec<[u32; 4]> {
        self.steps
            .iter()
            .map_while(|s| match s {
                Step::Check(a, m, l, h) => Some([*a, *m, *l, *h]),
                Step::Edit(_) => None,
            })
            .collect()
    }
    pub fn compile(src: &str, clock: u32, baud: u32, ap: u8) -> Result<(Self, Vec<Field>, u32)> {
        let mut script = Script::parse(src)?;
        script.program.bind_swo(clock, baud)?;
        let mut seq = Self {
            ap,
            ..Self::default()
        };
        if script.run_with_host("DFP_TraceStart", &[0, ap.into(), 0, 0], &mut seq, &mut None)? != 0
        {
            return Err("TraceStart rejected the clock or AP".into());
        }
        let div = seq.prescaler.unwrap_or(1);
        if div == 0 || (clock / baud) % div != 0 {
            return Err("Invalid trace prescaler".into());
        }
        let fields = seq
            .steps
            .iter()
            .filter_map(|s| {
                if let Step::Edit(f) = s {
                    Some(f.clone())
                } else {
                    None
                }
            })
            .collect();
        Ok((seq, fields, clock / baud / div))
    }
    pub fn execute(
        &self,
        late: bool,
        io: &mut dyn Words,
        undo: &mut Vec<swo_target::Edit>,
    ) -> Result<()> {
        let (a, b) = self.steps.split_at(self.split.unwrap_or(self.steps.len()));
        for step in if late { b } else { a } {
            match step {
                Step::Check(a, m, lo, hi) => {
                    let word = io.read(*a)?;
                    if word == u32::MAX || !(*lo..=*hi).contains(&(word & m)) {
                        return Err(format!("TraceStart precondition failed at {a:#x}"));
                    }
                }
                Step::Edit(f) => {
                    let before = io.read(f.address)?;
                    if before == u32::MAX {
                        return Err("Unreadable route field".into());
                    }
                    apply_alias(
                        io,
                        undo,
                        swo_target::Edit {
                            name: "TraceStart".into(),
                            address: f.address,
                            mask: f.mask,
                            before,
                            after: (before & !f.mask) | f.value,
                        },
                        self.aliases.get(&f.address).map(|x| x.0),
                    )?;
                }
            }
        }
        Ok(())
    }
    pub fn verify(&self, io: &mut dyn Words) -> Result<()> {
        for &(a, m, v) in &self.stable {
            if io.read(a)? & m != v {
                return Err(format!("Trace clock changed at {a:#x}"));
            }
        }
        Ok(())
    }
    pub fn clear_alias(&self, a: u32) -> Option<u32> {
        self.aliases.get(&a).map(|x| x.1)
    }
}
impl Host for Sequence {
    fn report(&mut self, _: &str, _: Option<u32>) -> Result<()> {
        Ok(())
    }
    fn call(&mut self, name: &str, args: &[i64]) -> Result<i64> {
        let args = args
            .iter()
            .map(|&x| u32::try_from(x).map_err(|_| "Invalid trace operand"))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let valid = |a: u32| {
            a % 4 == 0
                && ((0x40000000..0x60000000).contains(&a) || (0xe0044000..0xe0050000).contains(&a))
        };
        if self.steps.len() >= 32 {
            return Err("Trace sequence too long".into());
        }
        match (name, args.as_slice()) {
            ("PROBEX_SWO_Prescaler", &[n]) if self.prescaler.is_none() => self.prescaler = Some(n),
            ("PROBEX_SWO_AfterTpiu", []) if self.split.is_none() => {
                self.split = Some(self.steps.len())
            }
            ("PROBEX_SWO_Require", &[a, m, l, h]) if (valid(a) || a == AUTH) && l <= h => {
                self.steps.push(Step::Check(a, m, l, h))
            }
            ("PROBEX_SWO_Stable", &[a, m, v]) if valid(a) => {
                self.stable.push((a, m, v));
                self.steps.push(Step::Check(a, m, v, v))
            }
            ("PROBEX_SWO_Edit", &[a, m, v])
                if valid(a) && m != 0 && m != u32::MAX && v & !m == 0 =>
            {
                self.steps.push(Step::Edit(Field {
                    ap: self.ap,
                    width: 32,
                    address: a,
                    mask: m,
                    value: v,
                }))
            }
            ("PROBEX_SWO_SetAlias", &[a, m, set, clear])
                if valid(a) && valid(set) && valid(clear) && m.is_power_of_two() =>
            {
                self.aliases.insert(a, (set, clear));
                self.steps.push(Step::Edit(Field {
                    ap: self.ap,
                    width: 32,
                    address: a,
                    mask: m,
                    value: m,
                }))
            }
            _ => return Err(format!("Unsupported trace step {name}")),
        }
        Ok(0)
    }
}
