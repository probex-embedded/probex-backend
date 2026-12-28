// SPDX-License-Identifier: BSD-3-Clause
//! Lower complete, reviewed DFP command sequences into reversible operations.
//! Command addresses are never read back as if they contained clock state.
use super::*;

const PMC: u32 = 0x400e0600;
const WP: u32 = PMC + 0xe4;
const KEY: u32 = 0x504d4300;
const PCK: u32 = PMC + 0x4c;
const BIT: u32 = 1 << 11;
const CMD: u32 = 0x42040000;
const DIV: u32 = CMD + 0x1c00;
const MUX: u32 = CMD + 0xc00;
const RADIO_CMD: u32 = 0x40040000;
const RADIO_DIV: u32 = RADIO_CMD + 0x1c00;
const RADIO_MUX: u32 = RADIO_CMD + 0xc00;
const PIN_SEL: u32 = 0x40400010;
const PIN_CFG: u32 = 0x404100c4;
const FUNNEL: u32 = 0xe0088000;
const ENABLE: u32 = 0x83ff0300;
const DISABLE: u32 = 0x40000300;

struct Capture {
    port: Port,
    seed: u32,
    ops: Vec<(bool, u32, u32)>,
}
impl Host for Capture {
    fn report(&mut self, _: &str, _: Option<u32>) -> Result<()> {
        Ok(())
    }
    fn call(&mut self, name: &str, args: &[i64]) -> Result<i64> {
        if let ("PROBEX_DFP_Protocol", [flags]) = (name, args) {
            return Ok((flags & !0xffff) | 2);
        }
        let (read, a, v, bus) = self.port.access(name, args)?;
        if bus.width != 32 || bus.ap != self.port.ap || self.ops.len() >= 8 {
            return Err("Unexpected trace clock access".into());
        }
        self.ops.push((read, a, v));
        Ok(if read { self.seed.into() } else { 0 })
    }
}
#[derive(Clone, Copy)]
struct Key {
    reg: u32,
    key: u32,
    lock: u32,
}
#[derive(Clone, Copy)]
struct Gate {
    on: (u32, u32),
    off: (u32, u32),
    status: (u32, u32),
    ready: Option<(u32, u32)>,
    busy: Option<(u32, u32)>,
}
#[derive(Clone, Copy)]
struct Config {
    reg: u32,
    mask: u32,
    value: u32,
}
#[derive(Default)]
struct Saved {
    before: u32,
    protected: bool,
    config_attempted: bool,
    enable_attempted: bool,
}
pub(super) struct Clock {
    pub source: &'static str,
    pub divisor: u32,
    key: Option<Key>,
    gate: Gate,
    config: Config,
    route: Vec<Config>,
    saved: Option<Saved>,
}
fn read(io: &mut dyn Words, a: u32) -> Result<u32> {
    let v = io.read(a)?;
    if v == u32::MAX {
        return Err(format!("Unreadable trace clock at {a:#x}"));
    }
    Ok(v)
}
fn poll(io: &mut dyn Words, (a, m): (u32, u32), expected: u32) -> Result<()> {
    for _ in 0..64 {
        if read(io, a)? & m == expected {
            return Ok(());
        }
    }
    Err(format!("Trace clock status timeout at {a:#x}"))
}
impl Key {
    fn set(self, io: &mut dyn Words, locked: bool) -> Result<()> {
        let value = if locked { self.lock } else { 0 };
        if read(io, self.reg)? & self.lock == value {
            return Ok(());
        }
        io.write(self.reg, self.key | value)?;
        poll(io, (self.reg, self.lock), value)
    }
}
impl Gate {
    fn idle(self, io: &mut dyn Words) -> Result<()> {
        if let Some(busy) = self.busy {
            poll(io, busy, 0)?
        }
        Ok(())
    }
    fn enabled(self, io: &mut dyn Words) -> Result<bool> {
        self.idle(io)?;
        Ok(read(io, self.status.0)? & self.status.1 != 0)
    }
    fn command(self, io: &mut dyn Words, on: bool) -> Result<()> {
        self.idle(io)?;
        let (a, v) = if on { self.on } else { self.off };
        io.write(a, v)?;
        self.idle(io)?;
        poll(io, self.status, if on { self.status.1 } else { 0 })?;
        if on {
            if let Some(ready) = self.ready {
                poll(io, ready, ready.1)?
            }
        }
        Ok(())
    }
}
impl Clock {
    pub fn compile(d: &Device, script: &Script, port: Port, ratio: u32) -> Result<Option<Self>> {
        if port.base.is_some() && script.source.contains("PERI_PCLK_GROUP7_DIV_CMD") {
            context::validate(port, script)?;
            // Keep the pack's /7 when exact. Otherwise choose the closest
            // exact integer split, preferring the slower clock on ties.
            let divisor = (1..=256u32)
                .filter(|d| ratio % d == 0 && ratio / d <= 8192)
                .min_by_key(|d| (d.abs_diff(7), std::cmp::Reverse(*d)))
                .ok_or("No exact trace divider")?;
            let base = context::GROUP;
            let div = base + 0x1800;
            return Ok(Some(Self {
                source: "PERI_PCLK GR7",
                divisor,
                key: None,
                gate: Gate {
                    on: (base, 0x83ff0200),
                    off: (base, 0x40000200),
                    status: (div, 1),
                    ready: None,
                    busy: Some((base, 0xc0000000)),
                },
                config: Config {
                    reg: div,
                    mask: 0xfffff8,
                    value: (divisor - 1) << 8,
                },
                route: vec![
                    Config {
                        reg: base + 0xc00,
                        mask: 0x3ff,
                        value: 0x200,
                    },
                    Config {
                        reg: FUNNEL,
                        mask: 0x50,
                        value: 0x50,
                    },
                ],
                saved: None,
            }));
        }
        let pmc =
            d.vendor == "Microchip" && d.core == "Cortex-M7" && script.source.contains("TracePCK3");
        let peri = d.vendor == "Infineon"
            && port.base.is_some()
            && script.source.contains("PERI_PCLK_GROUP0_DIV_CMD");
        let radio = d.vendor == "Infineon"
            && port.base.is_none()
            && script.source.contains("HSIOM_PRT1_PORT_SEL0");
        if !pmc && !peri && !radio {
            return Ok(None);
        }
        let capture = |seed| {
            let mut h = Capture {
                seed,
                port,
                ops: vec![],
            };
            if port.trace_start(script, &mut h)? != 0 {
                return Err("Clock TraceStart failed".to_string());
            }
            Ok(h.ops)
        };
        let ops = capture(0)?;
        match ops.as_slice() {
            // TracePCK3 = 0 selects slow clock. Use the documented MCK
            // source explicitly and show this choice before confirmation.
            [(false, WP, KEY), (false, PCK, 0 | 4), (false, PMC, BIT)]
                if pmc && capture(u32::MAX)? == ops =>
            {
                Ok(Some(Self {
                    source: "MCK",
                    divisor: 1,
                    key: Some(Key {
                        reg: WP,
                        key: KEY,
                        lock: 1,
                    }),
                    gate: Gate {
                        on: (PMC, BIT),
                        off: (PMC + 4, BIT),
                        status: (PMC + 8, BIT),
                        ready: Some((PMC + 0x68, BIT)),
                        busy: None,
                    },
                    config: Config {
                        reg: PCK,
                        mask: 0xff7,
                        value: 4,
                    },
                    route: vec![],
                    saved: None,
                }))
            }
            [(false, CMD, DISABLE), (false, DIV, v), (false, CMD, ENABLE), (false, MUX, 0x300), (true, FUNNEL, 0), (false, FUNNEL, 0x50)]
                if peri && v & 0xff == 0 =>
            {
                for seed in [u32::MAX, 0xaaaa5555] {
                    let mut expected = ops.clone();
                    expected[5].2 |= seed;
                    if capture(seed)? != expected {
                        return Err("Non-reversible trace funnel".into());
                    }
                }
                Ok(Some(Self::peripheral(
                    CMD,
                    *v,
                    vec![Config {
                        reg: FUNNEL,
                        mask: 0x50,
                        value: 0x50,
                    }],
                )))
            }
            // The pack writes all pins and the output latch. HSIOM supplies
            // SWO data directly. Only claim P1[0], preserving the entire latch.
            [(false, PIN_SEL, 0x1d1d1d1d), (false, 0x40410080, 12), (false, PIN_CFG, 0xbaa6), (false, RADIO_CMD, DISABLE), (false, RADIO_MUX, 0x300), (false, RADIO_DIV, 0), (false, RADIO_CMD, ENABLE)]
                if radio && ops == capture(u32::MAX)? =>
            {
                Ok(Some(Self::peripheral(
                    RADIO_CMD,
                    0,
                    vec![
                        Config {
                            reg: PIN_SEL,
                            mask: 0x1f,
                            value: 29,
                        },
                        Config {
                            reg: PIN_CFG,
                            mask: 0xf,
                            value: 6,
                        },
                    ],
                )))
            }
            _ => Err("Unrecognized clock command sequence".into()),
        }
    }
    fn peripheral(base: u32, v: u32, mut route: Vec<Config>) -> Self {
        let div = base + 0x1c00;
        route.insert(
            0,
            Config {
                reg: base + 0xc00,
                mask: 0x3ff,
                value: 0x300,
            },
        );
        Self {
            source: "PERI_PCLK GR0",
            divisor: (v >> 8) + 1,
            key: None,
            gate: Gate {
                on: (base, ENABLE),
                off: (base, DISABLE),
                status: (div, 1),
                ready: None,
                busy: Some((base, 0xc0000000)),
            },
            config: Config {
                reg: div,
                mask: 0xfffffff8,
                value: v,
            },
            route,
            saved: None,
        }
    }
    pub fn contextual(&self) -> bool {
        self.gate.on.0 == context::GROUP
    }
    pub fn preflight(&self) -> Vec<[u32; 4]> {
        // Alias is unknown until authorized live setup. start checks the gate.
        if self.contextual() {
            return vec![];
        }

        let (a, m) = self.gate.status;
        let mut checks = vec![[a, m, 0, 0]];
        if let Some((a, m)) = self.gate.busy {
            checks.push([a, m, 0, 0])
        }
        checks
    }
    pub fn fields(&self, ap: u8) -> Vec<Field> {
        let mut fields = vec![];
        let mut add = |address, mask, value| {
            fields.push(Field {
                ap,
                width: 32,
                address,
                mask,
                value,
            })
        };
        add(self.config.reg, self.config.mask, self.config.value);
        add(self.gate.status.0, self.gate.status.1, self.gate.status.1);
        for r in &self.route {
            add(r.reg, r.mask, r.value)
        }
        fields
    }
    pub fn pending(&self) -> bool {
        self.saved.is_some()
    }
    fn protected(
        &self,
        io: &mut dyn Words,
        action: impl FnOnce(&mut dyn Words) -> Result<()>,
    ) -> Result<()> {
        let Some(key) = self.key else {
            return action(io);
        };
        let was_locked = self.saved.as_ref().unwrap().protected;
        if !was_locked && read(io, key.reg)? & key.lock != 0 {
            return Err("Write protection changed".into());
        }
        let result = key.set(io, false).and_then(|_| action(io));
        // Relock even if the unlock write took effect but lost its ACK.
        if was_locked {
            if let Err(e) = key.set(io, true) {
                key.set(io, true)
                    .map_err(|r| format!("Cannot restore write protection: {e}, {r}"))?;
                return Err(e);
            }
        }
        result
    }
    pub fn start(&mut self, io: &mut dyn Words, undo: &mut Vec<swo_target::Edit>) -> Result<()> {
        if self.gate.enabled(io)? {
            return Err("Trace clock already enabled".into());
        }
        if self.route.iter().any(|r| r.reg == FUNNEL) && read(io, FUNNEL)? & 255 != 0 {
            return Err("Trace funnel busy".into());
        }
        if self.route.iter().any(|r| r.reg == PIN_SEL) {
            let mode = read(io, PIN_SEL)? & 0x1f;
            if mode != 29 && (mode != 0 || read(io, PIN_CFG)? & 7 != 0) {
                return Err("SWO pin already in use".into());
            }
        }
        let c = self.config;
        let before = read(io, c.reg)?;
        let protected = match self.key {
            Some(k) => read(io, k.reg)? & k.lock != 0,
            None => false,
        };
        self.saved = Some(Saved {
            before,
            protected,
            ..Default::default()
        });
        let mut config_attempted = false;
        let mut enable_attempted = false;
        let result = self.protected(io, |io| {
            if read(io, c.reg)? != before || self.gate.enabled(io)? {
                return Err("Clock changed during setup".into());
            }
            if before & c.mask != c.value {
                config_attempted = true;
                io.write(c.reg, (before & !c.mask) | c.value)?;
                poll(io, (c.reg, c.mask), c.value)?;
            }
            enable_attempted = true;
            self.gate.command(io, true)
        });
        let saved = self.saved.as_mut().unwrap();
        saved.config_attempted = config_attempted;
        saved.enable_attempted = enable_attempted;
        result?;
        for r in &self.route {
            let old = read(io, r.reg)?;
            if r.reg == FUNNEL && old & 255 != 0 {
                return Err("Trace funnel busy".into());
            }
            apply(
                io,
                undo,
                swo_target::Edit {
                    name: "Clock route".into(),
                    address: r.reg,
                    mask: r.mask,
                    before: old,
                    after: (old & !r.mask) | r.value,
                },
            )?;
        }
        Ok(())
    }
    pub fn verify(&self, io: &mut dyn Words) -> Result<()> {
        let c = self.config;
        if !self.gate.enabled(io)? || read(io, c.reg)? & c.mask != c.value {
            return Err("Trace clock lost".into());
        }
        for r in &self.route {
            if read(io, r.reg)? & r.mask != r.value {
                return Err("Trace route changed".into());
            }
        }
        Ok(())
    }
    pub fn restore(&self, io: &mut dyn Words) -> Result<()> {
        let Some(s) = &self.saved else { return Ok(()) };
        if !s.enable_attempted && !s.config_attempted {
            if let Some(k) = self.key.filter(|_| s.protected) {
                k.set(io, true)?
            }
            return Ok(());
        }
        let c = self.config;
        self.protected(io, |io| {
            let value = read(io, c.reg)? & c.mask;
            if value != c.value && value != s.before & c.mask {
                return Err("Clock configuration changed".into());
            }
            let mut disabled = Ok(());
            if self.gate.enabled(io)? {
                if !s.enable_attempted || value != c.value {
                    return Err("Clock ownership changed".into());
                }
                disabled = self.gate.command(io, false);
                // A lost ACK can hide a completed disable. Only restore the
                // divider after independently confirming an idle, closed gate.
                if disabled.is_err() && self.gate.enabled(io)? {
                    return disabled;
                }
            }
            if s.config_attempted && value != s.before & c.mask {
                let now = read(io, c.reg)?;
                if now & c.mask != c.value {
                    return Err("Clock changed before restore".into());
                }
                io.write(c.reg, (now & !c.mask) | (s.before & c.mask))?;
                poll(io, (c.reg, c.mask), s.before & c.mask)?;
            }
            disabled
        })
    }
}
