// SPDX-License-Identifier: BSD-3-Clause

//! WCH Direct tunnel (`TUNNEL_WCH 0x04`) interface register helpers.

use super::Session;
use crate::errors::{FirmwareStatus, ProberError};
use crate::protocol::TUNNEL_WCH;
use probex_proto::WchTarget;

const WCH_OP_REG_READ: u8 = 0x01;
const WCH_OP_REG_WRITE: u8 = 0x02;

const SDI: u8 = 5;
const RVSWD: u8 = 6;
const RVSWD_RECOVERY_HZ: u32 = 1_000_000;
const SDI_SWITCH_HZ: u32 = 8_000_000;
const H417_SDI_SWITCH_HZ: u32 = 25_000_000;
const H417_AUTO_RVSWD_MAX_HZ: u32 = 1_000_000;
const COMPACT_SDI_SWITCH_HZ: u32 = 1_000_000;
const X315_ID: u32 = 0x3150_0010;

const V407_ID: u32 = 0x4670_0010;
const H417_QEU6_ID: u32 = 0x4170_053d;

pub const RVSWD_MAX_HZ: u32 = 30_000_000;
pub const X315_SDI_HZ: [u32; 6] = [
    5_000_000, 6_000_000, 7_000_000, 8_000_000, 9_000_000, 10_000_000,
];

fn wire_name(kind: u8) -> &'static str {
    if kind == SDI {
        "SDI"
    } else {
        "RVSWD"
    }
}

fn wire_fault(error: &ProberError) -> bool {
    matches!(
        error,
        ProberError::FirmwareError {
            tunnel: crate::TUNNEL_CONTROL,
            opcode: 0x21,
            status: FirmwareStatus::IoFault | FirmwareStatus::Timeout,
            ..
        }
    )
}

pub(super) fn check_identity(
    expected: Option<WchTarget>,
    id: Option<u32>,
) -> Result<(), ProberError> {
    if let Some(target) = expected {
        if id.and_then(WchTarget::from_id) != Some(target) {
            return Err(ProberError::Protocol(format!(
                "WCH expected {target:?}, DMI 0x7f returned {}. Check the selected target and wiring.",
                id.map_or_else(|| "no chip ID".into(), |v| format!("{v:#010x}"))
            )));
        }
    }
    Ok(())
}

fn sdi_references(clocks: &[u32]) -> Vec<u32> {
    sdi_references_for(None, clocks)
}

fn sdi_references_for(expected: Option<WchTarget>, clocks: &[u32]) -> Vec<u32> {
    let order: &[u32] = if expected == Some(WchTarget::CH32H417) {
        &[
            H417_SDI_SWITCH_HZ,
            SDI_SWITCH_HZ,
            7_000_000,
            6_000_000,
            5_000_000,
            9_000_000,
            10_000_000,
        ]
    } else {
        if !clocks.contains(&SDI_SWITCH_HZ)
            && !clocks.contains(&H417_SDI_SWITCH_HZ)
            && clocks.contains(&COMPACT_SDI_SWITCH_HZ)
        {
            return vec![COMPACT_SDI_SWITCH_HZ];
        }
        &[
            SDI_SWITCH_HZ,
            7_000_000,
            6_000_000,
            5_000_000,
            9_000_000,
            10_000_000,
            H417_SDI_SWITCH_HZ,
        ]
    };
    let preferred: Vec<u32> = order
        .iter()
        .copied()
        .filter(|hz| clocks.contains(hz))
        .collect();
    if preferred.is_empty() && clocks.contains(&COMPACT_SDI_SWITCH_HZ) {
        vec![COMPACT_SDI_SWITCH_HZ]
    } else {
        preferred
    }
}

fn limit_auto_rvswd_for_target(target: Option<WchTarget>, choices: &[u32]) -> Vec<u32> {
    if target == Some(WchTarget::CH32H417) {
        let safe: Vec<u32> = choices
            .iter()
            .copied()
            .filter(|&hz| hz <= H417_AUTO_RVSWD_MAX_HZ)
            .collect();
        if !safe.is_empty() {
            return safe;
        }
    }
    choices.to_vec()
}

/// First Auto choice. SDI is a pulse reference, so slower is not always safer.
pub fn wch_recommended_hz(kind: u8, clocks: &[u32]) -> Option<u32> {
    match kind {
        SDI => sdi_references(clocks)
            .first()
            .copied()
            .or_else(|| clocks.iter().copied().filter(|hz| *hz != 0).max()),
        RVSWD => clocks
            .iter()
            .copied()
            .filter(|hz| (1..=RVSWD_MAX_HZ).contains(hz))
            .max(),
        _ => None,
    }
}

#[cfg(test)]
fn wch_clocks(
    kind: u8,
    clocks: &[u32],
    requested: u32,
    exact: bool,
) -> Result<Vec<u32>, ProberError> {
    wch_clocks_for(kind, clocks, requested, exact, None)
}

fn wch_clocks_for(
    kind: u8,
    clocks: &[u32],
    requested: u32,
    exact: bool,
    expected: Option<WchTarget>,
) -> Result<Vec<u32>, ProberError> {
    let mut available: Vec<_> = clocks
        .iter()
        .copied()
        .filter(|&hz| hz > 0 && (kind == SDI || kind == RVSWD && hz <= RVSWD_MAX_HZ))
        .collect();
    available.sort_unstable_by(|a, b| b.cmp(a));
    available.dedup();
    if requested != 0 {
        if let Some(&hz) = available
            .iter()
            .find(|&&hz| hz == requested || (!exact && hz < requested))
        {
            return Ok(vec![hz]);
        }
    } else if !available.is_empty() {
        if kind == SDI {
            let preferred = sdi_references_for(expected, &available);
            if !preferred.is_empty() {
                return Ok(preferred);
            }
        } else if kind == RVSWD {
            return Ok(limit_auto_rvswd_for_target(expected, &available));
        }
        return Ok(available);
    }
    Err(ProberError::InvalidArgument {
        reason: format!("WCH {} cannot select {requested} Hz. Supported Hz: {available:?}. Use Auto (0) or a listed value. RVSWD limit is 30000000 Hz.",wire_name(kind)),
    })
}

fn dual_mode(id: u32) -> bool {
    WchTarget::from_id(id).is_some()
}

fn dual_mode_cpbr(value: u32) -> bool {
    // Bits 7:6 and 3:2 are zero even when the divider varies. The
    // version alone survives an interrupted packet with a pulled-up tail.
    matches!(value & 0xffff_84cd, 0x1153_8401 | 0x1167_8401)
}

/// Raw vendor DMI ID and RISC-V identification CSRs from the selected hart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WchCoreIdentity {
    pub chip_id: u32,
    pub marchid: u64,
    pub mimpid: u64,
}

impl WchCoreIdentity {
    // Board-tested quirk, not a decoding rule for the QingKe family.
    pub fn execution_and_data(self) -> bool {
        (self.chip_id == V407_ID && self.marchid == 0xdc68_d876 && self.mimpid == 0xdc68_8003)
            || (self.chip_id == H417_QEU6_ID
                && ((self.marchid == 0xdc68_d866 && self.mimpid == 0xdc68_8002)
                    || (self.marchid == 0xdc68_d8ae && self.mimpid == 0xdc68_8001)))
    }

    // X315 retains load/store enables without stopping.
    pub fn execution_only(self) -> bool {
        self.chip_id == X315_ID && self.marchid == 0xdc68_d866 && self.mimpid == 0xdc68_8003
    }
}

impl Session {
    pub(super) fn read_wch_chip_id(&mut self) -> Option<u32> {
        // Older WCH targets may not implement the vendor ID.
        if !matches!(self.configured_transport, Some((SDI | RVSWD, _))) {
            return None;
        }
        let value = self.dmi_read(0x7f).ok()?;
        // At the edge of the SDI timing window the first ID read can echo
        // the previous SHDWCFGR write. Only repeat this read-only query.
        const SDI_SHADOW: u32 = 0x5aa5_8401;
        if value == SDI_SHADOW {
            return self.dmi_read(0x7f).ok().filter(|&v| v != SDI_SHADOW);
        }
        Some(value)
    }

    pub(super) fn trigger_modes(&self) -> u8 {
        // M-only execution triggers do not fire in WCH user mode.
        if self.wch_chip_id.is_some_and(dual_mode) {
            1 | 4
        } else {
            1
        }
    }

    pub(super) fn check_wch_data_trigger(&mut self, hart: u32) -> Result<(), ProberError> {
        if self.wch_chip_id != Some(X315_ID) {
            return Ok(());
        }
        let core = if self.hart_state(hart)?.halted {
            self.wch_core_identity()?
        } else {
            self.with_a_stopped_hart_on(hart, Self::wch_core_identity)?
        };
        if core.is_some_and(WchCoreIdentity::execution_only) {
            return Err(ProberError::InvalidArgument {
                reason: "CH32X315 (marchid 0xdc68d866, mimpid 0xdc688003): data watchpoints disabled after failed hardware hit tests. Use an execution breakpoint.".into(),
            });
        }
        Ok(())
    }

    // Called only with the requested hart already halted. Never stop a
    // running application just to identify a core during discovery.
    pub(super) fn wch_core_identity(&mut self) -> Result<Option<WchCoreIdentity>, ProberError> {
        let Some(chip_id) = self.wch_chip_id.filter(|id| dual_mode(*id)) else {
            return Ok(None);
        };
        let (marchid, mimpid) = if self
            .interface_info
            .as_ref()
            .is_some_and(|i| i.capabilities & crate::CAP_REGISTER_BATCH != 0)
        {
            let ids = self.read_registers_wide_named(&["marchid".into(), "mimpid".into()])?;
            (ids[0], ids[1])
        } else {
            (
                self.read_register_named("marchid")?,
                self.read_register_named("mimpid")?,
            )
        };
        Ok(Some(WchCoreIdentity {
            chip_id,
            marchid,
            mimpid,
        }))
    }

    /// Attach using the same enumerated clock table for selection, handoff and diagnostics.
    pub fn configure_wch(
        &mut self,
        support: &crate::JtagFrequencySupport,
        kind: u8,
        config: &probex_proto::SessionConfig,
    ) -> Result<(u32, probex_proto::WchLink), ProberError> {
        let short_frames = support
            .wch_rvswd
            .as_ref()
            .is_some_and(|caps| caps.short_frame);
        if kind == RVSWD && !short_frames {
            return Err(ProberError::Protocol(
                "WCH RVSWD requires probe support for short frames".into(),
            ));
        }
        let clocks = support.transport_clocks(kind);
        let requested = config.clock_hz;
        let expected = config.wch_target;
        let choices = wch_clocks_for(kind, clocks, requested, config.exact_wch_clock, expected)?;
        let recommended_hz = if kind == SDI {
            sdi_references_for(expected, clocks)
                .first()
                .copied()
                .or_else(|| wch_recommended_hz(kind, clocks))
                .unwrap()
        } else if expected == Some(WchTarget::CH32H417) {
            choices
                .first()
                .copied()
                .or_else(|| wch_recommended_hz(kind, clocks))
                .unwrap()
        } else {
            wch_recommended_hz(kind, clocks).unwrap()
        };
        self.wch_expected = expected;
        let recovery = support
            .transport_clocks(RVSWD)
            .iter()
            .copied()
            .filter(|hz| short_frames && (1..=RVSWD_MAX_HZ).contains(hz))
            .min_by_key(|hz| hz.abs_diff(RVSWD_RECOVERY_HZ));
        self.wch_recovery_hz = recovery;
        // Power-up in SDI is common. Avoid sweeping every RVSWD divider before handoff.
        let can_switch = kind == RVSWD
            && !config.defer_discovery
            && self.configured_transport.is_none()
            && support.wch_sdi.as_ref().is_some_and(|s| {
                s.interface_register_access
                    && !sdi_references_for(expected, &s.reference_clocks_hz).is_empty()
            });
        let first = self.try_wch_clocks(kind, if can_switch { &choices[..1] } else { &choices });
        let actual = match first {
            // Fixed SDI may retry pin setup once at the identical reference.
            // Never replay a mode commit, target operation or discovery script.
            Err(error) if kind == SDI && requested != 0 && wire_fault(&error) => {
                self.try_wch_clocks(SDI, &choices)?
            }
            // Recover a target stranded in two-wire mode after an interrupted session.
            // Only Auto may probe the other wire for an explicit SDI connection.
            Err(error)
                if kind == SDI
                    && requested == 0
                    && !config.defer_discovery
                    && self.configured_transport.is_none()
                    && wire_fault(&error)
                    && support
                        .wch_sdi
                        .as_ref()
                        .is_some_and(|s| s.interface_register_access) =>
            {
                let Some(hz) = recovery else {
                    return Err(error);
                };
                self.try_wch_clocks(RVSWD, &[hz])?;
                if !dual_mode_cpbr(self.dmi_read(0x7c)?) {
                    return Err(error);
                }
                let id = self.dmi_read(0x7f)?;
                check_identity(expected, Some(id))?;
                if !dual_mode(id) {
                    return Err(error);
                }
                let restore_hz = sdi_references_for(WchTarget::from_id(id), clocks)
                    .first()
                    .copied()
                    .unwrap_or(recommended_hz);
                self.restore_wch_sdi = Some((id, restore_hz));
                self.restore_sdi_on_release()?;
                restore_hz
            }
            Err(error) if can_switch && wire_fault(&error) => {
                let refs = sdi_references_for(expected, support.transport_clocks(SDI));
                let reference = match self.try_wch_clocks(SDI, &refs) {
                    Err(e) if wire_fault(&e) && choices.len() > 1 => {
                        // An already two-wire target may need a lower Auto clock.
                        let hz = self.try_wch_clocks(RVSWD, &choices[1..])?;
                        return self.finish_wch_attach(hz, recommended_hz, config);
                    }
                    result => result?,
                };
                if !dual_mode_cpbr(self.wch_reg_read(0x7c)?) {
                    return Err(error);
                }
                let id = self.dmi_read(0x7f)?;
                check_identity(expected, Some(id))?;
                if !dual_mode(id) {
                    return Err(error);
                }
                self.wch_reg_write(0x7e, 0x0401)?;
                // A lost commit reply does not prove the mode change failed.
                self.restore_wch_sdi = Some((id, reference));
                self.wch_reg_write(0x7d, 0x8403)?;
                let rvswd_choices = if requested == 0 {
                    limit_auto_rvswd_for_target(WchTarget::from_id(id), &choices)
                } else {
                    choices
                };
                self.try_wch_clocks(RVSWD, &rvswd_choices)?
            }
            result => result?,
        };
        self.finish_wch_attach(actual, recommended_hz, config)
    }

    fn finish_wch_attach(
        &mut self,
        actual: u32,
        recommended_hz: u32,
        config: &probex_proto::SessionConfig,
    ) -> Result<(u32, probex_proto::WchLink), ProberError> {
        if !config.defer_discovery {
            self.discover_target()?;
        }
        Ok((
            actual,
            probex_proto::WchLink {
                requested_hz: config.clock_hz,
                recommended_hz,
                chip_id: self.wch_chip_id,
                target: self.wch_chip_id.and_then(WchTarget::from_id),
                sdi_handoff_hz: self.restore_wch_sdi.map(|(_, hz)| hz),
            },
        ))
    }

    fn try_wch_clocks(&mut self, kind: u8, choices: &[u32]) -> Result<u32, ProberError> {
        for (index, &hz) in choices.iter().enumerate() {
            match self.configure_transport_pins(kind, hz) {
                Err(error) if wire_fault(&error) && index + 1 < choices.len() => continue,
                Err(mut error) => {
                    if let ProberError::FirmwareError { message, .. } = &mut error {
                        *message = format!("WCH {} attach failed at {hz} Hz (tried {choices:?}). Check SWIO, ground and RVSWD SWCLK. Use Auto or an advertised clock; CH32X315 SDI normally uses 8000000 Hz.", wire_name(kind));
                    }
                    return Err(error);
                }
                Ok(actual) => return Ok(actual),
            }
        }
        Err(ProberError::InvalidArgument {
            reason: "no usable WCH clocks".into(),
        })
    }

    pub(super) fn restore_sdi_on_release(&mut self) -> Result<(), ProberError> {
        let Some((id, sdi_hz)) = self.restore_wch_sdi else {
            return Ok(());
        };
        // A failed high-speed attach can leave the target already in RVSWD.
        let observed = match self.configured_transport {
            Some((RVSWD, _)) => match self.dmi_read(0x7f) {
                Ok(value) => Some(value),
                Err(ProberError::FirmwareError {
                    status: FirmwareStatus::IoFault | FirmwareStatus::Timeout,
                    ..
                }) => None,
                Err(err) => return Err(err),
            },
            _ => None,
        };
        let observed = match observed {
            Some(value) => value,
            None => {
                let recovery = self.wch_recovery_hz.ok_or_else(|| {
                    ProberError::Protocol("No advertised RVSWD recovery clock".into())
                })?;
                if let Err(err) = self.configure_transport_pins(RVSWD, recovery) {
                    // A lost SDI commit may also mean the target never switched.
                    if wire_fault(&err)
                        && self.configure_transport_pins(SDI, sdi_hz).is_ok()
                        && dual_mode_cpbr(self.wch_reg_read(0x7c)?)
                        && self.dmi_read(0x7f)? == id
                    {
                        self.restore_wch_sdi = None;
                        return Ok(());
                    }
                    return Err(err);
                }
                self.dmi_read(0x7f)?
            }
        };
        if observed != id {
            return Err(ProberError::Protocol(
                "WCH target changed before SDI restore".into(),
            ));
        }
        self.dmi_write(0x7e, 0x5aa5_8401)?;
        // The commit may change protocols before it can acknowledge.
        match self.dmi_write(0x7d, 0x5aa5_8403) {
            Ok(())
            | Err(ProberError::FirmwareError {
                status: FirmwareStatus::Busy | FirmwareStatus::Timeout | FirmwareStatus::IoFault,
                ..
            }) => {}
            Err(error) => return Err(error),
        }
        self.configure_transport_pins(SDI, sdi_hz)?;
        if !dual_mode_cpbr(self.wch_reg_read(0x7c)?) || self.dmi_read(0x7f)? != id {
            return Err(ProberError::Protocol(
                "could not verify WCH target on SDI".into(),
            ));
        }
        self.restore_wch_sdi = None;
        Ok(())
    }

    /// Read a WCH SDI interface register (for example `0x7C` CPBR, `0x7D` CFGR, `0x7E` SHDWCFGR).
    pub fn wch_reg_read(&mut self, reg: u8) -> Result<u32, ProberError> {
        if !self.hello_complete && self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        let response = self
            .transport
            .exchange(TUNNEL_WCH, &[WCH_OP_REG_READ, reg])?;
        if response.len() < 2 {
            return Err(ProberError::ResponseLength {
                expected: 2,
                actual: response.len(),
            });
        }
        if response[1] != 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(response[1])
                    .unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_WCH,
                opcode: WCH_OP_REG_READ,
                message: format!("WCH register 0x{reg:02x} read failed"),
            });
        }
        if response.len() < 6 {
            return Err(ProberError::ResponseLength {
                expected: 6,
                actual: response.len(),
            });
        }
        Ok(u32::from_le_bytes(response[2..6].try_into().unwrap()))
    }

    /// Write a 16-bit value to a WCH SDI interface register (e.g. `0x7D` CFGR, `0x7E` SHDWCFGR).
    pub fn wch_reg_write(&mut self, reg: u8, value: u16) -> Result<(), ProberError> {
        if !self.hello_complete && self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        let v = value.to_le_bytes();
        let response = self
            .transport
            .exchange(TUNNEL_WCH, &[WCH_OP_REG_WRITE, reg, v[0], v[1]])?;
        if response.len() < 2 {
            return Err(ProberError::ResponseLength {
                expected: 2,
                actual: response.len(),
            });
        }
        if response[1] != 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(response[1])
                    .unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_WCH,
                opcode: WCH_OP_REG_WRITE,
                message: format!("WCH register 0x{reg:02x} write failed"),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TransportError, TunnelTransport, TUNNEL_CONTROL, TUNNEL_RISCV};

    #[test]
    fn exact_frontends_and_legacy_ceilings_share_the_auto_table() {
        let rates = [125_000, 1_000_000, 25_000_000, 30_000_000, 40_000_000];
        assert_eq!(
            wch_clocks(RVSWD, &rates, 29_000_000, false).unwrap(),
            [25_000_000]
        );
        assert!(wch_clocks(RVSWD, &rates, 29_000_000, true).is_err());
        assert!(wch_clocks(RVSWD, &rates, 40_000_000, true).is_err());
        assert_eq!(wch_clocks(RVSWD, &rates, 125_000, true).unwrap(), [125_000]);
        assert_eq!(
            wch_clocks(RVSWD, &rates, 0, true).unwrap(),
            [30_000_000, 25_000_000, 1_000_000, 125_000]
        );
        assert_eq!(
            wch_clocks(SDI, &[1_000_000, 8_000_000, 10_000_000], 0, true).unwrap(),
            [8_000_000, 10_000_000]
        );
        assert_eq!(
            wch_clocks(SDI, &[1_000_000, 8_000_000], 1_000_000, true).unwrap(),
            [1_000_000]
        );
        assert!(wch_clocks(SDI, &[], 0, false).is_err());
        assert!(check_identity(Some(WchTarget::CH32X315), Some(V407_ID)).is_err());
    }

    #[test]
    fn execution_only_requires_the_exact_tested_revision() {
        let known = WchCoreIdentity {
            chip_id: 0x3150_0010,
            marchid: 0xdc68_d866,
            mimpid: 0xdc68_8003,
        };
        assert!(known.execution_only());
        let v407 = WchCoreIdentity {
            chip_id: V407_ID,
            marchid: 0xdc68_d876,
            ..known
        };
        assert!(v407.execution_and_data());
        assert!(!v407.execution_only());
        assert!(!known.execution_and_data());
        assert!(!WchCoreIdentity {
            mimpid: v407.mimpid + 1,
            ..v407
        }
        .execution_and_data());
        for other in [
            WchCoreIdentity {
                chip_id: known.chip_id + 1,
                ..known
            },
            WchCoreIdentity {
                marchid: known.marchid + 1,
                ..known
            },
            WchCoreIdentity {
                mimpid: known.mimpid + 1,
                ..known
            },
        ] {
            assert!(!other.execution_only());
        }
    }

    #[test]
    fn interrupted_cpbr_cannot_authorize_a_mode_switch() {
        assert!(dual_mode_cpbr(0x1153_8401));
        assert!(dual_mode_cpbr(0x1153_8403));
        assert!(dual_mode_cpbr(0x1167_8401));
        assert!(dual_mode_cpbr(0x1167_8403));
        assert!(!dual_mode_cpbr(0x1153_ffff));
        assert!(!dual_mode_cpbr(0x1153_bfff));
        assert!(!dual_mode_cpbr(0x1167_ffff));
    }

    #[test]
    fn ch32h417_clock_selection_prefers_25mhz_sdi_and_safe_auto_rvswd() {
        assert_eq!(WchTarget::from_id(0x4170_053d), Some(WchTarget::CH32H417));
        assert_eq!(WchTarget::from_id(0x4171_050d), Some(WchTarget::CH32H417));
        assert_eq!(WchTarget::from_id(0x4172_050d), Some(WchTarget::CH32H417));
        assert_eq!(WchTarget::from_id(0x4150_050d), None);
        assert_eq!(
            WchTarget::from_board("ch32h417qeu6"),
            Some(WchTarget::CH32H417)
        );
        assert_eq!(
            wch_clocks_for(
                SDI,
                &[1_000_000, 8_000_000, 25_000_000],
                0,
                true,
                Some(WchTarget::CH32H417),
            )
            .unwrap(),
            [25_000_000, 8_000_000]
        );
        assert_eq!(
            wch_clocks_for(SDI, &[1_000_000, 8_000_000, 25_000_000], 0, true, None,).unwrap(),
            [8_000_000, 25_000_000]
        );
        assert_eq!(
            wch_clocks_for(
                RVSWD,
                &[1_000_000, 3_000_000, 5_000_000, 15_000_000],
                0,
                true,
                Some(WchTarget::CH32H417),
            )
            .unwrap(),
            [1_000_000]
        );
        let h417_v3f = WchCoreIdentity {
            chip_id: H417_QEU6_ID,
            marchid: 0xdc68_d866,
            mimpid: 0xdc68_8002,
        };
        let h417_v5f = WchCoreIdentity {
            chip_id: H417_QEU6_ID,
            marchid: 0xdc68_d8ae,
            mimpid: 0xdc68_8001,
        };
        assert!(h417_v3f.execution_and_data());
        assert!(!h417_v3f.execution_only());
        assert!(h417_v5f.execution_and_data());
        assert!(!h417_v5f.execution_only());
        assert!(!WchCoreIdentity {
            mimpid: h417_v5f.mimpid + 1,
            ..h417_v5f
        }
        .execution_and_data());
        assert_eq!(
            wch_clocks_for(
                RVSWD,
                &[1_000_000, 3_000_000, 5_000_000, 15_000_000],
                15_000_000,
                true,
                Some(WchTarget::CH32H417),
            )
            .unwrap(),
            [15_000_000]
        );
    }

    enum Fault {
        None,
        WrongClock,
        SdiIo,
        ShadowEcho,
    }

    struct Wire {
        fault: Fault,
        id: u32,
        direct: bool,
        compact: bool,
        phase: u8,
    }

    impl TunnelTransport for Wire {
        fn exchange(&mut self, tunnel: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
            match (tunnel, p) {
                (TUNNEL_CONTROL, [0x20]) => {
                    assert!(matches!(self.phase, 0 | 2));
                    let mut reply = vec![0x20, 0, 2, 0, 0, 0, SDI, 1, 1, 0];
                    reply.extend(9_000_000u32.to_le_bytes());
                    let bitmap = if self.compact { 0x202u128 } else { 0x302 };
                    reply.extend(bitmap.to_le_bytes());
                    reply.extend([RVSWD, 1, 1, 0]);
                    reply.extend(20_000_000u32.to_le_bytes());
                    reply.extend(((1u128 << 20) | (1 << 15) | 2).to_le_bytes());
                    Ok(reply)
                }
                (TUNNEL_CONTROL, [0x21, kind, 0, 0, 0, hz @ ..]) => {
                    if *kind == SDI && matches!(self.fault, Fault::SdiIo) {
                        assert_eq!(hz, 8_000_000u32.to_le_bytes());
                        self.fault = Fault::ShadowEcho;
                        return Ok(vec![0x21, FirmwareStatus::IoFault as u8]);
                    }
                    if *kind == SDI && self.phase == 2 {
                        return Ok(vec![0x21, FirmwareStatus::IoFault as u8]);
                    }
                    if *kind == RVSWD
                        && !self.direct
                        && (self.phase == 0 || hz == 15_000_000u32.to_le_bytes())
                    {
                        return Ok(vec![0x21, FirmwareStatus::IoFault as u8]);
                    }
                    assert_eq!(
                        *kind,
                        if self.phase == 2 || self.direct {
                            RVSWD
                        } else {
                            SDI
                        }
                    );
                    if *kind == SDI {
                        let expected = if self.compact {
                            1_000_000u32
                        } else {
                            8_000_000
                        };
                        assert_eq!(hz, expected.to_le_bytes());
                    }
                    let mut reply = vec![0x21, 0, *kind];
                    reply.resize(10, 0);
                    if matches!(self.fault, Fault::WrongClock) {
                        reply.extend(1_000_000u32.to_le_bytes());
                    } else {
                        reply.extend(hz);
                    }
                    Ok(reply)
                }
                (TUNNEL_RISCV, [1]) => {
                    let mut reply = vec![0; 27];
                    reply[0] = 1;
                    Ok(reply)
                }
                (TUNNEL_RISCV, [5]) => Ok(vec![]),
                (TUNNEL_RISCV, [3, 0x7f, 0, 0, 0]) => {
                    let id = if matches!(self.fault, Fault::ShadowEcho) {
                        self.fault = Fault::None;
                        0x5aa5_8401
                    } else {
                        self.id
                    };
                    Ok([&[3, 0][..], &id.to_le_bytes()].concat())
                }
                (TUNNEL_RISCV, [3, 0x7c, 0, 0, 0]) => Ok(vec![3, 0, 3, 0x84, 0x53, 0x11]),
                (TUNNEL_WCH, [1, 0x7c]) => Ok(vec![1, 0, 1, 0x84, 0x53, 0x11]),
                (TUNNEL_CONTROL, [0x23]) => {
                    assert_eq!(
                        self.phase,
                        if self.direct || !dual_mode(self.id) {
                            0
                        } else {
                            4
                        }
                    );
                    Ok(vec![0x23, 0])
                }
                _ => {
                    assert!(dual_mode(self.id));
                    assert!(!self.direct);
                    match (self.phase, tunnel, p) {
                        (0, TUNNEL_WCH, [2, 0x7e, 1, 4])
                        | (1, TUNNEL_WCH, [2, 0x7d, 3, 0x84])
                        | (2, TUNNEL_RISCV, [4, 0x7e, 0, 0, 0, 1, 0x84, 0xa5, 0x5a])
                        | (3, TUNNEL_RISCV, [4, 0x7d, 0, 0, 0, 3, 0x84, 0xa5, 0x5a]) => {
                            self.phase += 1
                        }
                        _ => panic!("unexpected WCH command {tunnel}: {p:?}"),
                    }
                    Ok(vec![p[0], 0])
                }
            }
        }
        fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
            unreachable!()
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            unreachable!()
        }
        fn max_payload(&self) -> usize {
            8180
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }

    #[test]
    fn fixed_sdi_retries_only_the_requested_clock_and_discards_shadow_echo() {
        let mut session = Session::new(Box::new(Wire {
            id: X315_ID,
            direct: false,
            compact: false,
            phase: 0,
            fault: Fault::SdiIo,
        }));
        session.hello_complete = true;
        session.interface_info = Some(session.interface_info_from_firmware().unwrap());
        assert_eq!(
            session.configure_transport(SDI, 8_000_000).unwrap(),
            8_000_000
        );
        assert_eq!(session.wch_chip_id, Some(X315_ID));
    }

    #[test]
    fn reject_probe_rounding_after_clock_selection() {
        let mut session = Session::new(Box::new(Wire {
            id: X315_ID,
            direct: true,
            compact: false,
            phase: 0,
            fault: Fault::WrongClock,
        }));
        session.hello_complete = true;
        session.interface_info = Some(session.interface_info_from_firmware().unwrap());
        let err = session.configure_transport(RVSWD, 20_000_000).unwrap_err();
        assert!(err
            .to_string()
            .contains("requested 20000000 Hz, probe configured 1000000 Hz"));
        session.release_transport().unwrap();
    }

    #[test]
    fn auto_sdi_recovers_an_interrupted_two_wire_session() {
        let mut session = Session::new(Box::new(Wire {
            id: X315_ID,
            direct: false,
            compact: false,
            phase: 2,
            fault: Fault::None,
        }));
        session.hello_complete = true;
        session.interface_info = Some(session.interface_info_from_firmware().unwrap());
        assert!(session.configure_transport(SDI, 8_000_000).is_err());
        assert_eq!(session.configure_transport(SDI, 0).unwrap(), 8_000_000);
        assert_eq!(session.wch_chip_id, Some(X315_ID));
        session.release_transport().unwrap();
    }

    #[test]
    fn release_recovers_at_one_mhz_after_failed_high_speed_switch() {
        let mut session = Session::new(Box::new(Wire {
            id: X315_ID,
            direct: false,
            compact: false,
            phase: 0,
            fault: Fault::None,
        }));
        session.hello_complete = true;
        session.interface_info = Some(session.interface_info_from_firmware().unwrap());
        assert!(session.configure_transport(RVSWD, 15_000_000).is_err());
        assert_eq!(session.restore_wch_sdi, Some((X315_ID, 8_000_000)));
        session.release_transport().unwrap();
        assert!(session.restore_wch_sdi.is_none());
    }

    #[test]
    fn only_switch_an_identified_dual_mode_chip_after_failed_direct_attach() {
        for (id, direct, compact) in [
            (X315_ID, false, true),
            (X315_ID, false, false),
            (X315_ID, true, false),
            (0x4670_0010, false, false),
            (0x4670_0010, true, false),
            (0x1234_0010, false, false),
            (0x1234_0010, true, false),
        ] {
            let mut s = Session::new(Box::new(Wire {
                id,
                direct,
                compact,
                phase: 0,
                fault: Fault::None,
            }));
            s.hello_complete = true;
            s.interface_info = Some(s.interface_info_from_firmware().unwrap());
            let result = s.configure_transport(RVSWD, 20_000_000);
            if direct || dual_mode(id) {
                assert_eq!(result.unwrap(), 20_000_000);
                assert_eq!(s.trigger_modes(), if dual_mode(id) { 5 } else { 1 });
            } else {
                assert!(matches!(
                    result,
                    Err(ProberError::FirmwareError {
                        status: FirmwareStatus::IoFault,
                        ..
                    })
                ));
            }
            let hz = if compact { 1_000_000 } else { 8_000_000 };
            assert_eq!(
                s.restore_wch_sdi,
                (!direct && dual_mode(id)).then_some((id, hz))
            );
            s.interface_info = None;
            s.release_transport().unwrap();
            assert!(s.restore_wch_sdi.is_none());
        }
    }

    struct H417Wire {
        phase: u8,
    }

    impl TunnelTransport for H417Wire {
        fn exchange(&mut self, tunnel: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
            match (tunnel, p) {
                (TUNNEL_CONTROL, [0x20]) => {
                    let mut reply = vec![0x20, 0, 2, 0, 0, 0, SDI, 1, 1, 0];
                    reply.extend(25_000_000u32.to_le_bytes());
                    let sdi_bitmap = (1u128 << 25) | (1u128 << 8) | (1u128 << 1);
                    reply.extend(sdi_bitmap.to_le_bytes());
                    reply.extend([RVSWD, 1, 1, 0]);
                    reply.extend(15_000_000u32.to_le_bytes());
                    let rvswd_bitmap = (1u128 << 15) | (1u128 << 3) | (1u128 << 1);
                    reply.extend(rvswd_bitmap.to_le_bytes());
                    Ok(reply)
                }
                (TUNNEL_CONTROL, [0x21, kind, 0, 0, 0, hz @ ..]) => {
                    if *kind == RVSWD && self.phase == 0 {
                        return Ok(vec![0x21, FirmwareStatus::IoFault as u8]);
                    }
                    if *kind == SDI {
                        assert_eq!(hz, 25_000_000u32.to_le_bytes());
                    } else if *kind == RVSWD {
                        assert_eq!(hz, 1_000_000u32.to_le_bytes());
                    }
                    let mut reply = vec![0x21, 0, *kind];
                    reply.resize(10, 0);
                    reply.extend(hz);
                    Ok(reply)
                }
                (TUNNEL_RISCV, [1]) => {
                    let mut reply = vec![0; 27];
                    reply[0] = 1;
                    Ok(reply)
                }
                (TUNNEL_RISCV, [5]) => Ok(vec![]),
                (TUNNEL_RISCV, [3, 0x7f, 0, 0, 0]) => {
                    Ok([&[3, 0][..], &H417_QEU6_ID.to_le_bytes()].concat())
                }
                (TUNNEL_WCH, [1, 0x7c]) => Ok(vec![1, 0, 1, 0x84, 0x67, 0x11]),
                (TUNNEL_CONTROL, [0x23]) => {
                    assert_eq!(self.phase, 4);
                    Ok(vec![0x23, 0])
                }
                _ => {
                    match (self.phase, tunnel, p) {
                        (0, TUNNEL_WCH, [2, 0x7e, 1, 4])
                        | (1, TUNNEL_WCH, [2, 0x7d, 3, 0x84])
                        | (2, TUNNEL_RISCV, [4, 0x7e, 0, 0, 0, 1, 0x84, 0xa5, 0x5a])
                        | (3, TUNNEL_RISCV, [4, 0x7d, 0, 0, 0, 3, 0x84, 0xa5, 0x5a]) => {
                            self.phase += 1
                        }
                        _ => panic!("unexpected H417 command {tunnel}: {p:?}"),
                    }
                    Ok(vec![p[0], 0])
                }
            }
        }
        fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
            unreachable!()
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            unreachable!()
        }
        fn max_payload(&self) -> usize {
            8180
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }

    #[test]
    fn ch32h417_switches_from_25mhz_sdi_to_safe_auto_rvswd_and_restores() {
        let mut session = Session::new(Box::new(H417Wire { phase: 0 }));
        session.hello_complete = true;
        session.interface_info = Some(session.interface_info_from_firmware().unwrap());
        let support = session.enumerate_jtag().unwrap();
        let config = probex_proto::SessionConfig {
            clock_hz: 0,
            exact_wch_clock: true,
            wch_target: Some(WchTarget::CH32H417),
            ..Default::default()
        };
        let (actual, link) = session.configure_wch(&support, RVSWD, &config).unwrap();
        assert_eq!(actual, 1_000_000);
        assert_eq!(link.target, Some(WchTarget::CH32H417));
        assert_eq!(link.chip_id, Some(H417_QEU6_ID));
        assert_eq!(link.sdi_handoff_hz, Some(25_000_000));
        assert_eq!(session.trigger_modes(), 5);
        assert_eq!(session.restore_wch_sdi, Some((H417_QEU6_ID, 25_000_000)));
        session.interface_info = None;
        session.release_transport().unwrap();
        assert!(session.restore_wch_sdi.is_none());
    }
}
