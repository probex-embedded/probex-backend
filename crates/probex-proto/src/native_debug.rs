// SPDX-License-Identifier: BSD-3-Clause

use serde::{Deserialize, Serialize};

/// Top-level Arm 0x0E action numbers, also the bit positions in Control 0x2A.
/// APv2 operation 12 is nested under action 11 and has no capability bit.
pub const ARM_NATIVE_STEP_REGISTERS: u8 = 10;
pub const ARM_NATIVE_APV2: u8 = 11;
/// Extension flag in the native action mask, independent of JTAG WAIT recovery.
pub const ARM_NATIVE_APV2_EXTENSIONS: u8 = 12;

/// Firmware primitives available on a transport before a target is attached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeDebugCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cortex_m: Option<NativeDebugProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rv32: Option<NativeDebugProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeDebugProfile {
    pub transports: Vec<NativeDebugTransport>,
    pub operations: Vec<NativeDebugOperation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum NativeDebugTransport {
    RiscvJtag = 1,
    RiscvCjtagOscan1 = 2,
    ArmSwd = 3,
    ArmJtag = 4,
    WchSdi = 5,
    WchRvswd = 6,
    ArmMemapDmi = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeDebugOperation {
    StopSnapshot,
    Halt,
    WaitForStop,
    #[serde(alias = "fpb_dwt_inventory", alias = "trigger_inventory")]
    HardwarePointInventory,
    #[serde(alias = "install_trigger_transaction")]
    InstallHardwarePoint,
    #[serde(alias = "remove_trigger_transaction")]
    RemoveHardwarePoint,
    OperationResult,
    WaitStopSnapshot,
    DmReadv,
    DmWalk,
    GuardedInstructionPatch,
    TriggerCandidates,
    StepPastOwnedBreakpoint,
    CoreStatus,
    #[serde(alias = "guarded_resume")]
    Resume,
    #[serde(alias = "guarded_step")]
    Step,
    /// APv1 step with a register file in the same receipt.
    StepWithRegisters,
    /// Full-address APv2 core control, register capture and receipt lookup.
    Apv2Core,
    Apv2RegisterBatch,
    Apv2HardwarePoints,
    FpbExhaustion,
    WaitResetOrLockup,
    InstallBreakpointGroup,
}

impl NativeDebugOperation {
    /// Decode the action bitmap from ARM native debug `0x0E`.
    pub fn cortex_m(mask: u32) -> Vec<Self> {
        let mut operations = Self::decode(
            mask >> 1,
            &[
                Self::StopSnapshot,
                Self::Halt,
                Self::Resume,
                Self::Step,
                Self::WaitForStop,
                Self::HardwarePointInventory,
                Self::InstallHardwarePoint,
                Self::RemoveHardwarePoint,
                Self::OperationResult,
            ],
        );
        if operations.contains(&Self::StopSnapshot) {
            operations.push(Self::CoreStatus);
        }
        if mask & (1 << ARM_NATIVE_STEP_REGISTERS) != 0 {
            operations.push(Self::StepWithRegisters);
        }
        if mask & (1 << ARM_NATIVE_APV2) != 0 {
            operations.push(Self::Apv2Core);
            if mask & (1 << ARM_NATIVE_APV2_EXTENSIONS) != 0 {
                operations.push(Self::Apv2RegisterBatch);
                if mask & 0x1c0 == 0x1c0 {
                    operations.push(Self::Apv2HardwarePoints);
                }
            }
        }
        if mask & 0x4080 == 0x4080 {
            operations.push(Self::FpbExhaustion);
        }
        if mask & 0x8020 == 0x8020 {
            operations.push(Self::WaitResetOrLockup);
        }
        if mask & 0x10180 == 0x10180 {
            operations.push(Self::InstallBreakpointGroup);
        }
        operations
    }

    /// Decode native RV32 transactions and base RISC-V run-control capabilities.
    pub fn rv32(mask: u32) -> Vec<Self> {
        Self::decode(
            mask,
            &[
                Self::HardwarePointInventory,
                Self::InstallHardwarePoint,
                Self::RemoveHardwarePoint,
                Self::OperationResult,
                Self::GuardedInstructionPatch,
                Self::TriggerCandidates,
                Self::StepPastOwnedBreakpoint,
                Self::CoreStatus,
                Self::Halt,
                Self::Resume,
                Self::Step,
                Self::WaitForStop,
                Self::StopSnapshot,
                Self::WaitStopSnapshot,
                Self::DmReadv,
                Self::DmWalk,
            ],
        )
    }

    fn decode(mask: u32, operations: &[Self]) -> Vec<Self> {
        operations
            .iter()
            .copied()
            .enumerate()
            .filter_map(|(bit, operation)| (mask & (1 << bit) != 0).then_some(operation))
            .collect()
    }
}

impl NativeDebugCapabilities {
    pub fn operations_on(&self, kind: u8) -> &[NativeDebugOperation] {
        [&self.cortex_m, &self.rv32]
            .into_iter()
            .flatten()
            .find(|profile| {
                profile
                    .transports
                    .iter()
                    .any(|&transport| transport as u8 == kind)
            })
            .map_or(&[], |profile| profile.operations.as_slice())
    }
}

impl NativeDebugOperation {
    pub fn is_extension(self) -> bool {
        matches!(
            self,
            Self::GuardedInstructionPatch
                | Self::TriggerCandidates
                | Self::StepPastOwnedBreakpoint
                | Self::DmReadv
                | Self::DmWalk
                | Self::WaitStopSnapshot
                | Self::StepWithRegisters
                | Self::Apv2Core
                | Self::Apv2RegisterBatch
                | Self::Apv2HardwarePoints
                | Self::FpbExhaustion
                | Self::WaitResetOrLockup
                | Self::InstallBreakpointGroup
        )
    }
}

impl NativeDebugProfile {
    pub fn common_operations(&self) -> Vec<NativeDebugOperation> {
        self.operations
            .iter()
            .copied()
            .filter(|op| !op.is_extension())
            .collect()
    }
    pub fn extension_operations(&self) -> Vec<NativeDebugOperation> {
        self.operations
            .iter()
            .copied()
            .filter(|op| op.is_extension())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::NativeDebugOperation::*;
    #[test]
    fn arm_extensions_are_independent_of_rv32_and_nested_commands() {
        use super::{NativeDebugOperation as Op, NativeDebugProfile};
        assert_eq!(
            Op::cortex_m(0x1dffe)[Op::cortex_m(0x1ffe).len()..],
            [FpbExhaustion, WaitResetOrLockup, InstallBreakpointGroup]
        );
        assert!(Op::cortex_m(0x1e000).is_empty());
        assert_eq!(Op::cortex_m(1 << 10), [StepWithRegisters]);
        assert_eq!(Op::cortex_m(1 << 11), [Apv2Core]);
        assert!(Op::cortex_m((1 << 12) | (1 << 31)).is_empty());
        assert_eq!(Op::rv32((1 << 10) | (1 << 11)), [Step, WaitForStop]);
        let profile = NativeDebugProfile {
            transports: vec![],
            operations: Op::cortex_m(0xffe),
        };
        assert_eq!(profile.common_operations(), Op::cortex_m(0x3fe));
        assert_eq!(
            profile.extension_operations(),
            [StepWithRegisters, Apv2Core]
        );
        for (op, key) in [
            (StepWithRegisters, "step_with_registers"),
            (Apv2Core, "apv2_core"),
        ] {
            assert_eq!(serde_json::to_value(op).unwrap(), key);
            assert_eq!(
                serde_json::from_value::<Op>(serde_json::json!(key)).unwrap(),
                op
            );
        }
    }

    #[test]
    fn legacy_json_decodes_to_common_operations() {
        for (old, expected) in [
            ("guarded_resume", Resume),
            ("guarded_step", Step),
            ("trigger_inventory", HardwarePointInventory),
            ("fpb_dwt_inventory", HardwarePointInventory),
            ("install_trigger_transaction", InstallHardwarePoint),
            ("remove_trigger_transaction", RemoveHardwarePoint),
        ] {
            assert_eq!(
                serde_json::from_value::<super::NativeDebugOperation>(serde_json::json!(old))
                    .unwrap(),
                expected
            );
            assert_ne!(serde_json::to_value(expected).unwrap(), old);
        }
    }
}
