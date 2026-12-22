// SPDX-License-Identifier: BSD-3-Clause

use serde::{Deserialize, Serialize};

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
