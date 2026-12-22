// SPDX-License-Identifier: BSD-3-Clause

//! HPM Prober Core - Session engine library
//!
//! This crate contains:
//! - USB transport layer (ONLY place in repo that touches USB)
//! - Firmware protocol tunnel
//! - Session engine state machine
//! - Typed error system
//!
//! The daemon is a thin wrapper around this library.

mod errors;
pub mod flash_map;
mod periodic_region;
#[cfg(not(target_arch = "wasm32"))]
mod probes;
mod protocol;
mod session;
// Only the transport trait and receipts are used by the browser wire.
#[cfg_attr(target_arch = "wasm32", allow(dead_code, unused_imports))]
mod usb;
pub mod util;
pub use probex_proto::clock;
pub mod wire;

// Re-export public API
pub use periodic_region::{
    RegionDumpRequest, RegionFrame, RegionSet, SampleRegion, FAILED_REGION_UNKNOWN,
    MAX_REGIONS as MAX_SAMPLE_REGIONS, OP_PERIODIC_REGION_DUMP,
    RESPONSE_HEADER as REGION_RESPONSE_HEADER, TIMESTAMP_SIZE as REGION_TIMESTAMP_SIZE,
};

// Re-export public API
pub use errors::{FirmwareStatus, ProberError};
#[cfg(not(target_arch = "wasm32"))]
pub use probes::{
    auto_select_probe, boot_rom_pid, firmware_present, list_probes, resolve_all, resolve_probe,
    resolve_proxy_probe, ResolvedProbe, BOOT_ROM_PID_MAX,
};
pub use protocol::{
    riscv_misa_extensions, CdcStats, DebugModuleInfo, ElectricalCapabilities,
    ElectricalPresetSetResult, ElectricalStatus, FirmwareBuildInfo, HartState, InterfaceInfo,
    JtagFrequencySupport, ResetMethod, RiscvJtagDtm, StatusLedState, TransportStatus,
    VoltagePreset, CAP_ADVANCED_TRIGGER, CAP_BOUNDED_HART_RESET, CAP_BOUNDED_RESET, CAP_CSR_BATCH,
    CAP_DM_READV, CAP_DM_STOP, CAP_DM_WAIT, CAP_DM_WALK, CAP_GD32VF103_CHAIN, CAP_GUARDED_FENCE_I,
    CAP_HART_RESET, CAP_MEMORY_ABSTRACT_ONLY, CAP_MEMORY_EXACT, CAP_MEMORY_READ_STREAM,
    CAP_MEMORY_RING_SBA, CAP_MEMORY_WRITE_STREAM, CAP_NAPOT_TRIGGER,
    CAP_PERIODIC_MEMORY_BLOCK_DUMP, CAP_PERIODIC_MEMORY_DUMP, CAP_PERIODIC_REGION_DUMP,
    CAP_PROGBUF_MEMORY, CAP_PROGBUF_WORD_ACCESS, CAP_REGISTER_BATCH, CAP_RESET_FLAG_IS_ONESHOT,
    CAP_RESET_GPCR_SOFT, CAP_RESET_HALT_FLAG, CAP_RESET_SOC_WRITES, CAP_RV32_NATIVE_DEBUG,
    CAP_RV32_STEP_PAST, CAP_RV32_TRIGGER_EVIDENCE, CAP_SBA_DMA, CAP_SBA_DMA_READ,
    CAP_SBA_DMA_WRITE, CAP_SBA_MEMORY, CAP_WAIT_HART_STOP, MEMORY_RING_MAX_READ_DATA,
    MEMORY_RING_MAX_WRITE_DATA, TUNNEL_ARM, TUNNEL_CJTAG, TUNNEL_CONTROL, TUNNEL_JTAG,
    TUNNEL_RISCV, TUNNEL_WCH,
};
#[cfg(unix)]
pub use session::export_flash_recovery_record;
pub use session::flashloader::{
    geometry_from_words, Borrowed as FlashloaderBorrowed, CodeFlash as RiscvCodeFlash,
    Entry as FlashloaderEntry, FlashGeometry, Gd32vf103Flash, Loader as FlashLoader,
    Manifest as FlashloaderManifest, WchCodeFlash,
};
pub use session::gpio::{
    GpioCapabilities, GpioLease, GpioLine, GpioLineConfig, GpioRecord, GpioResult, GpioRun,
    GpioSample, GpioStep,
};
pub use session::spi::{
    SpiCapabilities, SpiChipSelect, SpiConfig, SpiExecution, SpiPhasedReadCapabilities, SpiRequest,
    SpiStep, SpiStreamExecution,
};
pub use session::{
    arm_core_reg_name, resolve_arm_core_reg_selector, wch_recommended_hz, ArmCoreRegBatchResult,
    ArmCoreRegItemResult, ArmCoreRegOp, ArmCoreStatus, ArmDapBatchFailure, ArmDapBatchItem,
    ArmDapBatchOp, ArmDapBatchResult, ArmDapBatchTransport, ArmDapTransferResult,
    ArmDfpCapabilities, ArmNresetOp, ArmPeriodicDumpResult, ArmPeriodicRegion, ArmPeriodicSample,
    ArmPowerUpResult, ArmRttReply, ArmRttTransfer, ArmSwdProbeResult, ArmSwjPinCapabilities,
    BreakpointKind, CsrBatchResult, CsrOperation, DmInfo, FlashPhase, FlashPolicy, GpcrGeometry,
    HardwareTriggerCounts, HartStop, HartStopState, JtagSequenceSegment, JtagTunnelInfo,
    RegisterWrite, ResetDelay, ResetKind, ResetOutcome, ResetRequest, RttChannel, RttControlBlock,
    Session, StopRegisters, TargetState, TriggerInfo, TriggerInventory, TriggerPrecision,
    TriggerStopEvidence, VerifyMismatch, VerifyReport, WaitHartStopRequest, WaitTrigger,
    WchCoreIdentity, OP_WAIT_HART_STOP, RVSWD_MAX_HZ, X315_SDI_HZ,
};
pub use session::{
    ArmCaptureEvent, ArmCaptureRtt, ArmCaptureWithRtt, NativeStepReceipt, Rv32NativeReceipt,
    TriggerCandidate, TriggerCandidateReport,
};
pub use session::{ArmDapBatchExecution, ArmDapBatchExecutionFailure};
pub use session::{ArmNativeCapabilities, ArmNativeOp, ArmNativeReceipt, ArmPointKind};
pub use session::{CaptureOutput, CaptureReport, PrimitiveBatch, PrimitiveRead, PrimitiveValue};
#[cfg(not(target_arch = "wasm32"))]
pub use usb::UsbTransport;
pub use usb::{
    ProbeInfo, SbaDmaData, TransportError, TransportMetrics, TunnelTransport, CAPTURE_IN_TRANSFERS,
    PID, VID,
};
pub use wire::{CortexWire, MockCortexWire};

pub use probex_proto::{ExactMemoryReceipt, ExactMemoryStage, EXACT_MEMORY_MAX_BYTES};
