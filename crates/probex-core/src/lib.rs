// SPDX-License-Identifier: BSD-3-Clause

//! ProbeX Core - Session engine library
//!
//! This crate contains:
//! - Firmware protocol tunnel framing and `TunnelTransport` trait
//! - Session engine state machine (independent of OS USB/socket handles)
//! - Typed error system
//!
//! Native USB bulk and stream-proxy (`tcp://` / `unix://`) transports live in
//! `probex-transport-native`.

mod errors;
pub use probex_flash_meta::flash_map;
mod periodic_region;
mod protocol;
mod session;
pub mod swo_baud;
pub mod swo_target;
pub use session::{
    ArmStreamBlock, ArmStreamPlan, ArmStreamRate, ArmStreamReport, ItmDecoder, SwoCommand,
    SwoDriver, SwoPreview, SwoReply, SwoReport, SwoSource, SwoTargetReport,
};
#[path = "usb.rs"]
pub mod transport_wire;
use transport_wire as usb;
pub mod util;
pub use probex_clock as clock;
pub mod wire;

// Re-export public API
pub use periodic_region::{
    RegionDumpRequest, RegionFrame, RegionSet, SampleRegion, CANCEL_MEMORY_STREAM,
    FAILED_REGION_UNKNOWN, MAX_REGIONS as MAX_SAMPLE_REGIONS, OP_PERIODIC_REGION_DUMP,
    RESPONSE_HEADER as REGION_RESPONSE_HEADER, TIMESTAMP_SIZE as REGION_TIMESTAMP_SIZE,
};

// Re-export public API
pub use errors::{FirmwareStatus, ProberError};
pub use protocol::{
    riscv_misa_extensions, CdcStats, DebugModuleInfo, ElectricalCapabilities,
    ElectricalPresetSetResult, ElectricalStatus, FirmwareBuildInfo, HartState, InterfaceInfo,
    JtagFrequencySupport, ResetMethod, RiscvJtagDtm, SharedProfile, StatusLedState,
    TransportStatus, VoltagePreset, CAP_ADVANCED_TRIGGER, CAP_BOUNDED_HART_RESET,
    CAP_BOUNDED_RESET, CAP_CSR_BATCH, CAP_DMI_RESET, CAP_DM_INFO, CAP_DM_READV, CAP_DM_STOP,
    CAP_DM_WAIT, CAP_DM_WALK, CAP_DTM_HARD_RECOVERY, CAP_GD32VF103_CHAIN, CAP_GUARDED_FENCE_I,
    CAP_HART_RESET, CAP_HART_RUN_CONTROL, CAP_MEMORY_ABSTRACT_ONLY, CAP_MEMORY_BATCH,
    CAP_MEMORY_EXACT, CAP_MEMORY_READ_STREAM, CAP_MEMORY_RING_SBA, CAP_MEMORY_WRITE_STREAM,
    CAP_NAPOT_TRIGGER, CAP_PERIODIC_MEMORY_BLOCK_DUMP, CAP_PERIODIC_MEMORY_DUMP,
    CAP_PERIODIC_REGION_DUMP, CAP_PROGBUF_MEMORY, CAP_PROGBUF_WORD_ACCESS, CAP_REGISTER_BATCH,
    CAP_RESET_FLAG_IS_ONESHOT, CAP_RESET_GPCR_SOFT, CAP_RESET_HALT_FLAG, CAP_RESET_SOC_WRITES,
    CAP_RV32_NATIVE_DEBUG, CAP_RV32_STEP_PAST, CAP_RV32_TRIGGER_EVIDENCE, CAP_SBA_DMA,
    CAP_SBA_DMA_READ, CAP_SBA_DMA_WRITE, CAP_SBA_MEMORY, CAP_WAIT_HART_STOP,
    MEMORY_RING_MAX_READ_DATA, MEMORY_RING_MAX_WRITE_DATA, TUNNEL_ARM, TUNNEL_CJTAG,
    TUNNEL_CONTROL, TUNNEL_JTAG, TUNNEL_RISCV, TUNNEL_SPI, TUNNEL_WCH,
};
#[cfg(unix)]
pub use session::export_flash_recovery_record;
pub use session::flashloader::{
    geometry_from_words, Ag32CodeFlash, Borrowed as FlashloaderBorrowed,
    CodeFlash as RiscvCodeFlash, Entry as FlashloaderEntry, FlashGeometry, Gd32vf103Flash,
    Gd32vw553Flash, Loader as FlashLoader, Manifest as FlashloaderManifest, WchCodeFlash,
};
pub use session::gpio::{
    GpioCapabilities, GpioLease, GpioLine, GpioLineConfig, GpioRecord, GpioResult, GpioRun,
    GpioSample, GpioStep,
};
#[cfg(feature = "hil-diagnostics")]
pub use session::hil_crc32;
pub use session::spi::{
    SpiCapabilities, SpiChipSelect, SpiConfig, SpiExecution, SpiPhasedReadCapabilities, SpiRequest,
    SpiStep, SpiStreamExecution,
};
pub use session::{
    arm_core_reg_name, resolve_arm_core_reg_selector, wch_recommended_hz, ArmCoreRegBatchResult,
    ArmCoreRegItemResult, ArmCoreRegOp, ArmCoreStatus, ArmDapBatchFailure, ArmDapBatchItem,
    ArmDapBatchOp, ArmDapBatchResult, ArmDapBatchTransport, ArmDapCleanup, ArmDapDiagnostic,
    ArmDapRecovery, ArmDapReport, ArmDapStage, ArmDapTransferResult, ArmDfpCapabilities,
    ArmNresetOp, ArmPeriodicDumpResult, ArmPeriodicRegion, ArmPeriodicSample, ArmPowerUpResult,
    ArmRttReply, ArmRttTransfer, ArmSwdProbeResult, ArmSwjPinCapabilities, BreakpointKind,
    CsrBatchResult, CsrOperation, DmInfo, FlashPhase, FlashPolicy, GpcrGeometry,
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
pub use session::{ArmDapBatchExecution, ArmDapBatchExecutionFailure, SwdCheck};
pub use session::{
    ArmNativeCapabilities, ArmNativeOp, ArmNativeReceipt, ArmNativeState, ArmPointKind, ArmRun,
    ArmRunResult,
};
pub use session::{CaptureOutput, CaptureReport, PrimitiveBatch, PrimitiveRead, PrimitiveValue};
pub use session::{ProbeFault, ProbeLimits};
pub use usb::{
    ProbeInfo, SbaDmaData, TransportError, TransportMetrics, TunnelTransport, CAPTURE_IN_TRANSFERS,
    PID, VID,
};
pub use wire::{Apv2Action, Apv2Stop, CortexWire, MockCortexWire};

pub use probex_proto::{ExactMemoryReceipt, ExactMemoryStage, EXACT_MEMORY_MAX_BYTES};
