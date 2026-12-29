// SPDX-License-Identifier: BSD-3-Clause

//! Hardware-neutral Cortex-M wire operations used by the flash executor.

use crate::{
    ArmCoreRegBatchResult, ArmCoreRegOp, ArmCoreStatus, ArmDapBatchOp, ArmDapBatchResult,
    ArmDapBatchTransport, ArmDapTransferResult, ArmDfpCapabilities, ArmNativeCapabilities,
    ArmNativeOp, ArmNativeReceipt, ArmNresetOp, ArmPowerUpResult, ArmSwdProbeResult,
    ArmSwjPinCapabilities, ProberError, Session,
};

/// Core actions which address a full ADIv6 MEM-AP component.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Apv2Action {
    Status,
    Halt,
    Resume,
    Step,
    Wait { after: u32, wait_ms: u16 },
    Registers,
    StepRegisters,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Apv2Stop {
    pub receipt: ArmNativeReceipt,
    pub core: ArmCoreStatus,
    pub registers: Option<[u32; 17]>,
}

/// The exact ARM operation surface needed by `probex-cortex`.
pub trait CortexWire {
    /// Sample the SWD debug port on the existing connection, without reattaching.
    fn swd_check(&mut self, _clock: u32, _check: crate::SwdCheck) -> Result<String, String> {
        Err("SWD link check unavailable on this wire".into())
    }
    fn arm_native_capabilities(&mut self) -> Result<Option<ArmNativeCapabilities>, ProberError> {
        Ok(None)
    }
    /// None means unsupported before execution. Errors must never trigger a second step.
    fn arm_apv2_core(
        &mut self,
        _clock: u32,
        _base: u64,
        _action: Apv2Action,
    ) -> Result<Option<Apv2Stop>, ProberError> {
        Ok(None)
    }
    fn arm_apv2_point(
        &mut self,
        _clock: u32,
        _base: u64,
        _op: ArmNativeOp,
    ) -> Result<ArmNativeReceipt, ProberError> {
        Err(ProberError::NotImplemented {
            operation: "arm_apv2_point".into(),
        })
    }
    fn arm_apv2_registers_batch(
        &mut self,
        _clock: u32,
        _base: u64,
        _ops: &[ArmCoreRegOp],
    ) -> Result<Option<ArmCoreRegBatchResult>, ProberError> {
        Ok(None)
    }
    fn arm_step_registers(
        &mut self,
        _clock: u32,
        _ap: u8,
    ) -> Result<Option<(ArmCoreStatus, [u32; 17])>, ProberError> {
        Ok(None)
    }
    fn arm_native_command(
        &mut self,
        _clock: u32,
        _ap: u8,
        _op: ArmNativeOp,
    ) -> Result<ArmNativeReceipt, ProberError> {
        Err(ProberError::NotImplemented {
            operation: "arm_native_command".into(),
        })
    }
    fn arm_dfp_capabilities(&mut self) -> Result<Option<ArmDfpCapabilities>, ProberError>;
    fn arm_swj_pin_capabilities(&mut self) -> Result<ArmSwjPinCapabilities, ProberError>;
    fn arm_swj_pins(
        &mut self,
        transport: ArmDapBatchTransport,
        output: u8,
        select: u8,
        wait_us: u32,
    ) -> Result<u8, ProberError>;
    fn arm_swd_probe(&mut self, clock_hz: u32) -> Result<ArmSwdProbeResult, ProberError>;
    fn arm_jtag_attach(&mut self, clock_hz: u32, bypass_ir_bits: u8) -> Result<u32, ProberError>;
    fn arm_jtag_attach_from_idle(
        &mut self,
        clock_hz: u32,
        bypass_ir_bits: u8,
    ) -> Result<u32, ProberError>;
    fn arm_jtag_attach_chain(
        &mut self,
        clock_hz: u32,
        active_tap: u8,
        ir_lengths: &[u8],
        from_idle: bool,
    ) -> Result<u32, ProberError>;
    #[allow(clippy::too_many_arguments)]
    fn arm_dap_transfer(
        &mut self,
        clock_hz: u32,
        ap_not_dp: bool,
        read: bool,
        reg_addr_bits: u8,
        check_overrun: bool,
        line_reset: bool,
        write_data: u32,
    ) -> Result<ArmDapTransferResult, ProberError>;
    /// Complete a caller-owned SWD AP transaction. A confirmed WAIT has
    /// ACK 2 and no valid data. Raw DP reads retain their normal error API.
    fn arm_swd_posted_result(
        &mut self,
        clock_hz: u32,
    ) -> Result<ArmDapTransferResult, ProberError> {
        self.arm_dap_transfer(clock_hz, false, true, 12, false, false, 0)
    }
    fn arm_dap_power_up(&mut self, clock_hz: u32) -> Result<ArmPowerUpResult, ProberError>;
    fn arm_validate_dap_batch(
        &self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<(), ProberError>;
    fn arm_execute_dap_batch(
        &mut self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<ArmDapBatchResult, ProberError>;
    fn arm_execute_dap_batch_report(
        &mut self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<crate::ArmDapReport<ArmDapBatchResult>, ProberError> {
        Ok(crate::ArmDapReport {
            result: self.arm_execute_dap_batch(capabilities, transport, clock_hz, ops)?,
            diagnostic: None,
        })
    }

    fn arm_nreset(&mut self, op: ArmNresetOp) -> Result<bool, ProberError>;
    fn arm_mem_read(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
        words: u32,
    ) -> Result<Vec<u8>, ProberError>;
    /// None means this adapter issued no read. Errors must not be retried.
    fn arm_apv2_mem_read(
        &mut self,
        _clock_hz: u32,
        _base: u64,
        _address: u32,
        _words: u32,
    ) -> Result<Option<Vec<u8>>, ProberError> {
        Ok(None)
    }
    fn arm_apv2_mem_write(
        &mut self,
        _clock: u32,
        _base: u64,
        _address: u32,
        _data: &[u8],
    ) -> Result<Option<()>, ProberError> {
        Ok(None)
    }
    fn arm_jtag_apv2_mem_read(
        &mut self,
        _clock_hz: u32,
        _base: u64,
        _address: u32,
        _words: u32,
    ) -> Result<Option<Vec<u8>>, ProberError> {
        Ok(None)
    }
    fn arm_jtag_apv2_mem_write(
        &mut self,
        _clock: u32,
        _base: u64,
        _address: u32,
        _data: &[u8],
    ) -> Result<Option<()>, ProberError> {
        Ok(None)
    }
    fn arm_mem_write(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
        data: &[u8],
    ) -> Result<(), ProberError>;
    fn arm_core_status(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError>;
    fn arm_core_halt(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError>;
    fn arm_core_resume(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError>;
    fn arm_core_step(
        &mut self,
        clock_hz: u32,
        ap: u8,
        steps: u32,
    ) -> Result<ArmCoreStatus, ProberError>;
    fn arm_core_registers_batch(
        &mut self,
        clock_hz: u32,
        ap: u8,
        ops: &[ArmCoreRegOp],
    ) -> Result<ArmCoreRegBatchResult, ProberError>;
    fn release_transport(&mut self) -> Result<(), ProberError>;
}

impl<T: CortexWire + ?Sized> CortexWire for &mut T {
    fn swd_check(&mut self, clock: u32, check: crate::SwdCheck) -> Result<String, String> {
        (**self).swd_check(clock, check)
    }
    fn arm_native_capabilities(&mut self) -> Result<Option<ArmNativeCapabilities>, ProberError> {
        (**self).arm_native_capabilities()
    }
    fn arm_apv2_core(
        &mut self,
        clock: u32,
        base: u64,
        action: Apv2Action,
    ) -> Result<Option<Apv2Stop>, ProberError> {
        (**self).arm_apv2_core(clock, base, action)
    }
    fn arm_apv2_point(
        &mut self,
        clock: u32,
        base: u64,
        op: ArmNativeOp,
    ) -> Result<ArmNativeReceipt, ProberError> {
        (**self).arm_apv2_point(clock, base, op)
    }
    fn arm_apv2_registers_batch(
        &mut self,
        clock: u32,
        base: u64,
        ops: &[ArmCoreRegOp],
    ) -> Result<Option<ArmCoreRegBatchResult>, ProberError> {
        (**self).arm_apv2_registers_batch(clock, base, ops)
    }
    fn arm_step_registers(
        &mut self,
        clock: u32,
        ap: u8,
    ) -> Result<Option<(ArmCoreStatus, [u32; 17])>, ProberError> {
        (**self).arm_step_registers(clock, ap)
    }
    fn arm_native_command(
        &mut self,
        clock: u32,
        ap: u8,
        op: ArmNativeOp,
    ) -> Result<ArmNativeReceipt, ProberError> {
        (**self).arm_native_command(clock, ap, op)
    }
    fn arm_dfp_capabilities(&mut self) -> Result<Option<ArmDfpCapabilities>, ProberError> {
        (**self).arm_dfp_capabilities()
    }

    fn arm_swj_pin_capabilities(&mut self) -> Result<ArmSwjPinCapabilities, ProberError> {
        (**self).arm_swj_pin_capabilities()
    }

    fn arm_swj_pins(
        &mut self,
        transport: ArmDapBatchTransport,
        output: u8,
        select: u8,
        wait_us: u32,
    ) -> Result<u8, ProberError> {
        (**self).arm_swj_pins(transport, output, select, wait_us)
    }

    fn arm_swd_probe(&mut self, clock_hz: u32) -> Result<ArmSwdProbeResult, ProberError> {
        (**self).arm_swd_probe(clock_hz)
    }

    fn arm_jtag_attach(&mut self, clock_hz: u32, bypass_ir_bits: u8) -> Result<u32, ProberError> {
        (**self).arm_jtag_attach(clock_hz, bypass_ir_bits)
    }

    fn arm_jtag_attach_from_idle(
        &mut self,
        clock_hz: u32,
        bypass_ir_bits: u8,
    ) -> Result<u32, ProberError> {
        (**self).arm_jtag_attach_from_idle(clock_hz, bypass_ir_bits)
    }

    fn arm_jtag_attach_chain(
        &mut self,
        clock_hz: u32,
        active_tap: u8,
        ir_lengths: &[u8],
        from_idle: bool,
    ) -> Result<u32, ProberError> {
        (**self).arm_jtag_attach_chain(clock_hz, active_tap, ir_lengths, from_idle)
    }

    fn arm_dap_transfer(
        &mut self,
        clock_hz: u32,
        ap_not_dp: bool,
        read: bool,
        reg_addr_bits: u8,
        check_overrun: bool,
        line_reset: bool,
        write_data: u32,
    ) -> Result<ArmDapTransferResult, ProberError> {
        (**self).arm_dap_transfer(
            clock_hz,
            ap_not_dp,
            read,
            reg_addr_bits,
            check_overrun,
            line_reset,
            write_data,
        )
    }

    fn arm_swd_posted_result(
        &mut self,
        clock_hz: u32,
    ) -> Result<ArmDapTransferResult, ProberError> {
        (**self).arm_swd_posted_result(clock_hz)
    }
    fn arm_dap_power_up(&mut self, clock_hz: u32) -> Result<ArmPowerUpResult, ProberError> {
        (**self).arm_dap_power_up(clock_hz)
    }

    fn arm_validate_dap_batch(
        &self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<(), ProberError> {
        (**self).arm_validate_dap_batch(capabilities, transport, clock_hz, ops)
    }

    fn arm_execute_dap_batch(
        &mut self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<ArmDapBatchResult, ProberError> {
        (**self).arm_execute_dap_batch(capabilities, transport, clock_hz, ops)
    }

    fn arm_execute_dap_batch_report(
        &mut self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<crate::ArmDapReport<ArmDapBatchResult>, ProberError> {
        (**self).arm_execute_dap_batch_report(capabilities, transport, clock_hz, ops)
    }

    fn arm_nreset(&mut self, op: ArmNresetOp) -> Result<bool, ProberError> {
        (**self).arm_nreset(op)
    }

    fn arm_mem_read(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
        words: u32,
    ) -> Result<Vec<u8>, ProberError> {
        (**self).arm_mem_read(clock_hz, ap, address, words)
    }

    fn arm_apv2_mem_read(
        &mut self,
        clock_hz: u32,
        base: u64,
        address: u32,
        words: u32,
    ) -> Result<Option<Vec<u8>>, ProberError> {
        (**self).arm_apv2_mem_read(clock_hz, base, address, words)
    }
    fn arm_apv2_mem_write(
        &mut self,
        clock: u32,
        base: u64,
        address: u32,
        data: &[u8],
    ) -> Result<Option<()>, ProberError> {
        (**self).arm_apv2_mem_write(clock, base, address, data)
    }
    fn arm_jtag_apv2_mem_read(
        &mut self,
        clock_hz: u32,
        base: u64,
        address: u32,
        words: u32,
    ) -> Result<Option<Vec<u8>>, ProberError> {
        (**self).arm_jtag_apv2_mem_read(clock_hz, base, address, words)
    }
    fn arm_jtag_apv2_mem_write(
        &mut self,
        clock: u32,
        base: u64,
        address: u32,
        data: &[u8],
    ) -> Result<Option<()>, ProberError> {
        (**self).arm_jtag_apv2_mem_write(clock, base, address, data)
    }
    fn arm_mem_write(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
        data: &[u8],
    ) -> Result<(), ProberError> {
        (**self).arm_mem_write(clock_hz, ap, address, data)
    }

    fn arm_core_status(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError> {
        (**self).arm_core_status(clock_hz, ap)
    }

    fn arm_core_halt(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError> {
        (**self).arm_core_halt(clock_hz, ap)
    }

    fn arm_core_resume(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError> {
        (**self).arm_core_resume(clock_hz, ap)
    }

    fn arm_core_step(
        &mut self,
        clock_hz: u32,
        ap: u8,
        steps: u32,
    ) -> Result<ArmCoreStatus, ProberError> {
        (**self).arm_core_step(clock_hz, ap, steps)
    }

    fn arm_core_registers_batch(
        &mut self,
        clock_hz: u32,
        ap: u8,
        ops: &[ArmCoreRegOp],
    ) -> Result<ArmCoreRegBatchResult, ProberError> {
        (**self).arm_core_registers_batch(clock_hz, ap, ops)
    }

    fn release_transport(&mut self) -> Result<(), ProberError> {
        (**self).release_transport()
    }
}

impl CortexWire for Session {
    fn swd_check(&mut self, clock: u32, check: crate::SwdCheck) -> Result<String, String> {
        check.execute(self, clock)
    }
    fn arm_native_capabilities(&mut self) -> Result<Option<ArmNativeCapabilities>, ProberError> {
        Session::arm_native_capabilities(self)
    }
    fn arm_apv2_core(
        &mut self,
        clock: u32,
        base: u64,
        action: Apv2Action,
    ) -> Result<Option<Apv2Stop>, ProberError> {
        self.try_apv2_core(clock, base, action)
    }
    fn arm_apv2_point(
        &mut self,
        clock: u32,
        base: u64,
        op: ArmNativeOp,
    ) -> Result<ArmNativeReceipt, ProberError> {
        Session::arm_apv2_point(self, clock, base, op)
    }
    fn arm_apv2_registers_batch(
        &mut self,
        clock: u32,
        base: u64,
        ops: &[ArmCoreRegOp],
    ) -> Result<Option<ArmCoreRegBatchResult>, ProberError> {
        Session::arm_apv2_registers_batch(self, clock, base, ops)
    }
    fn arm_step_registers(
        &mut self,
        clock: u32,
        ap: u8,
    ) -> Result<Option<(ArmCoreStatus, [u32; 17])>, ProberError> {
        self.try_step_registers(clock, ap)
    }
    fn arm_native_command(
        &mut self,
        clock: u32,
        ap: u8,
        op: ArmNativeOp,
    ) -> Result<ArmNativeReceipt, ProberError> {
        Session::arm_native_command(self, clock, ap, op)
    }
    fn arm_dfp_capabilities(&mut self) -> Result<Option<ArmDfpCapabilities>, ProberError> {
        Session::arm_dfp_capabilities(self)
    }

    fn arm_swj_pin_capabilities(&mut self) -> Result<ArmSwjPinCapabilities, ProberError> {
        Session::arm_swj_pin_capabilities(self)
    }

    fn arm_swj_pins(
        &mut self,
        transport: ArmDapBatchTransport,
        output: u8,
        select: u8,
        wait_us: u32,
    ) -> Result<u8, ProberError> {
        Session::arm_swj_pins(self, transport, output, select, wait_us)
    }

    fn arm_swd_probe(&mut self, clock_hz: u32) -> Result<ArmSwdProbeResult, ProberError> {
        Session::arm_swd_probe(self, clock_hz)
    }

    fn arm_jtag_attach(&mut self, clock_hz: u32, bypass_ir_bits: u8) -> Result<u32, ProberError> {
        Session::arm_jtag_attach(self, clock_hz, bypass_ir_bits)
    }

    fn arm_jtag_attach_from_idle(
        &mut self,
        clock_hz: u32,
        bypass_ir_bits: u8,
    ) -> Result<u32, ProberError> {
        Session::arm_jtag_attach_from_idle(self, clock_hz, bypass_ir_bits)
    }

    fn arm_jtag_attach_chain(
        &mut self,
        clock_hz: u32,
        active_tap: u8,
        ir_lengths: &[u8],
        from_idle: bool,
    ) -> Result<u32, ProberError> {
        Session::arm_jtag_attach_chain(self, clock_hz, active_tap, ir_lengths, from_idle)
    }

    fn arm_dap_transfer(
        &mut self,
        clock_hz: u32,
        ap_not_dp: bool,
        read: bool,
        reg_addr_bits: u8,
        check_overrun: bool,
        line_reset: bool,
        write_data: u32,
    ) -> Result<ArmDapTransferResult, ProberError> {
        Session::arm_dap_transfer(
            self,
            clock_hz,
            ap_not_dp,
            read,
            reg_addr_bits,
            check_overrun,
            line_reset,
            write_data,
        )
    }

    fn arm_swd_posted_result(
        &mut self,
        clock_hz: u32,
    ) -> Result<ArmDapTransferResult, ProberError> {
        self.swd_posted_result(clock_hz)
    }
    fn arm_dap_power_up(&mut self, clock_hz: u32) -> Result<ArmPowerUpResult, ProberError> {
        Session::arm_dap_power_up(self, clock_hz)
    }

    fn arm_validate_dap_batch(
        &self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<(), ProberError> {
        Session::arm_validate_dap_batch(self, capabilities, transport, clock_hz, ops)
    }

    fn arm_execute_dap_batch(
        &mut self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<ArmDapBatchResult, ProberError> {
        Session::arm_execute_dap_batch(self, capabilities, transport, clock_hz, ops)
    }

    fn arm_execute_dap_batch_report(
        &mut self,
        capabilities: ArmDfpCapabilities,
        transport: ArmDapBatchTransport,
        clock_hz: u32,
        ops: &[ArmDapBatchOp],
    ) -> Result<crate::ArmDapReport<ArmDapBatchResult>, ProberError> {
        Session::arm_execute_dap_batch_report(self, capabilities, transport, clock_hz, ops)
    }

    fn arm_nreset(&mut self, op: ArmNresetOp) -> Result<bool, ProberError> {
        Session::arm_nreset(self, op)
    }

    fn arm_mem_read(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
        words: u32,
    ) -> Result<Vec<u8>, ProberError> {
        Session::arm_mem_read(self, clock_hz, ap, address, words)
    }

    fn arm_apv2_mem_read(
        &mut self,
        clock_hz: u32,
        base: u64,
        address: u32,
        words: u32,
    ) -> Result<Option<Vec<u8>>, ProberError> {
        Session::arm_apv2_mem_read(self, clock_hz, base, address, words)
    }
    fn arm_apv2_mem_write(
        &mut self,
        clock: u32,
        base: u64,
        address: u32,
        data: &[u8],
    ) -> Result<Option<()>, ProberError> {
        Session::arm_apv2_mem_write(self, clock, base, address, data)
    }
    fn arm_jtag_apv2_mem_read(
        &mut self,
        clock_hz: u32,
        base: u64,
        address: u32,
        words: u32,
    ) -> Result<Option<Vec<u8>>, ProberError> {
        if self.apv2_link() != ArmDapBatchTransport::Jtag {
            return Ok(None);
        }
        Session::arm_apv2_mem_read(self, clock_hz, base, address, words)
    }
    fn arm_jtag_apv2_mem_write(
        &mut self,
        clock: u32,
        base: u64,
        address: u32,
        data: &[u8],
    ) -> Result<Option<()>, ProberError> {
        if self.apv2_link() != ArmDapBatchTransport::Jtag {
            return Ok(None);
        }
        Session::arm_apv2_mem_write(self, clock, base, address, data)
    }
    fn arm_mem_write(
        &mut self,
        clock_hz: u32,
        ap: u8,
        address: u32,
        data: &[u8],
    ) -> Result<(), ProberError> {
        Session::arm_mem_write(self, clock_hz, ap, address, data)
    }

    fn arm_core_status(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError> {
        Session::arm_core_status(self, clock_hz, ap)
    }

    fn arm_core_halt(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError> {
        Session::arm_core_halt(self, clock_hz, ap)
    }

    fn arm_core_resume(&mut self, clock_hz: u32, ap: u8) -> Result<ArmCoreStatus, ProberError> {
        Session::arm_core_resume(self, clock_hz, ap)
    }

    fn arm_core_step(
        &mut self,
        clock_hz: u32,
        ap: u8,
        steps: u32,
    ) -> Result<ArmCoreStatus, ProberError> {
        Session::arm_core_step(self, clock_hz, ap, steps)
    }

    fn arm_core_registers_batch(
        &mut self,
        clock_hz: u32,
        ap: u8,
        ops: &[ArmCoreRegOp],
    ) -> Result<ArmCoreRegBatchResult, ProberError> {
        Session::arm_core_registers_batch(self, clock_hz, ap, ops)
    }

    fn release_transport(&mut self) -> Result<(), ProberError> {
        Session::release_transport(self)
    }
}

/// A deterministic wire double for failure-injection tests.
#[derive(Debug, Default)]
pub struct MockCortexWire {
    pub calls: Vec<&'static str>,
    pub fail_at: Option<&'static str>,
}

impl MockCortexWire {
    fn record(&mut self, operation: &'static str) -> Result<(), ProberError> {
        self.calls.push(operation);
        if self.fail_at == Some(operation) {
            return Err(ProberError::NotImplemented {
                operation: operation.into(),
            });
        }
        Ok(())
    }
}

impl CortexWire for MockCortexWire {
    fn arm_dfp_capabilities(&mut self) -> Result<Option<ArmDfpCapabilities>, ProberError> {
        self.record("arm_dfp_capabilities")?;
        Ok(None)
    }

    fn arm_swj_pin_capabilities(&mut self) -> Result<ArmSwjPinCapabilities, ProberError> {
        self.record("arm_swj_pin_capabilities")?;
        Ok(ArmSwjPinCapabilities {
            swd_drive: 0,
            swd_read: 0,
            jtag_drive: 0,
            jtag_read: 0,
            max_wait_us: 0,
        })
    }

    fn arm_swj_pins(
        &mut self,
        _transport: ArmDapBatchTransport,
        _output: u8,
        _select: u8,
        _wait_us: u32,
    ) -> Result<u8, ProberError> {
        self.record("arm_swj_pins")?;
        Ok(0)
    }

    fn arm_swd_probe(&mut self, _clock_hz: u32) -> Result<ArmSwdProbeResult, ProberError> {
        self.record("arm_swd_probe")?;
        Ok(ArmSwdProbeResult { ack: 1, dpidr: 0 })
    }

    fn arm_jtag_attach(&mut self, _clock_hz: u32, _bypass_ir_bits: u8) -> Result<u32, ProberError> {
        self.record("arm_jtag_attach")?;
        Ok(0)
    }

    fn arm_jtag_attach_from_idle(
        &mut self,
        _clock_hz: u32,
        _bypass_ir_bits: u8,
    ) -> Result<u32, ProberError> {
        self.record("arm_jtag_attach_from_idle")?;
        Ok(0)
    }

    fn arm_jtag_attach_chain(
        &mut self,
        _clock_hz: u32,
        _active_tap: u8,
        _ir_lengths: &[u8],
        _from_idle: bool,
    ) -> Result<u32, ProberError> {
        self.record("arm_jtag_attach_chain")?;
        Ok(0)
    }

    fn arm_dap_transfer(
        &mut self,
        _clock_hz: u32,
        _ap_not_dp: bool,
        _read: bool,
        _reg_addr_bits: u8,
        _check_overrun: bool,
        _line_reset: bool,
        _write_data: u32,
    ) -> Result<ArmDapTransferResult, ProberError> {
        self.record("arm_dap_transfer")?;
        Ok(ArmDapTransferResult {
            ack: 1,
            data: Some(0),
        })
    }

    fn arm_dap_power_up(&mut self, _clock_hz: u32) -> Result<ArmPowerUpResult, ProberError> {
        self.record("arm_dap_power_up")?;
        Ok(ArmPowerUpResult {
            ctrl_stat: 0,
            debug_powered: true,
            system_powered: true,
        })
    }

    fn arm_validate_dap_batch(
        &self,
        _capabilities: ArmDfpCapabilities,
        _transport: ArmDapBatchTransport,
        _clock_hz: u32,
        _ops: &[ArmDapBatchOp],
    ) -> Result<(), ProberError> {
        Ok(())
    }

    fn arm_execute_dap_batch(
        &mut self,
        _capabilities: ArmDfpCapabilities,
        _transport: ArmDapBatchTransport,
        _clock_hz: u32,
        _ops: &[ArmDapBatchOp],
    ) -> Result<ArmDapBatchResult, ProberError> {
        self.record("arm_execute_dap_batch")?;
        Ok(ArmDapBatchResult {
            completed: Vec::new(),
            failure: None,
        })
    }

    fn arm_nreset(&mut self, _op: ArmNresetOp) -> Result<bool, ProberError> {
        self.record("arm_nreset")?;
        Ok(false)
    }

    fn arm_mem_read(
        &mut self,
        _clock_hz: u32,
        _ap: u8,
        _address: u32,
        words: u32,
    ) -> Result<Vec<u8>, ProberError> {
        self.record("arm_mem_read")?;
        Ok(vec![0; words as usize * 4])
    }

    fn arm_mem_write(
        &mut self,
        _clock_hz: u32,
        _ap: u8,
        _address: u32,
        _data: &[u8],
    ) -> Result<(), ProberError> {
        self.record("arm_mem_write")
    }

    fn arm_core_status(&mut self, _clock_hz: u32, _ap: u8) -> Result<ArmCoreStatus, ProberError> {
        self.record("arm_core_status")?;
        Ok(core_status(true))
    }

    fn arm_core_halt(&mut self, _clock_hz: u32, _ap: u8) -> Result<ArmCoreStatus, ProberError> {
        self.record("arm_core_halt")?;
        Ok(core_status(true))
    }

    fn arm_core_resume(&mut self, _clock_hz: u32, _ap: u8) -> Result<ArmCoreStatus, ProberError> {
        self.record("arm_core_resume")?;
        Ok(core_status(false))
    }

    fn arm_core_step(
        &mut self,
        _clock_hz: u32,
        _ap: u8,
        _steps: u32,
    ) -> Result<ArmCoreStatus, ProberError> {
        self.record("arm_core_step")?;
        Ok(core_status(true))
    }

    fn arm_core_registers_batch(
        &mut self,
        _clock_hz: u32,
        _ap: u8,
        _ops: &[ArmCoreRegOp],
    ) -> Result<ArmCoreRegBatchResult, ProberError> {
        self.record("arm_core_registers_batch")?;
        Ok(ArmCoreRegBatchResult {
            cleanup_status: None,
            items: Vec::new(),
        })
    }

    fn release_transport(&mut self) -> Result<(), ProberError> {
        self.record("release_transport")
    }
}

fn core_status(halted: bool) -> ArmCoreStatus {
    ArmCoreStatus {
        dhcsr: if halted { 1 << 17 } else { 0 },
        dfsr: 0,
        halted,
        sleeping: false,
        lockup: false,
        debug_enabled: true,
        reset_sticky: false,
        retire_sticky: false,
    }
}

#[cfg(test)]
mod tests {
    use super::{CortexWire, MockCortexWire};

    #[test]
    fn mock_wire_records_calls_and_injects_failures() {
        let mut wire = MockCortexWire::default();
        assert_eq!(wire.arm_swd_probe(1_000_000).unwrap().ack, 1);
        wire.fail_at = Some("arm_core_halt");
        assert!(wire.arm_core_halt(1_000_000, 0).is_err());
        assert_eq!(wire.calls, ["arm_swd_probe", "arm_core_halt"]);
    }
}
