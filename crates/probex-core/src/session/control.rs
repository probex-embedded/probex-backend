// SPDX-License-Identifier: BSD-3-Clause

//! The control tunnel: the operations that are about the *probe* rather than
//! about the target.
//!
//! Everything here goes to `TUNNEL_CONTROL`, whose replies begin
//! `[opcode, status, ...data]` - the same shape `init` and
//! `configure_transport` already read, and the status byte is checked the same
//! way.
//!
//! **Why this is a module rather than a method on the session.** The rest of
//! `session` is about the target: registers, memory, breakpoints, flash. This is
//! about the instrument. The two have different failure modes - a target that
//! faults and a probe that is not answering - and keeping them apart is what
//! makes `GDBSERVER-DESIGN.md` G3 measurable at all.

use super::Session;
use crate::errors::ProberError;
use crate::protocol::{
    CdcStats, ElectricalCapabilities, ElectricalPresetSetResult, ElectricalStatus,
    FirmwareBuildInfo, StatusLedState, TransportStatus, VoltagePreset, TUNNEL_CONTROL,
};
use probex_proto::{
    FirmwareStatus, NativeDebugCapabilities, NativeDebugOperation, NativeDebugProfile,
    NativeDebugTransport, ProbeFrames, UsbDiagnostics,
};

/// `GET_STATS`, the firmware's own counters.
const OP_GET_STATS: u8 = 0x06;

/// `RESET_SESSION`, which throws the probe's own session state away.
const OP_RESET_SESSION: u8 = 0x09;

/// `RESET_PROBE_TO_ISP`, which hands the probe back to its Boot ROM or UF2.
const OP_RESET_PROBE_TO_ISP: u8 = 0x0a;
const OP_GET_FIRMWARE_INFO: u8 = 0x0b;
const OP_GET_CDC_STATS: u8 = 0x0c;
const OP_GET_DEBUG_TRANSPORT_STATUS: u8 = 0x22;
const OP_RELEASE_DEBUG_TRANSPORT: u8 = 0x23;
const OP_ELECTRICAL: u8 = 0x27;
const ELECTRICAL_SUB_CAPABILITIES: u8 = 0x00;
const ELECTRICAL_SUB_STATUS: u8 = 0x01;
const ELECTRICAL_SUB_SET_PRESET: u8 = 0x02;
const OP_STATUS_LED_BRIGHTNESS: u8 = 0x28;
const OP_GET_STATUS_LED_STATE: u8 = 0x29;
const OP_GET_NATIVE_DEBUG_CAPS: u8 = 0x2a;

/// The reply is `[opcode, status, rx(4), tx(4), faults(4)]`.
const STATS_REPLY_LEN: usize = 14;

/// **The USB link's own counters.** Where `GET_STATS` counts frames, this counts
/// the things that went wrong carrying them: endpoint retries, zero-length-
/// packet retries, and the transmit watchdog firing.
///
/// The firmware has kept these all along and the host never asked, which is why
/// a probe that dropped off the bus left nothing to look at afterwards. A link
/// that dies with these at zero died of something the firmware did not see -
/// power, or a reset - and a link that dies with them climbing died here.
const OP_GET_USB_DIAGNOSTICS: u8 = 0x08;
/// `[opcode, status, vendor_out, cdc_out, vendor_zlp, cdc_zlp, vendor_tx_wd, cdc_tx_wd]`
/// and then, when the firmware carries it, `[uptime_ms, usb_resets, usb_disconnects]`.
const USB_DIAGNOSTICS_REPLY_LEN: usize = 26;
/// The same reply with the three fields that separate a lost link from a lost
/// chip. **A shorter reply is read, not refused**: a probe programmed before
/// these existed still has the six counters worth having.
const USB_DIAGNOSTICS_REPLY_LEN_LONG: usize = 38;
/// The same reply with `reset_flags` appended: `PPOR->RESET_FLAG`, which says
/// who took the part down.
const USB_DIAGNOSTICS_REPLY_LEN_CAUSE: usize = 42;
const USB_DIAGNOSTICS_REPLY_LEN_RX_COPIES: usize = 46;

impl Session {
    /// Enumerate the wire tunnel ID and version of each firmware tunnel.
    pub fn tunnels(&mut self) -> Result<Vec<(u8, u8, u8)>, ProberError> {
        if !self.hello_complete && self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        let reply = self.transport.exchange(TUNNEL_CONTROL, &[0x02])?;
        if reply.len() < 3
            || reply[0] != 0x02
            || reply[1] != 0
            || reply.len() != 3 + usize::from(reply[2]) * 3
        {
            return Err(ProberError::Protocol("invalid ENUM_TUNNELS reply".into()));
        }
        Ok(reply[3..]
            .chunks_exact(3)
            .map(|r| (r[0], r[1], r[2]))
            .collect())
    }

    /// Issue a command on the peripheral SPI tunnel after HELLO.
    pub fn spi_command(&mut self, instance: u8, request: &[u8]) -> Result<Vec<u8>, ProberError> {
        if !self.hello_complete {
            return Err(ProberError::NotInitialized);
        }
        Ok(self.transport.exchange_instance(0x11, instance, request)?)
    }

    /// Stream write-only SPI chunks, using an existing CS assertion when
    /// `hold_selected` is true or one transaction for the whole stream otherwise.
    pub fn spi_write_queued(
        &mut self,
        instance: u8,
        data: &[u8],
        tx_max: usize,
        hold_selected: bool,
        progress: impl FnMut(usize),
    ) -> Result<(), ProberError> {
        self.spi_write_queued_cancellable(instance, data, tx_max, hold_selected, progress, || false)
    }

    /// Stop submitting chunks on cancellation. The transport drains submitted
    /// replies before return. The caller must close the bus to deassert CS.
    pub fn spi_write_queued_cancellable(
        &mut self,
        instance: u8,
        data: &[u8],
        tx_max: usize,
        hold_selected: bool,
        mut progress: impl FnMut(usize),
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<(), ProberError> {
        if !self.hello_complete {
            return Err(ProberError::NotInitialized);
        }
        let chunk_size = tx_max.min(self.transport.max_payload().saturating_sub(4));
        if chunk_size == 0 {
            return Err(ProberError::Protocol("Invalid SPI write limit".into()));
        }
        let last = data.len().div_ceil(chunk_size).saturating_sub(1);
        let mut stopped = false;
        let mut requests = data
            .chunks(chunk_size)
            .enumerate()
            .take_while(|_| {
                stopped = cancelled();
                !stopped
            })
            .map(|(index, chunk)| {
                let flags = if hold_selected {
                    0
                } else {
                    u8::from(index == 0) | (u8::from(index == last) << 1)
                };
                let mut request = Vec::with_capacity(chunk.len() + 5);
                request.extend_from_slice(&[0x10, flags, 0, 0, 0]);
                request.extend_from_slice(chunk);
                (request, 2)
            });
        let mut written = 0;
        self.transport
            .exchange_queued_instance(0x11, instance, &mut requests, &mut |_| {
                written = (written + chunk_size).min(data.len());
                progress(written);
            })?;
        if stopped {
            return Err(ProberError::Protocol("Operation cancelled".into()));
        }
        Ok(())
    }

    /// What the probe's firmware has counted since this USB session began.
    ///
    /// **This is the instrument `GDBSERVER-DESIGN.md` G3 names**, and the
    /// firmware has carried it all along: `handle_get_stats` in
    /// `firmware/src/protocol/tunnel_control.c` answers with `rx_frames`,
    /// `tx_frames` and `session_faults`. Nothing on the host read it, so a gate
    /// that asked to be measured with it had no way to be.
    ///
    /// **A difference is what is meaningful.** The counters belong to the
    /// probe's USB session, which outlives any one IPC session, so this reports
    /// a running total rather than a per-call figure - a caller measures by
    /// reading twice and subtracting. Reading the counters is itself one frame,
    /// which a caller subtracting two reads does not have to care about.
    pub fn probe_frames(&mut self) -> Result<ProbeFrames, ProberError> {
        if !self.hello_complete && self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }

        let response = self.transport.exchange(TUNNEL_CONTROL, &[OP_GET_STATS])?;
        if response.len() < STATS_REPLY_LEN {
            return Err(ProberError::ResponseLength {
                expected: STATS_REPLY_LEN,
                actual: response.len(),
            });
        }

        let status = response[1];
        if status != 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(status).unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_CONTROL,
                opcode: OP_GET_STATS,
                message: "the probe would not report its counters".to_string(),
            });
        }

        let word = |at: usize| {
            u32::from_le_bytes([
                response[at],
                response[at + 1],
                response[at + 2],
                response[at + 3],
            ])
        };
        Ok(ProbeFrames {
            rx: word(2),
            tx: word(6),
            faults: word(10),
        })
    }

    /// **What the firmware's USB link has had to retry**, from control opcode
    /// `0x08`.
    ///
    /// Six counters, all of them the probe's own: an OUT transfer that had to be
    /// re-armed, a zero-length packet that had to be retried, and the transmit
    /// watchdog firing because a frame was never collected. They are the only
    /// evidence that survives a disconnect the firmware did *not* cause - which
    /// is the case that has been unexplained on this bench.
    pub fn usb_diagnostics(&mut self) -> Result<UsbDiagnostics, ProberError> {
        if !self.hello_complete && self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }

        let response = self
            .transport
            .exchange(TUNNEL_CONTROL, &[OP_GET_USB_DIAGNOSTICS])?;
        // Error replies contain only opcode and status. Preserve that status
        // before requiring the successful reply's six counters.
        if response.len() < 2 {
            return Err(ProberError::ResponseLength {
                expected: 2,
                actual: response.len(),
            });
        }

        let status = response[1];
        if status != 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(status).unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_CONTROL,
                opcode: OP_GET_USB_DIAGNOSTICS,
                message: "the probe would not report its USB counters".to_string(),
            });
        }

        if response.len() < USB_DIAGNOSTICS_REPLY_LEN {
            return Err(ProberError::ResponseLength {
                expected: USB_DIAGNOSTICS_REPLY_LEN,
                actual: response.len(),
            });
        }

        let word = |at: usize| {
            u32::from_le_bytes([
                response[at],
                response[at + 1],
                response[at + 2],
                response[at + 3],
            ])
        };
        let extended = response.len() >= USB_DIAGNOSTICS_REPLY_LEN_LONG;
        Ok(UsbDiagnostics {
            vendor_out_retries: word(2),
            cdc_out_retries: word(6),
            vendor_zlp_retries: word(10),
            cdc_zlp_retries: word(14),
            vendor_tx_watchdogs: word(18),
            cdc_tx_watchdogs: word(22),
            uptime_ms: extended.then(|| word(26)),
            usb_resets: extended.then(|| word(30)),
            usb_disconnects: extended.then(|| word(34)),
            reset_flags: (response.len() >= USB_DIAGNOSTICS_REPLY_LEN_CAUSE).then(|| word(38)),
            rx_copy_fallbacks: (response.len() >= USB_DIAGNOSTICS_REPLY_LEN_RX_COPIES)
                .then(|| word(42)),
        })
    }
}

impl Session {
    /// Whether `HartState::have_reset` is an edge or a smear.
    ///
    /// See `CAP_RESET_FLAG_IS_ONESHOT`. **The daemon has to ask before acting**,
    /// because the two are indistinguishable from the value: a probe that clears
    /// the flag reports 1 exactly once per reset, and a probe that does not
    /// reports 1 always. Acting on the second is acting on a constant.
    #[must_use]
    pub fn reset_flag_is_oneshot(&self) -> bool {
        self.interface_info.as_ref().is_some_and(|info| {
            info.capability_mask() & crate::protocol::CAP_RESET_FLAG_IS_ONESHOT != 0
        })
    }

    /// Throw away the probe's session state and make it re-discover the target.
    ///
    /// Reconnect immediately for callers that intend to keep using the probe.
    pub fn reset_session(&mut self) -> Result<(), ProberError> {
        // Releasing the debug transport is unsafe while recovery is pending.
        self.check_flash_execution()?;
        // After a lost reset ACK, SWO still blocks HELLO. Permit an explicit
        // reset retry, but never restore the old target in that case.
        if self.swo_capture_id.is_none() && !self.swo_start_uncertain {
            self.require_initialized()?;
        }
        let previous = self.configured_transport;
        let expected = self.wch_expected;
        self.send_session_reset()?;
        // Ethernet USB firmware (16cc332) flushes pending RX after sending
        // the reset ACK to hand ownership back to TCP. An immediate HELLO
        // can land in that flush. Leave the handoff time to complete.
        if self.transport.release_usb_on_close() {
            probex_clock::sleep(std::time::Duration::from_millis(10));
        }
        self.init()?;
        if let Some((transport_type, clock_hz)) = previous {
            self.wch_expected = expected;
            self.configure_transport(transport_type, clock_hz)?;
        }
        Ok(())
    }
}

impl Session {
    // The ACK completes the USB handoff. A new HELLO would reclaim the probe.
    fn send_session_reset(&mut self) -> Result<(), ProberError> {
        self.teardown_ack(OP_RESET_SESSION, "the probe would not reset its session")?;
        self.end_session();
        Ok(())
    }

    fn end_session(&mut self) {
        self.swo_capture_id = None;
        self.swo_start_uncertain = false;
        self.invalidate_session();
    }

    fn invalidate_session(&mut self) {
        self.invalidate_link();
        self.hello_complete = false;
        self.hello_version = None;
        self.hello_options = 0;
        self.timebase_hz = 0;
        self.clock_profile = None;
        self.arm_dfp_caps = None;
        self.arm_block_flags = None;
    }

    /// Hand the probe back to its Boot ROM so it can be programmed.
    ///
    /// **The firmware acknowledges and then stops being a prober.** Its reply is
    /// `[0x0a, 0x00]` and it is the last thing this session will ever receive:
    /// the USB device re-enumerates as the Boot ROM, under a different PID, and
    /// `rom_host -- load-image` is what puts a firmware back.
    ///
    /// **Nothing comes back on failure to be gentle about.** A probe that will
    /// not answer this stays a prober and the caller learns it here, rather than
    /// after a load-image against a device that was never in ISP mode.
    pub fn reset_probe_to_isp(&mut self) -> Result<(), ProberError> {
        // ISP handoff disconnects the probe and abandons the live session.
        self.check_flash_execution()?;
        self.require_initialized()?;
        let response = self
            .transport
            .exchange(TUNNEL_CONTROL, &[OP_RESET_PROBE_TO_ISP])?;
        // Two bytes, and the second is the status - the same shape every control
        // reply has, checked the same way.
        if response.len() < 2 {
            return Err(ProberError::ResponseLength {
                expected: 2,
                actual: response.len(),
            });
        }
        let status = response[1];
        if status != 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(status).unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_CONTROL,
                opcode: OP_RESET_PROBE_TO_ISP,
                message: "the probe would not hand itself back to its Boot ROM".to_string(),
            });
        }
        self.end_session();
        Ok(())
    }

    /// Throw away frames a previous host left queued on the probe.
    ///
    /// See `TunnelTransport::drain_queued`. A reload is where this matters most:
    /// the daemon that held the device may have been killed between a request and
    /// its reply, and every exchange afterwards reads the one before it.
    pub fn drain_queued(&mut self) -> Result<usize, ProberError> {
        self.transport.drain_queued().map_err(ProberError::from)
    }

    fn control_exchange(
        &mut self,
        payload: &[u8],
        min_len: usize,
        context: &str,
    ) -> Result<Vec<u8>, ProberError> {
        if !self.hello_complete && self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        let opcode = payload[0];
        let response = self.transport.exchange(TUNNEL_CONTROL, payload)?;
        if response.len() < 2 {
            return Err(ProberError::ResponseLength {
                expected: 2,
                actual: response.len(),
            });
        }
        if response[0] != opcode {
            return Err(ProberError::Protocol("Wrong control reply opcode".into()));
        }
        if response[1] != 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(response[1])
                    .unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_CONTROL,
                opcode,
                message: context.to_string(),
            });
        }
        if response.len() < min_len {
            return Err(ProberError::ResponseLength {
                expected: min_len,
                actual: response.len(),
            });
        }
        Ok(response)
    }

    // A missing ACK can mean that the probe already released the target.
    // Keep SWO guards until a confirmed reset, and suppress Drop's USB reset.
    fn teardown_ack(&mut self, opcode: u8, context: &str) -> Result<(), ProberError> {
        let result = self
            .transport
            .exchange_instance_with_status(TUNNEL_CONTROL, 0, &[opcode])
            .map_err(ProberError::from)
            .and_then(|(reply, flags)| {
                if flags & 8 != 0 || reply.len() != 2 || reply[0] != opcode {
                    return Err(ProberError::Protocol(
                        "Invalid control acknowledgement".into(),
                    ));
                }
                match FirmwareStatus::from_u8(reply[1]) {
                    Some(FirmwareStatus::Ok) => Ok(()),
                    Some(status) => Err(ProberError::FirmwareError {
                        status,
                        tunnel: TUNNEL_CONTROL,
                        opcode,
                        message: context.into(),
                    }),
                    None => Err(ProberError::Protocol("Unknown control status".into())),
                }
            });
        if let Err(error) = &result {
            let refused = matches!(error, ProberError::FirmwareError {
                tunnel: TUNNEL_CONTROL, opcode: op,
                status: FirmwareStatus::UnsupportedOpcode | FirmwareStatus::InvalidArgument
                    | FirmwareStatus::Busy | FirmwareStatus::ResourceConflict
                    | FirmwareStatus::LengthMismatch | FirmwareStatus::SafetyInterlock
                    | FirmwareStatus::Unavailable, ..
            } if *op == opcode);
            if !refused {
                self.invalidate_session();
            }
        }
        result
    }

    /// Release the active debug transport pins and reset transport ownership cleanly.
    pub fn release_transport(&mut self) -> Result<(), ProberError> {
        self.check_flash_execution()?;
        self.require_swo_released()?;
        self.require_initialized()?;
        let restored = self.restore_sdi_on_release();
        self.teardown_ack(OP_RELEASE_DEBUG_TRANSPORT, "release debug transport failed")?;
        self.invalidate_link();
        restored
    }

    pub(super) fn invalidate_link(&mut self) {
        self.arm_native.link = None;
        self.configured_transport = None;
        self.invalidate_target();
        self.restore_wch_sdi = None;
        self.wch_expected = None;
        self.wch_recovery_hz = None;
    }

    pub(super) fn invalidate_target(&mut self) {
        self.interface_info = None;
        self.triggers = None;
        self.watchpoint_capabilities.clear();
        self.dm = None;
        self.rtt_routes = [None, None];
        self.forget_hart_selection();
        self.wch_chip_id = None;
    }

    /// Query the firmware's currently active debug transport, clock, and generation.
    pub fn transport_status(&mut self) -> Result<TransportStatus, ProberError> {
        let response = self.control_exchange(
            &[OP_GET_DEBUG_TRANSPORT_STATUS],
            14,
            "read debug transport status failed",
        )?;
        let generation = u32::from_le_bytes(response[6..10].try_into().unwrap());
        let clock_hz = u32::from_le_bytes(response[10..14].try_into().unwrap());
        Ok(TransportStatus {
            configured: response[2] != 0,
            transport: response[3],
            flags: response[4],
            generation,
            clock_hz,
        })
    }

    /// Read firmware profile, version, git SHA, and UTC build timestamp.
    pub fn firmware_info(&mut self) -> Result<FirmwareBuildInfo, ProberError> {
        let response =
            self.control_exchange(&[OP_GET_FIRMWARE_INFO], 7, "read firmware info failed")?;
        let format = response[2];
        let profile_id = response[3];
        let version_len = usize::from(response[4]);
        let sha_len = usize::from(response[5]);
        let utc_len = usize::from(response[6]);
        let expected = 7 + version_len + sha_len + utc_len;
        if response.len() < expected {
            return Err(ProberError::ResponseLength {
                expected,
                actual: response.len(),
            });
        }
        let v_end = 7 + version_len;
        let s_end = v_end + sha_len;
        let u_end = s_end + utc_len;
        let profile_name = FirmwareBuildInfo::resolve_profile(
            profile_id,
            self.transport.shared_profile().or(self.clock_profile),
        );
        Ok(FirmwareBuildInfo {
            format,
            profile_id,
            profile_name,
            version: String::from_utf8_lossy(&response[7..v_end]).into_owned(),
            git_sha: String::from_utf8_lossy(&response[v_end..s_end]).into_owned(),
            build_utc: String::from_utf8_lossy(&response[s_end..u_end]).into_owned(),
            hardware_version: match &response[u_end..] {
                [major, minor, patch] if format == 1 && *major > 0 => {
                    Some(format!("{major}.{minor}.{patch}"))
                }
                _ => None,
            },
        })
    }

    /// Read CDC-ACM USB-UART bridge counters.
    pub fn cdc_stats(&mut self) -> Result<CdcStats, ProberError> {
        let response = self.control_exchange(&[OP_GET_CDC_STATS], 46, "read CDC stats failed")?;
        let w = |i: usize| u32::from_le_bytes(response[2 + i * 4..6 + i * 4].try_into().unwrap());
        Ok(CdcStats {
            usb_to_uart_bytes: w(0),
            uart_to_usb_bytes: w(1),
            uart_rx_dropped_bytes: w(2),
            usb_out_backpressure_events: w(3),
            uart_rx_overrun_errors: w(4),
            uart_rx_framing_errors: w(5),
            uart_rx_parity_errors: w(6),
            uart_rx_break_events: w(7),
            dma_rx_errors: w(8),
            dma_tx_errors: w(9),
            line_coding_errors: w(10),
        })
    }

    /// Read probe electrical capabilities (`Control 0x27 sub=0x00`, v2 preset model).
    pub fn electrical_capabilities(&mut self) -> Result<ElectricalCapabilities, ProberError> {
        let response = self.control_exchange(
            &[OP_ELECTRICAL, ELECTRICAL_SUB_CAPABILITIES],
            12,
            "read electrical capabilities failed",
        )?;
        let version = response[2];
        if version != 2 {
            return Err(ProberError::Protocol(format!(
                "unsupported electrical descriptor version {version} (expected 2)"
            )));
        }
        let flags = response[3];
        let default_preset = response[4];
        let preset_mask = u16::from_le_bytes([response[6], response[7]]);
        let supported_presets = (0u8..16)
            .filter(|i| preset_mask & (1u16 << i) != 0)
            .filter_map(VoltagePreset::from_u8)
            .collect();
        Ok(ElectricalCapabilities {
            version,
            flags,
            default_preset,
            preset_mask,
            supported_presets,
            min_vref_mv: u16::from_le_bytes([response[8], response[9]]),
            max_vref_mv: u16::from_le_bytes([response[10], response[11]]),
            supports_measurement: flags & 0x01 != 0,
            supports_loss_detection: flags & 0x02 != 0,
            supports_status_read: flags & 0x04 != 0,
            supports_preset_config: flags & 0x08 != 0,
        })
    }

    /// Read the logical LED state, including the red error state, when supported.
    pub fn status_led_state(&mut self) -> Result<Option<StatusLedState>, ProberError> {
        let reply = match self.control_exchange(
            &[OP_GET_STATUS_LED_STATE],
            3,
            "read status LED state failed",
        ) {
            Ok(reply) => reply,
            Err(ProberError::FirmwareError {
                status: FirmwareStatus::UnsupportedOpcode | FirmwareStatus::Unavailable,
                ..
            }) => return Ok(None),
            Err(error) => return Err(error),
        };
        match reply.as_slice() {
            [OP_GET_STATUS_LED_STATE, 0, 0] => Ok(Some(StatusLedState::Off)),
            [OP_GET_STATUS_LED_STATE, 0, 1] => Ok(Some(StatusLedState::WaitingForTarget)),
            [OP_GET_STATUS_LED_STATE, 0, 2] => Ok(Some(StatusLedState::Ready)),
            [OP_GET_STATUS_LED_STATE, 0, 3] => Ok(Some(StatusLedState::Error)),
            _ => Err(ProberError::Protocol(
                "invalid status LED state reply".into(),
            )),
        }
    }

    /// Intersect the probe directory with the active Arm or RISC-V link without
    /// probing registers or synthesizing missing bits on older firmware.
    pub fn session_native_debug_capabilities(
        &mut self,
    ) -> Result<Option<NativeDebugCapabilities>, ProberError> {
        use crate::protocol::{
            CAP_DM_READV, CAP_DM_STOP, CAP_DM_WAIT, CAP_DM_WALK, CAP_RV32_NATIVE_DEBUG,
            CAP_RV32_STEP_PAST, CAP_RV32_TRIGGER_EVIDENCE, CAP_WAIT_HART_STOP,
        };
        use NativeDebugOperation::*;
        let Some(mut caps) = self.native_debug_capabilities()? else {
            return Ok(None);
        };
        caps.cortex_m = caps.cortex_m.and_then(|mut profile| {
            let active = self.arm_native.link?;
            profile.transports.retain(|&link| link == active);
            (!profile.transports.is_empty()).then_some(profile)
        });
        if self.arm_native.link.is_some() {
            caps.rv32 = None;
            return Ok(Some(caps));
        }
        caps.rv32 = caps.rv32.and_then(|mut p| {
            let link = self.interface_info.as_ref()?;
            if self.xlen.is_some_and(|bits| bits != 32) {
                return None;
            }
            p.transports.retain(|t| *t as u8 == link.transport);
            if p.transports.is_empty() {
                return None;
            }
            let mask = link.capability_mask();
            const HART_RUN_CONTROL: u128 = 1 << 6;
            p.operations.retain(|op| {
                let required = match op {
                    StepWithRegisters
                    | Apv2Core
                    | Apv2RegisterBatch
                    | Apv2HardwarePoints
                    | FpbExhaustion
                    | WaitResetOrLockup
                    | InstallBreakpointGroup => return false,
                    CoreStatus | Halt | Step | Resume => HART_RUN_CONTROL,
                    WaitForStop => u128::from(CAP_WAIT_HART_STOP),
                    DmReadv => CAP_DM_READV,
                    DmWalk => CAP_DM_WALK,
                    WaitStopSnapshot => CAP_DM_WAIT,
                    StopSnapshot => CAP_DM_STOP,
                    TriggerCandidates => CAP_RV32_NATIVE_DEBUG | CAP_RV32_TRIGGER_EVIDENCE,
                    StepPastOwnedBreakpoint => CAP_RV32_NATIVE_DEBUG | CAP_RV32_STEP_PAST,
                    HardwarePointInventory
                    | InstallHardwarePoint
                    | RemoveHardwarePoint
                    | OperationResult
                    | GuardedInstructionPatch => CAP_RV32_NATIVE_DEBUG,
                };
                mask & required == required
            });
            (!p.operations.is_empty()).then_some(p)
        });
        Ok(Some(caps))
    }

    /// Read firmware primitives per transport without configuring the target link.
    pub fn native_debug_capabilities(
        &mut self,
    ) -> Result<Option<NativeDebugCapabilities>, ProberError> {
        use NativeDebugTransport::*;
        let reply = match self.control_exchange(
            &[OP_GET_NATIVE_DEBUG_CAPS],
            3,
            "read native debug capabilities failed",
        ) {
            Ok(reply) => reply,
            Err(ProberError::FirmwareError {
                status: FirmwareStatus::UnsupportedOpcode,
                ..
            }) => return Ok(None),
            Err(error) => return Err(error),
        };
        if reply[0] != OP_GET_NATIVE_DEBUG_CAPS {
            return Err(ProberError::Protocol(
                "invalid native debug capabilities opcode".into(),
            ));
        }
        if reply[2] != 1 {
            return Ok(None);
        }
        if reply.len() != 14 || reply[5] != 0 {
            return Err(ProberError::Protocol(
                "invalid native debug capabilities layout".into(),
            ));
        }
        let profile = |mask: u8, interfaces: &[NativeDebugTransport], operations: Vec<_>| {
            let transports: Vec<_> = interfaces
                .iter()
                .copied()
                .filter(|&interface| mask & (1 << (interface as u8 - 1)) != 0)
                .collect();
            (!transports.is_empty()).then_some(NativeDebugProfile {
                transports,
                operations,
            })
        };
        let cortex_m =
            NativeDebugOperation::cortex_m(u32::from_le_bytes(reply[6..10].try_into().unwrap()));
        let rv32 =
            NativeDebugOperation::rv32(u32::from_le_bytes(reply[10..14].try_into().unwrap()));
        Ok(Some(NativeDebugCapabilities {
            cortex_m: profile(reply[3], &[ArmSwd, ArmJtag], cortex_m),
            rv32: profile(
                reply[4],
                &[RiscvJtag, RiscvCjtagOscan1, WchSdi, WchRvswd, ArmMemapDmi],
                rv32,
            ),
        }))
    }

    /// Read status LED brightness as a percentage, when the firmware supports it.
    pub fn status_led_brightness(&mut self) -> Result<Option<u8>, ProberError> {
        match self.exchange_led_brightness(&[OP_STATUS_LED_BRIGHTNESS]) {
            Ok(percent) => Ok(Some(percent)),
            Err(ProberError::FirmwareError {
                status: FirmwareStatus::UnsupportedOpcode | FirmwareStatus::Unavailable,
                ..
            }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Set status LED brightness and return the applied percentage.
    pub fn set_status_led_brightness(&mut self, percent: u8) -> Result<u8, ProberError> {
        if percent > 100 {
            return Err(ProberError::InvalidArgument {
                reason: "status LED brightness must be 0–100%".to_owned(),
            });
        }
        let applied = self.exchange_led_brightness(&[OP_STATUS_LED_BRIGHTNESS, percent])?;
        if applied != percent {
            return Err(ProberError::Protocol(
                "unexpected applied LED brightness".into(),
            ));
        }
        Ok(applied)
    }

    fn exchange_led_brightness(&mut self, request: &[u8]) -> Result<u8, ProberError> {
        let reply = self.control_exchange(request, 3, "status LED brightness request failed")?;
        match reply.as_slice() {
            [OP_STATUS_LED_BRIGHTNESS, 0, percent @ 0..=100] => Ok(*percent),
            _ => Err(ProberError::Protocol(
                "invalid status LED brightness reply".into(),
            )),
        }
    }

    /// Read live probe electrical voltage status (`Control 0x27 sub=0x01`).
    pub fn electrical_status(&mut self) -> Result<ElectricalStatus, ProberError> {
        let response = self.control_exchange(
            &[OP_ELECTRICAL, ELECTRICAL_SUB_STATUS],
            8,
            "read electrical status failed",
        )?;
        let preset = response[2];
        let flags = response[3];
        Ok(ElectricalStatus {
            preset,
            preset_label: VoltagePreset::from_u8(preset)
                .map(VoltagePreset::label)
                .unwrap_or("unknown"),
            flags,
            vref_valid: flags & 0x01 != 0,
            voltage_matched: flags & 0x02 != 0,
            port_enabled: flags & 0x04 != 0,
            vref_mv: u16::from_le_bytes([response[4], response[5]]),
            io_mv: u16::from_le_bytes([response[6], response[7]]),
        })
    }

    /// Select probe IO voltage preset (`Control 0x27 sub=0x02`), re-running `HELLO` if the session was released.
    pub fn set_electrical_preset(
        &mut self,
        preset: VoltagePreset,
    ) -> Result<ElectricalPresetSetResult, ProberError> {
        self.require_swo_released()?;
        self.check_flash_execution()?;
        let response = self.control_exchange(
            &[OP_ELECTRICAL, ELECTRICAL_SUB_SET_PRESET, preset as u8],
            4,
            "set electrical voltage preset failed",
        )?;
        let accepted = response[2];
        let flags = response[3];
        let reconnect_required = flags & 0x01 != 0;
        if reconnect_required {
            let _ = self.init()?;
        }
        Ok(ElectricalPresetSetResult {
            preset: accepted,
            preset_label: VoltagePreset::from_u8(accepted)
                .map(VoltagePreset::label)
                .unwrap_or("unknown"),
            flags,
            reconnect_required,
        })
    }

    /// Reboot probe into ROM USB HID ISP (`destination = 1`) or UF2 bootloader (`destination = 2`).
    pub fn reset_probe_bootloader(&mut self, destination: u8) -> Result<(), ProberError> {
        self.check_flash_execution()?;
        self.control_exchange(
            &[OP_RESET_PROBE_TO_ISP, destination],
            2,
            "enter bootloader failed",
        )?;
        self.end_session();
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Only the final owner closes a live USB session. Leave interrupted
        // transfers and pending recovery to the firmware's idle timeout.
        if self.hello_complete
            && self.transport.release_usb_on_close()
            && !std::thread::panicking()
            && self.check_flash_execution().is_ok()
        {
            let _ = self.send_session_reset();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TransportError, TunnelTransport};

    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    struct ControlReply {
        releases: Option<Arc<AtomicUsize>>,
        opcode: u8,
        response: Vec<u8>,
    }

    impl TunnelTransport for ControlReply {
        fn release_usb_on_close(&self) -> bool {
            self.releases.is_some()
        }

        fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
            if let Some(count) = &self.releases {
                assert_eq!(tunnel, TUNNEL_CONTROL);
                match payload {
                    [OP_RESET_SESSION] => {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    [OP_RESET_PROBE_TO_ISP, 2] => {}
                    _ => panic!("unexpected command {payload:?}"),
                }
                return Ok(vec![payload[0], 0]);
            }
            if self.opcode == OP_GET_NATIVE_DEBUG_CAPS {
                match (tunnel, payload[0]) {
                    (crate::protocol::TUNNEL_ARM, 1) => {
                        return Ok(vec![1, 0, 1, 0, 0, 0, 0x77, 0x24, 0xa0, 0x6b])
                    }
                    (crate::protocol::TUNNEL_ARM, op @ (6 | 12)) => {
                        return Ok(vec![op, 0, 0x77, 4, 0xa0, 0x6b])
                    }
                    (TUNNEL_CONTROL, OP_RELEASE_DEBUG_TRANSPORT) => {
                        return Ok(vec![OP_RELEASE_DEBUG_TRANSPORT, 0])
                    }
                    _ => {}
                }
            }
            assert_eq!(tunnel, TUNNEL_CONTROL);
            assert_eq!(payload, &[self.opcode]);
            Ok(self.response.clone())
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
            8192
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }

    fn control_reply_session(opcode: u8, response: Vec<u8>) -> Session {
        let mut session = Session::new(Box::new(ControlReply {
            opcode,
            response,
            releases: None,
        }));
        session.hello_complete = true;
        session.interface_info = Some(crate::protocol::InterfaceInfo {
            major: 1,
            minor: 25,
            transport: 1,
            generation: 0,
            capabilities: 0,
            capabilities_ext: [0; 3],
            busy_response_count: None,
            idcode: 0,
            dtmcs: 0,
            adaptive_extra_idle: 0,
            busy_retry_limit: 0,
        });
        session
    }

    #[test]
    fn usb_handoff_only_on_close_and_never_after_bootloader_ack() {
        let count = Arc::new(AtomicUsize::new(0));
        let open = || {
            Session::new(Box::new(ControlReply {
                releases: Some(count.clone()),
                opcode: OP_RESET_SESSION,
                response: Vec::new(),
            }))
        };
        drop(open());
        let mut reboot = open();
        reboot.hello_complete = true;
        reboot.reset_probe_bootloader(2).unwrap();
        drop(reboot);
        let mut live = open();
        live.hello_complete = true;
        assert_eq!(count.load(Ordering::SeqCst), 0);
        drop(live);
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    fn diagnostics_session(reply: Vec<u8>) -> Session {
        control_reply_session(OP_GET_USB_DIAGNOSTICS, reply)
    }

    #[test]
    fn native_debug_capabilities_follow_reported_transports() {
        use NativeDebugOperation::*;
        let read = |arm_links, rv_links, arm_actions: u32, rv_actions: u32| {
            let mut reply = vec![OP_GET_NATIVE_DEBUG_CAPS, 0, 1, arm_links, rv_links, 0];
            reply.extend(arm_actions.to_le_bytes());
            reply.extend(rv_actions.to_le_bytes());
            control_reply_session(OP_GET_NATIVE_DEBUG_CAPS, reply)
                .native_debug_capabilities()
                .unwrap()
                .unwrap()
        };
        let lite = read(0x0c, 0x03, 0x3fe, 0x7f);
        assert_eq!(
            lite.operations_on(1),
            &[
                HardwarePointInventory,
                InstallHardwarePoint,
                RemoveHardwarePoint,
                OperationResult,
                GuardedInstructionPatch,
                TriggerCandidates,
                StepPastOwnedBreakpoint,
            ]
        );
        assert_eq!(lite.operations_on(1), lite.operations_on(2));
        assert_eq!(
            lite.operations_on(3),
            &[
                StopSnapshot,
                Halt,
                Resume,
                Step,
                WaitForStop,
                HardwarePointInventory,
                InstallHardwarePoint,
                RemoveHardwarePoint,
                OperationResult,
                CoreStatus,
            ]
        );
        assert_eq!(lite.operations_on(3), lite.operations_on(4));
        assert!(lite.operations_on(5).is_empty());
        assert!(lite.operations_on(6).is_empty());

        let full = read(0x0c, 0x33, 0x3fe, 0xffff);
        let rv = full.rv32.unwrap();
        let arm = full.cortex_m.unwrap();
        assert_eq!(rv.common_operations().len(), arm.common_operations().len());
        assert!(arm
            .common_operations()
            .iter()
            .all(|op| rv.common_operations().contains(op)));
        assert!(arm.extension_operations().is_empty());
        assert_eq!(
            &rv.operations[12..],
            &[StopSnapshot, WaitStopSnapshot, DmReadv, DmWalk]
        );
        let wch = read(0x0c, 0x33, 0x3fe, 0xfff);
        assert_eq!(wch.operations_on(5).len(), 12);
        assert_eq!(wch.operations_on(5), wch.operations_on(1));
        assert_eq!(wch.operations_on(6), wch.operations_on(1));
        assert_eq!(wch.operations_on(3), lite.operations_on(3));
        let ob = read(0, 3, 0, 0xfff);
        assert!(ob.cortex_m.is_none());
        assert_eq!(&ob.operations_on(1)[..7], lite.operations_on(1));
        assert_eq!(
            &ob.operations_on(1)[7..],
            &[CoreStatus, Halt, Resume, Step, WaitForStop]
        );
        assert_eq!(ob.operations_on(1), ob.operations_on(2));
        assert!(ob.operations_on(3).is_empty());
        assert!(ob.operations_on(5).is_empty());
    }

    #[test]
    fn native_session_catalog_intersects_link_width_and_capture_bits() {
        use NativeDebugOperation::*;
        let mut session = control_reply_session(
            OP_GET_NATIVE_DEBUG_CAPS,
            vec![
                OP_GET_NATIVE_DEBUG_CAPS,
                0,
                1,
                0,
                3,
                0,
                0,
                0,
                0,
                0,
                255,
                255,
                0,
                0,
            ],
        );
        let profile =
            |s: &mut Session| s.session_native_debug_capabilities().unwrap().unwrap().rv32;
        assert!(profile(&mut session).is_none());
        let info = session.interface_info.as_mut().unwrap();
        info.capabilities = 1 << 6;
        info.capabilities_ext[0] = (crate::CAP_DM_STOP >> 32) as u32;
        assert_eq!(
            profile(&mut session).unwrap().operations,
            [CoreStatus, Halt, Resume, Step, StopSnapshot]
        );
        session.xlen = Some(64);
        assert!(profile(&mut session).is_none());
        session.xlen = Some(32);
        session.interface_info.as_mut().unwrap().transport = 5;
        assert!(profile(&mut session).is_none());
    }

    #[test]
    fn native_catalog_reports_only_advertised_arm_extensions() {
        use NativeDebugOperation::{Apv2Core, StepWithRegisters};
        for mask in [0x3feu32, 0x7fe, 0xbfe, 0xffe] {
            let mut reply = vec![OP_GET_NATIVE_DEBUG_CAPS, 0, 1, 12, 3, 0];
            reply.extend(mask.to_le_bytes());
            reply.extend(0xffffu32.to_le_bytes());
            let caps = control_reply_session(OP_GET_NATIVE_DEBUG_CAPS, reply)
                .native_debug_capabilities()
                .unwrap()
                .unwrap();
            let native = crate::ArmNativeCapabilities {
                tracked_cores: 8,
                tracked_points: 16,
                max_wait_ms: 20,
                actions: mask,
            };
            for link in [3, 4] {
                let ops = caps.operations_on(link);
                assert_eq!(ops, native.operations());
                assert_eq!(
                    ops.contains(&StepWithRegisters),
                    native.supports_step_with_registers()
                );
                assert_eq!(ops.contains(&Apv2Core), native.supports_apv2_core());
            }
            assert_eq!(caps.operations_on(1), NativeDebugOperation::rv32(0xffff));
        }
    }

    #[test]
    fn native_catalog_limits_arm_to_the_attached_wire() {
        use NativeDebugTransport::{ArmJtag, ArmSwd};
        for active in [ArmSwd, ArmJtag] {
            for mask in [4, 8, 12] {
                let mut reply = vec![OP_GET_NATIVE_DEBUG_CAPS, 0, 1, mask, 3, 0];
                reply.extend(0xffeu32.to_le_bytes());
                reply.extend(0x7fu32.to_le_bytes());
                let mut session = control_reply_session(OP_GET_NATIVE_DEBUG_CAPS, reply);
                if active == ArmSwd {
                    session.arm_swd_probe(1_000_000).unwrap();
                } else if mask == 12 {
                    session
                        .arm_jtag_attach_chain(1_000_000, 0, &[4, 18], false)
                        .unwrap();
                } else {
                    session.arm_jtag_attach(1_000_000, 18).unwrap();
                }
                let caps = session
                    .session_native_debug_capabilities()
                    .unwrap()
                    .unwrap();
                assert!(caps.rv32.is_none());
                let expected = (mask & (1 << (active as u8 - 1)) != 0).then_some(vec![active]);
                if expected.is_some() {
                    assert_eq!(
                        caps.operations_on(active as u8),
                        NativeDebugOperation::cortex_m(0xffe)
                    );
                }
                assert_eq!(caps.cortex_m.map(|p| p.transports), expected);
                session.release_transport().unwrap();
                assert!(session
                    .session_native_debug_capabilities()
                    .unwrap()
                    .unwrap()
                    .cortex_m
                    .is_none());
                assert!(session
                    .native_debug_capabilities()
                    .unwrap()
                    .unwrap()
                    .cortex_m
                    .is_some());
            }
        }
    }

    #[test]
    fn native_catalog_decodes_arm_memap_dmi_bit6_and_enum_7_entries() {
        // CONTROL_OP_GET_NATIVE_DEBUG_CAPS (0x2A): body[2] (reply[4]) bit 6 = 0x40 => kind 0x07.
        let mut reply = vec![OP_GET_NATIVE_DEBUG_CAPS, 0, 1, 0x04, 0x43, 0];
        reply.extend(0x3feu32.to_le_bytes());
        reply.extend(0xffffu32.to_le_bytes());
        let caps = control_reply_session(OP_GET_NATIVE_DEBUG_CAPS, reply)
            .native_debug_capabilities()
            .unwrap()
            .unwrap();
        let rv32 = caps.rv32.as_ref().expect("rv32 profile");
        assert!(rv32.transports.contains(&NativeDebugTransport::ArmMemapDmi));
        assert_eq!(caps.operations_on(7), NativeDebugOperation::rv32(0xffff));

        // CONTROL_OP_ENUM_DEBUG_TRANSPORTS (0x20): 7 entries => body_length = 172 (total 174 bytes).
        let mut enum_reply = vec![0x20, 0, 7, 0, 0, 0];
        for kind in 1u8..=7u8 {
            let mut rec = [0u8; 24];
            rec[0] = kind;
            rec[1] = 1;
            rec[2] = if kind == 7 { 0x09 } else { 0x01 };
            rec[4..8].copy_from_slice(&20_000_000u32.to_le_bytes());
            let bitmap: u128 = (1u128 << 1) | (1u128 << 10) | (1u128 << 20);
            rec[8..24].copy_from_slice(&bitmap.to_le_bytes());
            enum_reply.extend_from_slice(&rec);
        }
        assert_eq!(enum_reply.len(), 2 + 172);
        let support = Session::decode_transport_list(&enum_reply).unwrap();
        assert!(support.available_transports.contains(&7));
        let memap = support.arm_memap_dmi.as_ref().expect("arm_memap_dmi caps");
        assert!(memap.direct_dmi);
        assert!(memap.target_reset);
        assert_eq!(memap.clocks_hz, vec![1_000_000, 10_000_000, 20_000_000]);
        assert_eq!(
            support.transport_clocks(7),
            &[1_000_000, 10_000_000, 20_000_000]
        );
    }

    #[test]
    fn malformed_native_catalog_does_not_invent_capabilities() {
        for (size, reserved) in [(13, 0), (15, 0), (14, 1)] {
            let mut reply = vec![OP_GET_NATIVE_DEBUG_CAPS, 0, 1, 12, 3, reserved];
            reply.resize(size, 255);
            assert!(control_reply_session(OP_GET_NATIVE_DEBUG_CAPS, reply)
                .native_debug_capabilities()
                .is_err());
        }
        let reply = vec![
            OP_GET_NATIVE_DEBUG_CAPS,
            0,
            1,
            0,
            3,
            0,
            0,
            0,
            0,
            0,
            255,
            15,
            0,
            0,
        ];
        let profile = control_reply_session(OP_GET_NATIVE_DEBUG_CAPS, reply)
            .native_debug_capabilities()
            .unwrap()
            .unwrap()
            .rv32
            .unwrap();
        assert!(profile
            .operations
            .contains(&NativeDebugOperation::WaitForStop));
        assert!(!profile
            .operations
            .contains(&NativeDebugOperation::StopSnapshot));
    }

    #[test]
    fn older_firmware_can_omit_the_native_debug_catalog() {
        let reply = vec![
            OP_GET_NATIVE_DEBUG_CAPS,
            FirmwareStatus::UnsupportedOpcode as u8,
        ];
        assert_eq!(
            control_reply_session(OP_GET_NATIVE_DEBUG_CAPS, reply)
                .native_debug_capabilities()
                .unwrap(),
            None,
        );
    }

    #[test]
    fn status_led_state_distinguishes_red_from_unsupported() {
        let read = |body| control_reply_session(OP_GET_STATUS_LED_STATE, body).status_led_state();
        assert_eq!(
            read(vec![OP_GET_STATUS_LED_STATE, 0, 3]).unwrap(),
            Some(StatusLedState::Error)
        );
        assert_eq!(
            read(vec![
                OP_GET_STATUS_LED_STATE,
                FirmwareStatus::UnsupportedOpcode as u8
            ])
            .unwrap(),
            None
        );
        assert!(matches!(
            read(vec![OP_GET_STATUS_LED_STATE, 0, 4]),
            Err(ProberError::Protocol(_))
        ));
    }

    #[test]
    fn status_led_brightness_distinguishes_off_from_unsupported() {
        let read = |status, body: &[u8]| {
            let mut reply = vec![OP_STATUS_LED_BRIGHTNESS, status];
            reply.extend_from_slice(body);
            control_reply_session(OP_STATUS_LED_BRIGHTNESS, reply).status_led_brightness()
        };
        assert_eq!(read(0, &[0]).unwrap(), Some(0));
        assert_eq!(read(0, &[100]).unwrap(), Some(100));
        assert_eq!(
            read(FirmwareStatus::UnsupportedOpcode as u8, &[]).unwrap(),
            None
        );
        assert_eq!(read(FirmwareStatus::Unavailable as u8, &[]).unwrap(), None);
        assert!(matches!(read(0, &[101]), Err(ProberError::Protocol(_))));
    }

    #[test]
    fn firmware_info_reads_optional_hardware_version_after_the_build_strings() {
        let mut reply = vec![OP_GET_FIRMWARE_INFO, 0, 1, 3, 5, 3, 20];
        reply.extend_from_slice(b"2.0.0abc2026-12-02T08:00:00Z");
        let legacy = control_reply_session(OP_GET_FIRMWARE_INFO, reply.clone())
            .firmware_info()
            .unwrap();
        assert_eq!(legacy.version, "2.0.0");
        assert_eq!(legacy.hardware_version, None);
        assert_eq!(legacy.profile_id, 3);

        reply.extend_from_slice(&[1, 1, 2]);
        let extended = control_reply_session(OP_GET_FIRMWARE_INFO, reply)
            .firmware_info()
            .unwrap();
        assert_eq!(extended.hardware_version.as_deref(), Some("1.1.2"));
        assert_eq!(extended.build_utc, legacy.build_utc);
        assert_eq!(extended.version, legacy.version);
    }

    #[test]
    fn legacy_profiles_use_usb_then_capabilities_without_rewriting_the_wire_id() {
        use crate::SharedProfile as P;
        for (serial, product, expected) in [
            (Some("PXP2-ABCD"), Some("ProbeX Ethernet"), "pico2"),
            (Some("PXPRO-ABCD"), None, "akalink_pro"),
            (Some("PXETH-ABCD"), None, "hpm5e00evk"),
            (None, Some("ProbeX Pico 2"), "pico2"),
            (None, Some("ProbeX Pro"), "akalink_pro"),
        ] {
            let hint = P::from_usb(serial, product);
            assert_eq!(FirmwareBuildInfo::resolve_profile(7, hint), expected);
            assert_eq!(FirmwareBuildInfo::resolve_profile(8, hint), "pico1");
            assert_eq!(
                FirmwareBuildInfo::resolve_profile(3, hint),
                "hslink_pro_v121"
            );
        }
        assert_eq!(P::from_clocks(&[], &[30_000_000]), None);
        assert_eq!(
            P::from_clocks(&[30_000_000], &[20_000_000]),
            Some(P::AkaLinkPro)
        );
        let mut session = control_reply_session(
            OP_GET_FIRMWARE_INFO,
            vec![OP_GET_FIRMWARE_INFO, 0, 1, 7, 0, 0, 0],
        );
        session.clock_profile = P::from_clocks(&[30_000_000], &[30_000_000]);
        let info = session.firmware_info().unwrap();
        assert_eq!((info.profile_id, info.profile_name), (7, "pico2"));
    }

    #[test]
    fn firmware_info_distinguishes_profiles_with_identical_build_strings() {
        for (id, name) in [
            (3, "hslink_pro_v121"),
            (6, "akalink_lite"),
            (7, "hpm5e00evk"),
            (8, "pico1"),
            (16, "esp32c6-wifi"),
            (17, "ag32_fpga"),
            (18, "mcu_link_pa6"),
            (255, "unknown"),
        ] {
            let reply = vec![OP_GET_FIRMWARE_INFO, 0, 1, id, 0, 0, 0];
            let info = control_reply_session(OP_GET_FIRMWARE_INFO, reply)
                .firmware_info()
                .unwrap();
            assert_eq!(info.profile_name, name);
        }
    }

    #[test]
    fn firmware_info_recognizes_probe_x_plus_profile() {
        let mut reply = vec![OP_GET_FIRMWARE_INFO, 0, 1, 5, 5, 3, 20];
        reply.extend_from_slice(b"2.0.0abc2026-12-02T08:00:00Z");
        let info = control_reply_session(OP_GET_FIRMWARE_INFO, reply)
            .firmware_info()
            .unwrap();
        assert_eq!(info.profile_id, 5);
        assert_eq!(info.profile_name, "probex_plus");
    }

    #[test]
    fn usb_counters_preserve_the_firmware_values_and_order() {
        let values = [1u32, 256, 65536, u32::MAX, 7, 9];
        let mut reply = vec![OP_GET_USB_DIAGNOSTICS, 0];
        for value in values {
            reply.extend_from_slice(&value.to_le_bytes());
        }
        let actual = diagnostics_session(reply).usb_diagnostics().unwrap();
        assert_eq!(
            actual,
            UsbDiagnostics {
                vendor_out_retries: values[0],
                cdc_out_retries: values[1],
                vendor_zlp_retries: values[2],
                cdc_zlp_retries: values[3],
                vendor_tx_watchdogs: values[4],
                cdc_tx_watchdogs: values[5],
                // A probe from before the extended reply has none of these, and a
                // short reply leaves them unanswered rather than reporting zero.
                ..Default::default()
            }
        );
        assert_eq!(actual.uptime_ms, None);
        assert_eq!(actual.reset_flags, None);
    }

    /// **The three fields that tell a lost link from a lost chip.**
    ///
    /// `uptime_ms` says whether the whole part restarted; `PPOR->RESET_FLAG`
    /// says what took it down. A reply that carries them is read; one that
    /// stops before them is still a reply worth having.
    #[test]
    fn the_extended_reply_carries_the_uptime_and_the_reset_cause() {
        let mut reply = vec![OP_GET_USB_DIAGNOSTICS, 0];
        for value in 0..6u32 {
            reply.extend_from_slice(&value.to_le_bytes());
        }
        for value in [123_456u32, 4, 2, 0x8000_0020u32] {
            reply.extend_from_slice(&value.to_le_bytes());
        }
        let actual = diagnostics_session(reply).usb_diagnostics().unwrap();
        assert_eq!(actual.uptime_ms, Some(123_456));
        assert_eq!(actual.usb_resets, Some(4));
        assert_eq!(actual.usb_disconnects, Some(2));
        // Bit 5 is a JTAG reset and bit 31 a software one; the decoder in the
        // page names both.
        assert_eq!(actual.reset_flags, Some(0x8000_0020));
        assert_eq!(actual.rx_copy_fallbacks, None);
    }

    #[test]
    fn the_extended_reply_reports_rx_copy_fallbacks() {
        let mut reply = vec![0; USB_DIAGNOSTICS_REPLY_LEN_CAUSE];
        reply[0] = OP_GET_USB_DIAGNOSTICS;
        reply.extend_from_slice(&513_u32.to_le_bytes());
        let actual = diagnostics_session(reply).usb_diagnostics().unwrap();
        assert_eq!(actual.rx_copy_fallbacks, Some(513));
    }

    #[test]
    fn usb_short_error_reply_keeps_its_firmware_status() {
        let error = diagnostics_session(vec![OP_GET_USB_DIAGNOSTICS, 13])
            .usb_diagnostics()
            .unwrap_err();
        assert!(matches!(
            error,
            ProberError::FirmwareError {
                status: FirmwareStatus::Unavailable,
                opcode: OP_GET_USB_DIAGNOSTICS,
                ..
            }
        ));
    }

    #[test]
    fn usb_truncated_replies_are_refused_without_reading_past_them() {
        for length in 0..USB_DIAGNOSTICS_REPLY_LEN {
            let mut reply = vec![0; length];
            if length > 0 {
                reply[0] = OP_GET_USB_DIAGNOSTICS;
            }
            assert!(matches!(diagnostics_session(reply).usb_diagnostics(),
                Err(ProberError::ResponseLength { actual, .. }) if actual == length));
        }
    }

    #[test]
    fn usb_diagnostics_require_an_initialized_session() {
        let mut session = Session::new(Box::new(ControlReply {
            releases: None,
            opcode: OP_GET_USB_DIAGNOSTICS,
            response: Vec::new(),
        }));
        assert!(matches!(
            session.usb_diagnostics(),
            Err(ProberError::NotInitialized)
        ));
    }

    /// The offsets are the firmware's, and a reply that is one byte short is
    /// refused rather than read past.
    #[test]
    fn the_reply_length_is_the_firmwares() {
        // `[opcode, status, rx x4, tx x4, faults x4]`
        assert_eq!(STATS_REPLY_LEN, 2 + 4 + 4 + 4);
    }

    struct ElectricalMockTransport {
        read_only: bool,
        hello_count: usize,
        preset: u8,
    }

    impl TunnelTransport for ElectricalMockTransport {
        fn exchange(&mut self, tunnel: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
            assert_eq!(tunnel, TUNNEL_CONTROL);
            match payload {
                [0x01, ..] => {
                    self.hello_count += 1;
                    let mut r = vec![0x01, 0x00, 2, 0, 0];
                    r.extend_from_slice(&8180u16.to_le_bytes());
                    r.extend_from_slice(&(self.hello_count as u32).to_le_bytes());
                    r.extend_from_slice(&24_000_000u32.to_le_bytes());
                    Ok(r)
                }
                [0x27, 0x00] if self.read_only => {
                    Ok(vec![0x27, 0, 2, 7, 5, 0, 0x20, 0, 0xa4, 0x06, 0x88, 0x13])
                }
                [0x27, 0x01] if self.read_only => Ok(vec![0x27, 0, 5, 7, 0x08, 0x07, 0x08, 0x07]),
                [0x27, 0x00] => {
                    let mut r = vec![0x27, 0x00, 2, 0x0f, 5, 0];
                    r.extend_from_slice(&0x0037u16.to_le_bytes());
                    r.extend_from_slice(&1700u16.to_le_bytes());
                    r.extend_from_slice(&5000u16.to_le_bytes());
                    Ok(r)
                }
                [0x27, 0x01] => {
                    let mut r = vec![0x27, 0x00, self.preset, 0x07];
                    r.extend_from_slice(&3302u16.to_le_bytes());
                    r.extend_from_slice(&3298u16.to_le_bytes());
                    Ok(r)
                }
                [0x27, 0x02, p] => {
                    self.preset = *p;
                    Ok(vec![0x27, 0x00, *p, 0x01]) // reconnect_required bit set
                }
                _ => unreachable!("unexpected payload {payload:?}"),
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
    fn electrical_v2_read_only_auto_reports_target_voltage() {
        let mut s = Session::new(Box::new(ElectricalMockTransport {
            read_only: true,
            hello_count: 0,
            preset: 5,
        }));
        s.init().unwrap();
        let caps = s.electrical_capabilities().unwrap();
        assert_eq!(caps.supported_presets, [VoltagePreset::Auto]);
        assert_eq!((caps.default_preset, caps.preset_mask), (5, 0x20));
        assert_eq!((caps.min_vref_mv, caps.max_vref_mv), (1700, 5000));
        assert!(!caps.supports_preset_config);
        assert!(
            caps.supports_measurement && caps.supports_loss_detection && caps.supports_status_read
        );
        let status = s.electrical_status().unwrap();
        assert_eq!(status.preset_label, "follow_vref");
        assert_eq!((status.vref_mv, status.io_mv), (1800, 1800));
    }

    #[test]
    fn electrical_v2_presets_capabilities_status_and_reconnect_work() {
        let mut s = Session::new(Box::new(ElectricalMockTransport {
            read_only: false,
            hello_count: 0,
            preset: 5,
        }));
        s.init().unwrap();

        let caps = s.electrical_capabilities().unwrap();
        assert_eq!(caps.version, 2);
        assert_eq!(caps.default_preset, 5);
        assert_eq!(caps.preset_mask, 0x0037);
        assert!(caps.supports_preset_config);
        assert!(caps.supported_presets.contains(&VoltagePreset::V1_8));
        assert!(caps.supported_presets.contains(&VoltagePreset::Auto));

        let set = s.set_electrical_preset(VoltagePreset::V1_8).unwrap();
        assert_eq!(set.preset, VoltagePreset::V1_8 as u8);
        assert!(set.reconnect_required);

        // Session re-ran HELLO cleanly, so immediate status query succeeds.
        let status = s.electrical_status().unwrap();
        assert_eq!(status.preset, VoltagePreset::V1_8 as u8);
        assert!(status.vref_valid && status.voltage_matched && status.port_enabled);
        assert_eq!(status.vref_mv, 3302);
        assert_eq!(status.io_mv, 3298);
    }
}
