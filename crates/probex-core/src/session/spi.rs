// SPDX-License-Identifier: BSD-3-Clause

use std::{cell::Cell, io};

use super::Session;
use crate::protocol::TUNNEL_SPI;
use crate::{FirmwareStatus, ProberError};

const GET_CAPS: u8 = 0x01;
const GET_PHASE_CAPS: u8 = 0x05;
const OPEN: u8 = 0x02;
const CLOSE: u8 = 0x03;
const TRANSFER: u8 = 0x10;
const CONFIG_IO: u8 = 0x11;
const READ_PHASED: u8 = 0x12;
const WRITE_PHASED: u8 = 0x13;
const PHASE_HEADER: usize = 7;
const HELD_CS: u8 = 1 << 1;
const FULL_DUPLEX: u8 = 1 << 2;
const CONFIG_GPIO: u8 = 1 << 3;
const PHASED_READ: u8 = 1 << 4;
const PHASED_WRITE: u8 = 1 << 5;

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct SpiPhasedReadCapabilities {
    pub address_lane_mask: u8,
    pub data_lane_mask: u8,
    pub max_address_bytes: u8,
    pub max_dummy_units: u8,
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct SpiCapabilities {
    pub minor_version: u8,
    pub instance: u8,
    pub instance_mask: u8,
    pub mode_mask: u8,
    pub flags: u8,
    pub min_hz: u32,
    pub max_hz: u32,
    pub max_tx: u16,
    pub max_rx: u16,
    pub phased_read: Option<SpiPhasedReadCapabilities>,
    pub phased_write: Option<SpiPhasedReadCapabilities>,
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub enum SpiChipSelect {
    Single,
    Begin,
    Continue,
    End,
    Unselected,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub enum SpiStep {
    Transfer {
        cs: SpiChipSelect,
        tx: Vec<u8>,
        rx_len: u16,
        duplex: bool,
    },
    /// Complete command, address, turnaround and read under one assertion of CS.
    ReadPhased {
        command: u8,
        address: Vec<u8>,
        address_lanes: u8,
        data_lanes: u8,
        dummy_clocks: u8,
        rx_len: u16,
    },
    /// Complete command, optional address, dummy clocks and write under one CS.
    WritePhased {
        command: u8,
        address: Vec<u8>,
        address_lanes: u8,
        data_lanes: u8,
        dummy_clocks: u8,
        tx: Vec<u8>,
    },
    /// None reads CDONE. Some(false) pulls the open-drain reset low.
    /// Some(true) releases reset.
    ConfigIo(Option<bool>),
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct SpiConfig {
    pub instance: u8,
    pub max_hz: u32,
    pub mode: u8,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct SpiRequest {
    pub instance: u8,
    pub step: SpiStep,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct SpiExecution {
    pub clocks: Vec<(u8, u32)>,
    pub responses: Vec<Vec<u8>>,
    /// Steps handed to transport without a validated success reply.
    pub unconfirmed_steps: usize,
    pub step_error: Option<ProberError>,
    pub close_error: Option<ProberError>,
}

#[derive(Debug)]
pub struct SpiStreamExecution {
    pub clocks: Vec<(u8, u32)>,
    pub completed: usize,
    /// Steps issued without a validated success reply.
    pub unconfirmed_steps: usize,
    pub step_error: Option<ProberError>,
    pub output_error: Option<io::Error>,
    pub close_error: Option<ProberError>,
}

impl SpiCapabilities {
    /// Version negotiation for the typed, multi-instance SPI API.
    pub fn negotiated_minor(tunnels: &[(u8, u8, u8)]) -> Option<u8> {
        tunnels.iter().find_map(|&(id, major, minor)| {
            (id == TUNNEL_SPI && major == 1 && minor >= 3).then_some(minor)
        })
    }
}

impl Session {
    fn spi_version(&mut self) -> Result<Option<u8>, ProberError> {
        Ok(SpiCapabilities::negotiated_minor(&self.tunnels()?))
    }

    pub fn spi_capabilities(&mut self) -> Result<Vec<SpiCapabilities>, ProberError> {
        let Some(version) = self.spi_version()? else {
            return Ok(Vec::new());
        };
        let first = self.spi_instance_capabilities(0, version)?;
        let mut capabilities = vec![first];
        for instance in 1..8 {
            if first.instance_mask & (1 << instance) != 0 {
                capabilities.push(self.spi_instance_capabilities(instance, version)?);
            }
        }
        Ok(capabilities)
    }

    fn spi_instance_capabilities(
        &mut self,
        instance: u8,
        minor_version: u8,
    ) -> Result<SpiCapabilities, ProberError> {
        let cap = self.spi_checked(instance, &[GET_CAPS], 16)?;
        let instance_mask = cap[0];
        if instance_mask & 1 == 0 || instance_mask & (1 << instance) == 0 {
            return Err(ProberError::Protocol("invalid SPI instance bitmap".into()));
        }
        let flags = cap[2];
        let phases = if flags & (PHASED_READ | PHASED_WRITE) != 0 {
            let phases = self.spi_checked(instance, &[GET_PHASE_CAPS], 4)?;
            Some(SpiPhasedReadCapabilities {
                address_lane_mask: phases[0],
                data_lane_mask: phases[1],
                max_address_bytes: phases[2],
                max_dummy_units: phases[3],
            })
        } else {
            None
        };
        Ok(SpiCapabilities {
            minor_version,
            instance,
            instance_mask,
            mode_mask: cap[1],
            flags,
            min_hz: u32::from_le_bytes(cap[4..8].try_into().unwrap()),
            max_hz: u32::from_le_bytes(cap[8..12].try_into().unwrap()),
            max_tx: u16::from_le_bytes(cap[12..14].try_into().unwrap()),
            max_rx: u16::from_le_bytes(cap[14..16].try_into().unwrap()),
            phased_read: phases.filter(|_| flags & PHASED_READ != 0),
            phased_write: phases.filter(|_| flags & PHASED_WRITE != 0),
        })
    }

    /// Own the SPI pins for one ordered sequence. Close on success and after a
    /// failed step, preserving the completed prefix and any cleanup error.
    pub fn spi_execute(
        &mut self,
        configs: &[SpiConfig],
        steps: &[SpiRequest],
    ) -> Result<SpiExecution, ProberError> {
        let mut responses = Vec::with_capacity(steps.len());
        let run = self.spi_execute_into(configs, steps, 1, |response| {
            responses.push(response);
            Ok(())
        })?;
        Ok(SpiExecution {
            clocks: run.clocks,
            responses,
            unconfirmed_steps: run.unconfirmed_steps,
            step_error: run.step_error,
            close_error: run.close_error,
        })
    }

    /// Run ordered operations on independently claimed SPI buses.
    /// Validate each bus's CS sequence before claiming any of its pins.
    pub fn spi_execute_into(
        &mut self,
        configs: &[SpiConfig],
        steps: &[SpiRequest],
        repeat: usize,
        mut on_response: impl FnMut(Vec<u8>) -> io::Result<()>,
    ) -> Result<SpiStreamExecution, ProberError> {
        let total = steps
            .len()
            .checked_mul(repeat)
            .filter(|&total| total != 0)
            .ok_or_else(|| {
                invalid("SPI sequence and repeat count must be nonempty and fit in usize")
            })?;
        let version = self
            .spi_version()?
            .ok_or_else(|| ProberError::FirmwareError {
                status: FirmwareStatus::Unavailable,
                tunnel: TUNNEL_SPI,
                opcode: GET_CAPS,
                message: "probe does not advertise SPI tunnel v1.3".into(),
            })?;
        let mut commands = vec![None; steps.len()];
        let mut configured = 0_u8;
        for &SpiConfig {
            instance,
            max_hz,
            mode,
        } in configs
        {
            let bit = 1_u8
                .checked_shl(u32::from(instance))
                .ok_or_else(|| invalid("invalid SPI instance"))?;
            if configured & bit != 0 {
                return Err(invalid("duplicate SPI instance configuration"));
            }
            configured |= bit;
            let caps = self.spi_instance_capabilities(instance, version)?;
            if mode > 3
                || caps.mode_mask & (1 << mode) == 0
                || !(caps.min_hz..=caps.max_hz).contains(&max_hz)
            {
                return Err(invalid(
                    "SPI instance, mode, or clock is outside the probe capabilities",
                ));
            }
            let on_instance = steps.iter().enumerate().filter_map(|(index, request)| {
                (request.instance == instance).then_some((index, &request.step))
            });
            for (index, command) in prepare_steps(on_instance, caps, self.transport.max_payload())?
            {
                commands[index] = Some(command);
            }
        }
        let commands = commands
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| invalid("missing SPI configuration for one or more steps"))?;
        let mut run = SpiStreamExecution {
            clocks: Vec::with_capacity(configs.len()),
            completed: 0,
            unconfirmed_steps: 0,
            step_error: None,
            output_error: None,
            close_error: None,
        };
        let mut claimed = Vec::with_capacity(configs.len());
        for &SpiConfig {
            instance,
            max_hz,
            mode,
        } in configs
        {
            let mut open = [OPEN, 0, 0, 0, 0, mode];
            open[1..5].copy_from_slice(&max_hz.to_le_bytes());
            match self.spi_checked(instance, &open, 4) {
                Ok(reply) => {
                    claimed.push(instance);
                    let hz = u32::from_le_bytes(reply.try_into().unwrap());
                    if hz == 0 || hz > max_hz {
                        run.step_error = Some(ProberError::Protocol(format!(
                            "invalid SPI clock in OPEN reply for instance {instance}"
                        )));
                        break;
                    }
                    run.clocks.push((instance, hz));
                }
                Err(error) => {
                    // A lost or malformed reply may follow a successful claim.
                    if !matches!(error, ProberError::FirmwareError { .. }) {
                        claimed.push(instance);
                    }
                    run.step_error = Some(error);
                    break;
                }
            }
        }
        if run.step_error.is_none() {
            let all_phased = steps.iter().all(|request| {
                request.instance == steps[0].instance
                    && matches!(request.step, SpiStep::ReadPhased { .. })
            });
            while run.completed < total {
                let first = run.completed;
                let index = first % steps.len();
                let instance = steps[index].instance;
                let count = if all_phased {
                    total - first
                } else {
                    spi_queued_run_len(&steps[index..])
                };
                if count == 1 {
                    let (command, rx_len) = &commands[index];
                    match self.spi_checked(instance, command, *rx_len) {
                        Ok(data) => {
                            run.completed += 1;
                            run.output_error = on_response(data).err();
                            if run.output_error.is_some() {
                                break;
                            }
                        }
                        Err(error) => {
                            run.unconfirmed_steps = 1;
                            run.step_error = Some(error);
                            break;
                        }
                    }
                    continue;
                }

                let mut issued = 0;
                let stop = Cell::new(false);
                let mut requests = commands
                    .iter()
                    .skip(index)
                    .chain(commands.iter().cycle())
                    .take(count)
                    .take_while(|_| !stop.get())
                    .map(|(request, rx_len)| {
                        issued += 1;
                        (request.clone(), rx_len + 2)
                    });
                let result = self.transport.exchange_queued_instance(
                    TUNNEL_SPI,
                    instance,
                    &mut requests,
                    &mut |mut reply| {
                        run.completed += 1;
                        if !stop.get() {
                            reply.drain(..2);
                            run.output_error = on_response(reply).err();
                            stop.set(run.output_error.is_some());
                        }
                    },
                );
                if let Err(error) = result {
                    run.unconfirmed_steps = issued - (run.completed - first);
                    run.step_error = Some(error.into());
                    break;
                }
                if stop.get() {
                    break;
                }
            }
        }
        for instance in claimed {
            if let Err(error) = self.spi_checked(instance, &[CLOSE], 0) {
                run.close_error.get_or_insert_with(|| {
                    ProberError::Protocol(format!("SPI instance {instance} close failed: {error}"))
                });
            }
        }
        Ok(run)
    }

    fn spi_checked(
        &mut self,
        instance: u8,
        command: &[u8],
        rx_len: usize,
    ) -> Result<Vec<u8>, ProberError> {
        let mut reply = self.spi_command(instance, command)?;
        let opcode = command[0];
        match reply.as_slice() {
            [got, 0, ..] if *got == opcode => {}
            [got, status, ..] if *got == opcode => {
                return Err(ProberError::FirmwareError {
                    status: FirmwareStatus::from_u8(*status)
                        .unwrap_or(FirmwareStatus::InternalFault),
                    tunnel: TUNNEL_SPI,
                    opcode,
                    message: "SPI command refused".into(),
                });
            }
            _ => return Err(ProberError::Protocol("invalid SPI reply header".into())),
        }
        if reply.len() != 2 + rx_len {
            return Err(ProberError::ResponseLength {
                expected: 2 + rx_len,
                actual: reply.len(),
            });
        }
        Ok(reply.split_off(2))
    }
}

fn spi_clocked_select(step: &SpiStep) -> Option<SpiChipSelect> {
    match step {
        SpiStep::Transfer { cs, tx, rx_len, .. } if !tx.is_empty() || *rx_len != 0 => Some(*cs),
        _ => None,
    }
}

fn spi_queued_run_len(steps: &[SpiRequest]) -> usize {
    use SpiChipSelect::{Begin, Continue, End};
    if matches!(&steps[0].step, SpiStep::ReadPhased { .. }) {
        return steps
            .iter()
            .take_while(|step| {
                step.instance == steps[0].instance
                    && matches!(step.step, SpiStep::ReadPhased { .. })
            })
            .count();
    }
    if !matches!(spi_clocked_select(&steps[0].step), Some(Begin | Continue)) {
        return 1;
    }
    let mut len = 1;
    for step in &steps[1..] {
        if step.instance != steps[0].instance {
            break;
        }
        match spi_clocked_select(&step.step) {
            Some(Continue) => len += 1,
            Some(End) => {
                len += 1;
                break;
            }
            _ => break,
        }
    }
    len
}

fn invalid(reason: impl Into<String>) -> ProberError {
    ProberError::InvalidArgument {
        reason: reason.into(),
    }
}

fn lane_supported(mask: u8, lanes: u8) -> bool {
    matches!(lanes, 1 | 2 | 4) && mask & (1 << lanes.trailing_zeros()) != 0
}

fn prepare_steps<'a>(
    steps: impl Iterator<Item = (usize, &'a SpiStep)>,
    caps: SpiCapabilities,
    max_payload: usize,
) -> Result<Vec<(usize, (Vec<u8>, usize))>, ProberError> {
    let max_tx = usize::from(caps.max_tx).min(max_payload.saturating_sub(4));
    let mut selected = false;
    let mut commands = Vec::new();
    for (index, step) in steps {
        let prepared = match step {
            SpiStep::Transfer {
                cs,
                tx,
                rx_len,
                duplex,
            } => {
                let rx = usize::from(*rx_len);
                let empty = tx.is_empty() && rx == 0;
                let flags = match (*cs, selected, empty) {
                    (SpiChipSelect::Single, false, false) => 3,
                    (SpiChipSelect::Begin, false, _) if caps.flags & HELD_CS != 0 => 1,
                    (SpiChipSelect::Continue, true, false) => 0,
                    (SpiChipSelect::End, true, _) => 2,
                    (SpiChipSelect::Unselected, false, false) => 4,
                    _ => {
                        return Err(invalid(format!(
                            "SPI step {index}: invalid chip-select sequence"
                        )))
                    }
                };
                if tx.len() > max_tx || *rx_len > caps.max_rx {
                    return Err(invalid(format!(
                        "SPI step {index}: exceeds limits of {max_tx} TX and {} RX bytes",
                        caps.max_rx,
                    )));
                }
                if *duplex && (caps.flags & FULL_DUPLEX == 0 || empty || tx.len() != rx) {
                    return Err(invalid(format!(
                        "SPI step {index}: duplex requires probe support and equal nonzero TX/RX lengths",
                    )));
                }
                selected = matches!(cs, SpiChipSelect::Begin | SpiChipSelect::Continue);
                let rx_bytes = rx_len.to_le_bytes();
                let mut command = Vec::with_capacity(5 + tx.len());
                command.extend_from_slice(&[
                    TRANSFER,
                    flags | (u8::from(*duplex) << 3),
                    0,
                    rx_bytes[0],
                    rx_bytes[1],
                ]);
                command.extend_from_slice(tx);
                (command, rx)
            }
            SpiStep::ReadPhased {
                command,
                address,
                address_lanes,
                data_lanes,
                dummy_clocks,
                ..
            }
            | SpiStep::WritePhased {
                command,
                address,
                address_lanes,
                data_lanes,
                dummy_clocks,
                ..
            } => {
                if selected {
                    return Err(invalid(format!(
                        "SPI step {index}: end the held transaction before a phased transfer"
                    )));
                }
                let (opcode, phase, rx_len, tx) = match step {
                    SpiStep::ReadPhased { rx_len, .. } => {
                        (READ_PHASED, caps.phased_read, *rx_len, &[][..])
                    }
                    SpiStep::WritePhased { tx, .. } => {
                        (WRITE_PHASED, caps.phased_write, 0, tx.as_slice())
                    }
                    _ => unreachable!(),
                };
                let write = opcode == WRITE_PHASED;
                let phase = phase.ok_or_else(|| {
                    let operation = if write { "writes" } else { "reads" };
                    invalid(format!(
                        "SPI step {index}: probe does not advertise phased {operation}"
                    ))
                })?;
                let length = if write { tx.len() } else { usize::from(rx_len) };
                let limit = if write {
                    usize::from(caps.max_tx)
                        .min(max_payload.saturating_sub(PHASE_HEADER + address.len()))
                } else {
                    usize::from(caps.max_rx)
                };
                if (address.is_empty() && (!write || *address_lanes != 1))
                    || address.len() > usize::from(phase.max_address_bytes)
                    || !lane_supported(phase.address_lane_mask, *address_lanes)
                    || !lane_supported(phase.data_lane_mask, *data_lanes)
                    || (*address_lanes != 1 && address_lanes != data_lanes)
                    || 8 % data_lanes != 0
                    || length == 0
                    || length > limit
                {
                    return Err(invalid(format!(
                        "SPI step {index}: address, lanes, or length is outside the phased-transfer limits"
                    )));
                }
                let clocks_per_unit = 8 / data_lanes;
                if dummy_clocks % clocks_per_unit != 0
                    || dummy_clocks / clocks_per_unit > phase.max_dummy_units
                {
                    return Err(invalid(format!(
                        "SPI step {index}: dummy clocks must be a multiple of {clocks_per_unit} up to {}",
                        u16::from(clocks_per_unit) * u16::from(phase.max_dummy_units)
                    )));
                }
                let [lo, hi] = (length as u16).to_le_bytes();
                let mut request = vec![
                    opcode,
                    *command,
                    *address_lanes,
                    *data_lanes,
                    address.len() as u8,
                    *dummy_clocks,
                    lo,
                    hi,
                ];
                request.extend_from_slice(address);
                request.extend_from_slice(tx);
                (request, usize::from(rx_len))
            }
            SpiStep::ConfigIo(reset) if caps.flags & CONFIG_GPIO != 0 => {
                let mut request = vec![CONFIG_IO];
                request.extend(reset.map(u8::from));
                (request, 1)
            }
            SpiStep::ConfigIo(_) => {
                return Err(invalid(format!(
                    "SPI step {index}: probe does not support configuration GPIO",
                )))
            }
        };
        commands.push((index, prepared));
    }
    if selected || commands.is_empty() {
        return Err(invalid(
            "SPI instance needs a nonempty sequence with balanced chip select",
        ));
    }
    Ok(commands)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TransportError, TunnelTransport};
    use std::collections::VecDeque;

    type Exchange = (u8, u8, Vec<u8>, Vec<u8>);
    struct Wire(VecDeque<Exchange>);

    impl Drop for Wire {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                assert!(self.0.is_empty(), "expected SPI exchanges were skipped");
            }
        }
    }

    impl TunnelTransport for Wire {
        fn exchange(&mut self, tunnel: u8, request: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.exchange_instance(tunnel, 0, request)
        }

        fn exchange_instance(
            &mut self,
            tunnel: u8,
            instance: u8,
            request: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            let (expected_tunnel, expected_instance, expected, reply) =
                self.0.pop_front().expect("extra exchange");
            assert_eq!(
                (tunnel, instance, request),
                (expected_tunnel, expected_instance, expected.as_slice())
            );
            Ok(reply)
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

    fn session(script: Vec<(u8, Vec<u8>, Vec<u8>)>) -> Session {
        addressed_session(
            script
                .into_iter()
                .map(|(tunnel, request, reply)| (tunnel, 0, request, reply))
                .collect(),
        )
    }

    fn addressed_session(script: Vec<Exchange>) -> Session {
        let mut session = Session::new(Box::new(Wire(script.into())));
        session.hello_complete = true;
        session
    }

    fn config(instance: u8, max_hz: u32) -> SpiConfig {
        SpiConfig {
            instance,
            max_hz,
            mode: 0,
        }
    }

    fn request(instance: u8, step: SpiStep) -> SpiRequest {
        SpiRequest { instance, step }
    }

    fn prepared(
        steps: &[SpiStep],
        caps: SpiCapabilities,
        max_payload: usize,
    ) -> Result<Vec<(Vec<u8>, usize)>, ProberError> {
        Ok(prepare_steps(steps.iter().enumerate(), caps, max_payload)?
            .into_iter()
            .map(|(_, command)| command)
            .collect())
    }

    #[test]
    fn alternates_instances_without_resetting_either_chip_select() {
        let mut script = vec![(0, 0, vec![2], vec![2, 0, 1, TUNNEL_SPI, 1, 3])];
        for (instance, lanes) in [(0, 3), (1, 7)] {
            script.push((
                TUNNEL_SPI,
                instance,
                vec![GET_CAPS],
                vec![
                    GET_CAPS, 0, 3, 15, 55, 0, 0x50, 0xc3, 0, 0, 0, 0xb4, 0xc4, 4, 0xf0, 0x1f,
                    0xf4, 0x1f,
                ],
            ));
            script.push((
                TUNNEL_SPI,
                instance,
                vec![GET_PHASE_CAPS],
                vec![GET_PHASE_CAPS, 0, lanes, lanes, 4, 4],
            ));
        }
        for (instance, hz) in [(0, 50_000_000_u32), (1, 25_000_000)] {
            script.push((
                TUNNEL_SPI,
                instance,
                [&[OPEN][..], &hz.to_le_bytes(), &[0]].concat(),
                [&[OPEN, 0][..], &hz.to_le_bytes()].concat(),
            ));
        }
        script.extend([
            (
                TUNNEL_SPI,
                0,
                vec![TRANSFER, 1, 0, 0, 0, 0x9f],
                vec![TRANSFER, 0],
            ),
            (
                TUNNEL_SPI,
                1,
                vec![WRITE_PHASED, 0x32, 1, 4, 3, 0, 1, 0, 1, 2, 3, 0xa5],
                vec![WRITE_PHASED, 0],
            ),
            (
                TUNNEL_SPI,
                0,
                vec![TRANSFER, 2, 0, 1, 0],
                vec![TRANSFER, 0, 0xef],
            ),
            (
                TUNNEL_SPI,
                1,
                vec![READ_PHASED, 0xeb, 4, 4, 3, 4, 1, 0, 1, 2, 3],
                vec![READ_PHASED, 0, 0xa5],
            ),
            (TUNNEL_SPI, 0, vec![CLOSE], vec![CLOSE, 0]),
            (TUNNEL_SPI, 1, vec![CLOSE], vec![CLOSE, 0]),
        ]);
        let mut session = addressed_session(script);
        let configs = [config(0, 50_000_000), config(1, 25_000_000)];
        let steps = [
            request(
                0,
                SpiStep::Transfer {
                    cs: SpiChipSelect::Begin,
                    tx: vec![0x9f],
                    rx_len: 0,
                    duplex: false,
                },
            ),
            request(
                1,
                SpiStep::WritePhased {
                    command: 0x32,
                    address: vec![1, 2, 3],
                    address_lanes: 1,
                    data_lanes: 4,
                    dummy_clocks: 0,
                    tx: vec![0xa5],
                },
            ),
            request(
                0,
                SpiStep::Transfer {
                    cs: SpiChipSelect::End,
                    tx: vec![],
                    rx_len: 1,
                    duplex: false,
                },
            ),
            request(
                1,
                SpiStep::ReadPhased {
                    command: 0xeb,
                    address: vec![1, 2, 3],
                    address_lanes: 4,
                    data_lanes: 4,
                    dummy_clocks: 4,
                    rx_len: 1,
                },
            ),
        ];
        let result = session.spi_execute(&configs, &steps).unwrap();
        assert_eq!(result.clocks, [(0, 50_000_000), (1, 25_000_000)]);
        assert_eq!(result.responses, [vec![], vec![], vec![0xef], vec![0xa5]]);
        assert!(result.step_error.is_none() && result.close_error.is_none());
    }

    #[test]
    fn never_opens_spi_when_the_tunnel_is_absent() {
        let mut session = session(vec![(0, vec![2], vec![2, 0, 1, 2, 1, 0])]);
        assert!(matches!(
            session.spi_execute(
                &[config(0, 1_000_000)],
                &[request(0, SpiStep::ConfigIo(None))]
            ),
            Err(ProberError::FirmwareError {
                status: FirmwareStatus::Unavailable,
                ..
            })
        ));
    }

    #[test]
    fn repeated_phased_reads_reuse_the_claim_and_stop_on_output_failure() {
        let hz = 50_000_000u32.to_le_bytes();
        let command = vec![READ_PHASED, 0xbb, 2, 2, 4, 0, 1, 0, 1, 2, 3, 0xf5];
        for fail_at in [None, Some(2)] {
            let mut script = vec![
                (0, vec![2], vec![2, 0, 1, TUNNEL_SPI, 1, 3]),
                (
                    TUNNEL_SPI,
                    vec![GET_CAPS],
                    vec![
                        GET_CAPS, 0, 1, 15, 31, 0, 0x50, 0xc3, 0, 0, 0, 0xb4, 0xc4, 4, 0xf0, 0x1f,
                        0xf4, 0x1f,
                    ],
                ),
                (
                    TUNNEL_SPI,
                    vec![GET_PHASE_CAPS],
                    vec![GET_PHASE_CAPS, 0, 3, 3, 4, 4],
                ),
                (
                    TUNNEL_SPI,
                    [&[OPEN][..], &hz, &[0]].concat(),
                    [&[OPEN, 0][..], &hz].concat(),
                ),
            ];
            let expected = fail_at.unwrap_or(3);
            script.extend(
                (1..=expected)
                    .map(|value| (TUNNEL_SPI, command.clone(), vec![READ_PHASED, 0, value])),
            );
            script.push((TUNNEL_SPI, vec![CLOSE], vec![CLOSE, 0]));
            let mut session = session(script);
            let mut data = Vec::new();
            let result = session
                .spi_execute_into(
                    &[config(0, 50_000_000)],
                    &[request(
                        0,
                        SpiStep::ReadPhased {
                            command: 0xbb,
                            address: vec![1, 2, 3, 0xf5],
                            address_lanes: 2,
                            data_lanes: 2,
                            dummy_clocks: 0,
                            rx_len: 1,
                        },
                    )],
                    3,
                    |bytes| {
                        data.extend(bytes);
                        if fail_at == Some(data.len() as u8) {
                            return Err(io::Error::other("injected write error"));
                        }
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!(result.completed, usize::from(expected));
            assert_eq!(data, (1..=expected).collect::<Vec<_>>());
            assert_eq!(result.output_error.is_some(), fail_at.is_some());
            assert!(result.step_error.is_none());
            assert!(result.close_error.is_none());
        }
    }

    #[test]
    fn closes_after_a_failed_step_and_returns_the_completed_prefix() {
        let hz = 25_000_000u32.to_le_bytes();
        let mut session = session(vec![
            (0, vec![2], vec![2, 0, 1, TUNNEL_SPI, 1, 3]),
            (
                TUNNEL_SPI,
                vec![GET_CAPS],
                vec![
                    GET_CAPS, 0, 1, 15, 15, 0, 0x50, 0xc3, 0, 0, 0, 0xb4, 0xc4, 4, 0xf0, 0x1f,
                    0xf4, 0x1f,
                ],
            ),
            (
                TUNNEL_SPI,
                [&[OPEN][..], &hz, &[0]].concat(),
                [&[OPEN, 0][..], &hz].concat(),
            ),
            (
                TUNNEL_SPI,
                vec![TRANSFER, 9, 0, 1, 0, 0xa5],
                vec![TRANSFER, 0, 0x5a],
            ),
            (TUNNEL_SPI, vec![TRANSFER, 2, 0, 1, 0], vec![TRANSFER, 5]),
            (TUNNEL_SPI, vec![CLOSE], vec![CLOSE, 0]),
        ]);
        let run = session
            .spi_execute(
                &[config(0, 25_000_000)],
                &[
                    request(
                        0,
                        SpiStep::Transfer {
                            cs: SpiChipSelect::Begin,
                            tx: vec![0xa5],
                            rx_len: 1,
                            duplex: true,
                        },
                    ),
                    request(
                        0,
                        SpiStep::Transfer {
                            cs: SpiChipSelect::End,
                            tx: vec![],
                            rx_len: 1,
                            duplex: false,
                        },
                    ),
                    request(0, SpiStep::ConfigIo(None)),
                ],
            )
            .unwrap();
        assert_eq!(run.clocks, [(0, 25_000_000)]);
        assert_eq!(run.responses, [vec![0x5a]]);
        assert_eq!(run.unconfirmed_steps, 1);
        assert!(matches!(
            run.step_error,
            Some(ProberError::FirmwareError {
                status: FirmwareStatus::Timeout,
                ..
            })
        ));
        assert!(run.close_error.is_none());
    }

    #[test]
    fn queues_data_only_within_one_selected_transaction() {
        let data = |cs| SpiStep::Transfer {
            cs,
            tx: vec![0x31],
            rx_len: 0,
            duplex: false,
        };
        let steps = [
            data(SpiChipSelect::Begin),
            data(SpiChipSelect::Continue),
            data(SpiChipSelect::End),
            data(SpiChipSelect::Begin),
            SpiStep::ConfigIo(None),
            data(SpiChipSelect::End),
            data(SpiChipSelect::Single),
            data(SpiChipSelect::Single),
        ]
        .map(|step| request(0, step));
        assert_eq!(spi_queued_run_len(&steps), 3);
        assert_eq!(spi_queued_run_len(&steps[1..]), 2);
        assert_eq!(spi_queued_run_len(&steps[3..]), 1);
        assert_eq!(spi_queued_run_len(&steps[4..]), 1);
        assert_eq!(spi_queued_run_len(&steps[6..]), 1);
    }

    #[test]
    fn phased_transfers_use_reported_limits_and_address_wire_order() {
        let caps = SpiCapabilities {
            minor_version: 1,
            instance: 0,
            instance_mask: 1,
            mode_mask: 15,
            flags: 31,
            min_hz: 50000,
            max_hz: 80000000,
            max_tx: 8176,
            max_rx: 8180,
            phased_read: Some(SpiPhasedReadCapabilities {
                address_lane_mask: 3,
                data_lane_mask: 3,
                max_address_bytes: 4,
                max_dummy_units: 4,
            }),
            phased_write: None,
        };
        let read = |command, address, address_lanes, dummy_clocks| SpiStep::ReadPhased {
            command,
            address,
            address_lanes,
            data_lanes: 2,
            dummy_clocks,
            rx_len: 64,
        };
        let reads = [
            read(0x3b, vec![0x12, 0x34, 0x56], 1, 8),
            read(0xbb, vec![0x12, 0x34, 0x56, 0xf5], 2, 0),
        ];
        assert_eq!(
            prepared(&reads, caps, 8180).unwrap(),
            [
                (vec![0x12, 0x3b, 1, 2, 3, 8, 64, 0, 0x12, 0x34, 0x56], 64),
                (
                    vec![0x12, 0xbb, 2, 2, 4, 0, 64, 0, 0x12, 0x34, 0x56, 0xf5],
                    64
                ),
            ]
        );
        let old = SpiCapabilities {
            phased_read: None,
            ..caps
        };
        assert!(prepared(&reads, old, 8180).is_err());
        assert!(prepared(&[read(0x3b, vec![0x12, 0x34, 0x56], 1, 6)], caps, 8180).is_err());

        let writes = [
            SpiStep::WritePhased {
                command: 0x2c,
                address: vec![],
                address_lanes: 1,
                data_lanes: 2,
                dummy_clocks: 0,
                tx: vec![0x12, 0x34],
            },
            SpiStep::WritePhased {
                command: 0xa2,
                address: vec![0x12, 0x34, 0x56, 0xf5],
                address_lanes: 2,
                data_lanes: 2,
                dummy_clocks: 4,
                tx: vec![0x89, 0xab],
            },
        ];
        assert!(prepared(&writes, caps, 8180).is_err());
        let write_caps = SpiCapabilities {
            minor_version: 2,
            flags: (caps.flags & !PHASED_READ) | PHASED_WRITE,
            phased_read: None,
            phased_write: caps.phased_read,
            ..caps
        };
        assert!(prepared(&reads, write_caps, 8180).is_err());
        assert_eq!(
            prepared(&writes, write_caps, 13).unwrap(),
            [
                (vec![0x13, 0x2c, 1, 2, 0, 0, 2, 0, 0x12, 0x34], 0),
                (
                    vec![0x13, 0xa2, 2, 2, 4, 4, 2, 0, 0x12, 0x34, 0x56, 0xf5, 0x89, 0xab],
                    0
                )
            ]
        );
        assert!(prepared(&writes, write_caps, 12).is_err());
    }
}
