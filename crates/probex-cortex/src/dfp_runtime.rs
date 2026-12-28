// SPDX-License-Identifier: BSD-3-Clause

use std::{
    fs,
    io::{Read, Write},
    process::{Command, Stdio},
    sync::mpsc,
};

use probex_script::lang::{Host, HostArgument};

use super::*;
use crate::dfp_buffers::Buffers;

// Keep draining after the diagnostic prefix fills. A full OS pipe would
// otherwise block the child, including when it exits successfully.
fn drain_stderr(mut pipe: impl Read) -> Vec<u8> {
    let mut prefix = Vec::new();
    let _ = pipe.by_ref().take(2048).read_to_end(&mut prefix);
    let _ = std::io::copy(&mut pipe, &mut std::io::sink());
    prefix
}

pub(super) fn run<'wire, 'host>(
    arm: &'host mut Arm<'wire>,
    script: &Script,
    name: &str,
    globals: &mut Option<BTreeMap<String, i64>>,
    report: &'host mut dyn FnMut(Progress),
    inputs: DfpHookArgs<'host>,
) -> Result<(), String> {
    report(Progress::Message(name.to_owned()));
    let mut host = ScriptHost {
        arm,
        report,
        started: Instant::now(),
        operations: 0,
        inputs,
        may_select_algorithm: matches!(name, "DfpFlashEraseSetup" | "DfpFlashProgramSetup"),
        buffers: Buffers::default(),
        interaction_time: Duration::ZERO,
        batch: None,
        batch_port: None,
        posted_drains: Vec::new(),
        batch_values: Vec::new(),
    };
    let result = match script.program.run_with_state(name, &[], &mut host, globals) {
        Ok(_) if host.batch.is_some() => Err(format!("{name}: unclosed DFP batch")),
        Ok(result) if result >= 0 => Ok(()),
        Ok(result) => Err(format!("{name} returned {result}")),
        Err(e) => Err(format!("{name}: {e}")),
    };
    result
}

struct ScriptHost<'wire, 'host> {
    arm: &'host mut Arm<'wire>,
    started: Instant,
    operations: usize,
    inputs: DfpHookArgs<'host>,
    may_select_algorithm: bool,
    buffers: Buffers,
    interaction_time: Duration,
    report: &'host mut dyn FnMut(Progress),
    batch: Option<Vec<ArmDapBatchOp>>,
    batch_port: Option<u32>,
    posted_drains: Vec<usize>,
    batch_values: Vec<ArmDapBatchItem>,
}

impl ScriptHost<'_, '_> {
    #[allow(clippy::too_many_arguments)]
    fn stream(
        &mut self,
        input: bool,
        id: i64,
        offset: i64,
        length: i64,
        path: &str,
        mode: i64,
        timeout: i64,
    ) -> Result<i64, String> {
        if mode != 0 && (input || mode != 0x10) {
            return Err(format!("Unsupported DFP stream mode {mode:#x}"));
        }
        let budget = self.started + self.inputs.time_limit;
        let timeout = u64::try_from(timeout).map_err(error)?;
        let deadline = if timeout == 0 {
            budget
        } else {
            (Instant::now() + Duration::from_micros(timeout.min(120_000_000))).min(budget)
        };
        let check_time = || {
            if Instant::now() >= deadline {
                Err("DFP file stream timed out".to_owned())
            } else {
                Ok(())
            }
        };
        check_time()?;
        let path = self.arm.dfp_files.path(path, !input)?;
        if input {
            let max = Buffers::range(offset, 0, 1)?.start;
            let metadata = fs::metadata(&path).map_err(error)?;
            if !metadata.is_file() {
                return Err("DFP input stream requires a regular file".into());
            }
            let length = if length == -1 {
                i64::try_from(metadata.len()).map_err(error)?
            } else {
                length.min(i64::try_from(metadata.len()).map_err(error)?)
            };
            let range = Buffers::range(offset, length, 1)?;
            let mut data = Vec::with_capacity(range.end - max);
            fs::File::open(path)
                .map_err(error)?
                .take(length as u64)
                .read_to_end(&mut data)
                .map_err(error)?;
            check_time()?;
            let range = Buffers::range(offset, data.len() as i64, 1)?;
            self.buffers.resize(id, range)?.copy_from_slice(&data);
            return Ok(data.len() as i64);
        }
        let size = self.buffers.size(id);
        if size == 0 {
            return Err("DFP stream output requires an initialized buffer".into());
        }
        let offset_index = Buffers::range(offset, 0, 1)?.start;
        let remaining = size.saturating_sub(offset_index) as i64;
        let length = if length == -1 {
            remaining
        } else {
            length.min(remaining)
        };
        if length == 0 {
            return Ok(0);
        }
        let bytes = self.buffers.read(id, Buffers::range(offset, length, 1)?)?;
        let previous = match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => meta.len(),
            Ok(_) => return Err("DFP output stream requires a regular file".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e.to_string()),
        };
        let parent = path.parent().ok_or("DFP output path has no directory")?;
        let mut next = tempfile::NamedTempFile::new_in(parent).map_err(error)?;
        if mode == 0x10 && previous > 0 {
            Buffers::range(i64::try_from(previous).map_err(error)?, length, 1)?;
            let mut previous_file = fs::File::open(&path).map_err(error)?.take(previous);
            std::io::copy(&mut previous_file, &mut next).map_err(error)?;
        }
        next.write_all(bytes).map_err(error)?;
        check_time()?;
        next.persist(path).map_err(error)?;
        Ok(length)
    }

    fn external(
        &mut self,
        python: bool,
        tool: &str,
        args: &str,
        workdir: &str,
        timeout: i64,
    ) -> Result<i64, String> {
        let path = self.arm.dfp_files.path(tool, false)?;
        if !path.is_file() {
            return Err(format!(
                "DFP external tool file is unavailable: {}",
                path.display()
            ));
        }
        if !python
            && cfg!(windows)
            && path
                .extension()
                .is_none_or(|ext| !ext.eq_ignore_ascii_case("exe"))
        {
            return Err("DFP external applications on Windows must be .exe files".into());
        }
        let folder = if workdir.is_empty() {
            self.arm.dfp_files.scratch()?.to_owned()
        } else {
            self.arm.dfp_files.path(workdir, true)?
        };
        let args = shlex::split(args).ok_or("Invalid quoting in DFP external tool arguments")?;
        let args = args
            .iter()
            .map(|arg| self.arm.dfp_files.expand(arg))
            .collect::<Result<Vec<_>, _>>()?;
        let timeout = match timeout {
            0 => Duration::from_secs(120),
            1..=120_000_000 => Duration::from_micros(timeout as u64),
            _ => return Err("DFP external tool timeout must be at most 120 seconds".into()),
        };
        let message = format!(
            "{}\n{}\n{}\n\nApprove only if the tool meets the ProbeX dependency policy. GPL and LGPL are excluded, with the OpenOCD exception.",
            if python {
                "Run this Python script?"
            } else {
                "Run this external application?"
            },
            path.display(),
            if args.is_empty() {
                String::new()
            } else {
                format!("Arguments: {args:?}")
            },
        );
        if self.query(QueryKind::Choices(&[3, 4]), &message)? != 3 {
            return Err("DFP external tool execution declined".into());
        }
        let mut command = if python {
            let mut command = Command::new(if cfg!(windows) { "python" } else { "python3" });
            command.arg(path);
            command
        } else {
            Command::new(path)
        };
        let mut child = command
            .args(args)
            .current_dir(folder)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(error)?;
        let pipe = child.stderr.take().expect("piped stderr");
        let (send, stderr) = mpsc::channel();
        if let Err(e) = std::thread::Builder::new().spawn(move || {
            let _ = send.send(drain_stderr(pipe));
        }) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error(e));
        }
        let started = Instant::now();
        let result = loop {
            if let Err(cancel_err) = self.arm.check_cancel() {
                let _ = child.kill();
                let _ = child.wait();
                break Err(cancel_err);
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    let code = status
                        .code()
                        .map(i64::from)
                        .ok_or_else(|| "DFP external tool terminated without an exit code".into());
                    break match code {
                        Ok(c) if c != 0 => {
                            // A grandchild can keep stderr open after the tool exits.
                            let err_buf = stderr
                                .recv_timeout(Duration::from_millis(100))
                                .unwrap_or_default();
                            let detail = String::from_utf8_lossy(&err_buf);
                            let detail = detail.trim();
                            if !detail.is_empty() {
                                (self.report)(Progress::Message(format!(
                                    "DFP tool stderr: {detail}"
                                )));
                            }
                            Ok(c)
                        }
                        other => other,
                    };
                }
                Ok(None) if started.elapsed() < timeout => thread::sleep(Duration::from_millis(10)),
                outcome => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(outcome
                        .err()
                        .map_or_else(|| "DFP external tool timed out".into(), error));
                }
            }
        };
        let elapsed = started.elapsed();
        self.interaction_time += elapsed;
        self.started += elapsed;
        result
    }

    fn query(&mut self, kind: QueryKind, message: &str) -> Result<i64, String> {
        if self.batch.is_some() {
            return Err("User interaction cannot execute inside a DFP atomic block".into());
        }
        let (answer, response) = mpsc::channel();
        let started = Instant::now();
        let wait = self
            .arm
            .dfp_files
            .inputs
            .query_timeout
            .unwrap_or(Duration::from_secs(120));
        (self.report)(Progress::Query(DfpQuery {
            kind,
            message: message.to_owned(),
            answer,
            deadline: started + wait,
        }));
        // The browser host suspends the reporting call until the user answers.
        // std's blocking channel waits are unavailable on wasm32-unknown-unknown.
        #[cfg(target_arch = "wasm32")]
        let value = response
            .try_recv()
            .map_err(|_| "DFP query ended without a response".to_owned())?;
        #[cfg(not(target_arch = "wasm32"))]
        let value = {
            let deadline = started + wait;
            loop {
                self.arm.check_cancel()?;
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err("DFP query ended without a response".into());
                }
                match response.recv_timeout(remaining.min(Duration::from_millis(50))) {
                    Ok(v) => break v,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err("DFP query ended without a response".into());
                    }
                }
            }
        };
        let elapsed = started.elapsed();
        self.interaction_time += elapsed;
        self.started += elapsed;
        if let QueryKind::Choices(choices) = kind {
            if !choices.contains(&value) {
                return Err("DFP query returned an invalid choice".into());
            }
        }
        Ok(value as i64)
    }

    fn wire_op(&mut self, operation: ArmDapBatchOp) -> Result<i64, String> {
        if let Some(batch) = &mut self.batch {
            let ticket = batch.len();
            batch.push(operation);
            return Ok(ticket as i64);
        }
        let result = self.arm.dfp_batch(&[operation])?;
        Ok(result[0].value as i64)
    }

    fn batch_access(
        &mut self,
        op: i64,
        ap: i64,
        flags: i64,
        address: i64,
        value: i64,
    ) -> Result<i64, String> {
        let access = dfp_access_record(op, ap, flags, address, value)?;
        if let ArmDapBatchOp::Register {
            ap,
            read,
            offset,
            value,
            ignore_fault: false,
        } = access
        {
            let transport = self.arm.link.batch_transport();
            if self.batch.is_some()
                && transport == ArmDapBatchTransport::Swd
                && !self
                    .arm
                    .dfp_capabilities()?
                    .has_completed_register_access(transport)
            {
                // Legacy firmware exposes only posted SWD transfers.
                if let Some(ap) = ap {
                    self.wire_op(ArmDapBatchOp::Transfer {
                        ap: false,
                        read: false,
                        offset: 8,
                        value: (u32::from(ap) << 24) | u32::from(offset & 0xf0),
                    })?;
                }
                let result = self.wire_op(ArmDapBatchOp::Transfer {
                    ap: ap.is_some(),
                    read,
                    offset: offset & 0x0c,
                    value,
                })?;
                if ap.is_some() {
                    let drain = self.wire_op(ArmDapBatchOp::Transfer {
                        ap: false,
                        read: true,
                        offset: 12,
                        value: 0,
                    })?;
                    // A script can also request a raw DP read at the same address.
                    // Only the synthetic completion belongs to this AP operation.
                    self.posted_drains.push(drain as usize);
                    return Ok(drain);
                }
                return Ok(result);
            }
        }
        self.wire_op(access)
    }

    fn access_port(&mut self, port: i64) -> Result<(), String> {
        let port = u32::try_from(port).map_err(error)?;
        if self.batch.is_some() {
            if self
                .batch_port
                .replace(port)
                .is_some_and(|first| first != port)
            {
                return Err("A DFP atomic block cannot change its selected debug port".into());
            }
            Ok(())
        } else {
            self.arm.select_dfp_port(port)
        }
    }

    fn extended_access(
        &mut self,
        op: i64,
        ap: i64,
        architecture: i64,
        flags: i64,
        address: i64,
        value: i64,
    ) -> Result<i64, String> {
        if flags != 0 {
            return Err("Ignoring target faults is unavailable for extended DFP access".into());
        }
        let address = address as u64;
        let base = ap as u64;
        let access = match op {
            2 | 3 if architecture == 6 && address < 4096 => ArmDapBatchOp::AccessPortV2 {
                read: op == 2,
                address: base
                    .checked_add(address)
                    .ok_or("DFP APv2 address overflow")?,
                value: if op == 2 { 0 } else { value as u32 },
            },
            4..=11 => {
                let read = op % 2 == 0;
                let width = 8 << ((op - 4) / 2);
                ArmDapBatchOp::ExtendedMemAp {
                    architecture: u8::try_from(architecture).map_err(error)?,
                    ap: base,
                    width,
                    read,
                    address,
                    value: if read {
                        0
                    } else {
                        (value as u64) & (u64::MAX >> (64 - width))
                    },
                }
            }
            13 | 14 => ArmDapBatchOp::AccessPortV2 {
                read: op == 13,
                address,
                value: if op == 13 { 0 } else { value as u32 },
            },
            _ => return Err("Invalid extended DFP access operation".into()),
        };
        self.wire_op(access)
    }
}

fn dfp_access_record(
    op: i64,
    ap: i64,
    flags: i64,
    address: i64,
    value: i64,
) -> Result<ArmDapBatchOp, String> {
    if !matches!(flags, 0 | 1) {
        return Err(format!("Unsupported DFP error control value {flags:#x}"));
    }
    let ignore_fault = flags == 1;
    let read = op % 2 == 0 && op != 12;
    let value = if read { 0 } else { value as u32 };
    match op {
        0..=3 | 12 => {
            let ap = matches!(op, 2 | 3)
                .then(|| u8::try_from(ap).map_err(error))
                .transpose()?;
            let offset = if op == 12 {
                0
            } else {
                u8::try_from(address).map_err(error)?
            };
            if offset & 3 != 0 || (ap.is_none() && offset > 12) {
                return Err("Invalid DFP register offset".into());
            }
            Ok(ArmDapBatchOp::Register {
                ap,
                read,
                offset,
                value: if op == 12 { address as u32 } else { value },
                ignore_fault,
            })
        }
        4..=9 => {
            let width = 8 << ((op - 4) / 2);
            Ok(ArmDapBatchOp::MemAp {
                ap: u8::try_from(ap).map_err(error)?,
                width,
                read,
                address: u32::try_from(address).map_err(error)?,
                value: value & (u32::MAX >> (32 - width)),
                ignore_fault,
            })
        }
        _ => Err(format!(
            "DFP access operation {op} cannot execute in a firmware batch"
        )),
    }
}

impl Host for ScriptHost<'_, '_> {
    fn dfp_sequence(&mut self, enter: bool) {
        self.buffers.scope(enter);
    }

    fn call_with_text(&mut self, name: &str, args: &[HostArgument]) -> Result<i64, String> {
        use HostArgument::{Integer, Text};
        if self.batch.is_some() {
            return Err(format!("{name} cannot execute inside a DFP atomic block"));
        }
        match (name, args) {
            ("PROBEX_DFP_Query", [Integer(kind), Text(message), Integer(_default)]) => {
                let choices: &[u64] = match kind {
                    0 => &[1],
                    1 => &[3, 4],
                    2 => &[3, 4, 2],
                    3 => &[1, 2],
                    _ => return Err("Unknown DFP choice type".into()),
                };
                self.query(QueryKind::Choices(choices), message)
            }
            ("PROBEX_DFP_QueryValue", [Text(message), Integer(default)]) => {
                self.query(QueryKind::Value(*default as u64), message)
            }
            ("PROBEX_DFP_FilePathExists", [Text(path), Integer(timeout)]) => {
                if (path.starts_with("$S/") || path.starts_with("$S:") || path.starts_with("$S\\"))
                    && self.arm.dfp_files.inputs.support.is_none()
                {
                    return Ok(1);
                }
                let timeout = u64::try_from(*timeout).map_err(error)?;
                let deadline = (Instant::now() + Duration::from_micros(timeout.min(15_000_000)))
                    .min(self.started + self.inputs.time_limit);
                loop {
                    self.arm.check_cancel()?;
                    if self
                        .arm
                        .dfp_files
                        .path(path, false)?
                        .try_exists()
                        .map_err(error)?
                    {
                        return Ok(0);
                    }
                    if Instant::now() >= deadline {
                        return Ok(1);
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
            (
                "PROBEX_DFP_BufferStreamIn" | "PROBEX_DFP_BufferStreamOut",
                [Integer(id), Integer(offset), Integer(length), Text(path), Integer(mode), Integer(timeout)],
            ) => self.stream(
                name == "PROBEX_DFP_BufferStreamIn",
                *id,
                *offset,
                *length,
                path,
                *mode,
                *timeout,
            ),
            (
                "PROBEX_DFP_RunApplication" | "PROBEX_DFP_RunPythonScript",
                [Text(tool), Text(args), Text(workdir), Integer(timeout)],
            ) => self.external(
                name == "PROBEX_DFP_RunPythonScript",
                tool,
                args,
                workdir,
                *timeout,
            ),
            ("PROBEX_DFP_FlashLoadAlgorithm", [Text(path), Integer(start), Integer(size)])
                if self.may_select_algorithm =>
            {
                if self.arm.dfp_algorithm.is_some() {
                    return Err("A DFP Flash setup selected more than one algorithm".into());
                }
                let ram = Range::new(
                    u32::try_from(*start).map_err(error)?,
                    u32::try_from(*size).map_err(error)?,
                )?;
                if let Some(loader) = self.arm.dfp_files.algorithm(path)? {
                    self.arm.dfp_algorithm = Some((loader, ram));
                    return Ok(0);
                }
                let path = self.arm.dfp_files.path(path, false)?;
                if !fs::metadata(&path).map_err(error)?.is_file() {
                    return Err("DFP Flash algorithm must be a regular file".into());
                }
                let file = fs::File::open(path).map_err(error)?;
                let mut bytes = Vec::new();
                file.take(SCRATCH_CAP + 1)
                    .read_to_end(&mut bytes)
                    .map_err(error)?;
                if bytes.len() as u64 > SCRATCH_CAP {
                    return Err("DFP Flash algorithm exceeds 4 MiB".into());
                }
                self.arm.dfp_algorithm = Some((Loader::parse(&bytes)?, ram));
                Ok(0)
            }
            _ => Err(format!(
                "Cortex-M script API: unsupported call or arguments for {name}"
            )),
        }
    }

    fn take_interaction_time(&mut self) -> Duration {
        std::mem::take(&mut self.interaction_time)
    }

    fn execution_time_limit(&self) -> Duration {
        self.inputs.time_limit
    }

    fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
        let local_read = matches!(
            name,
            "PROBEX_DFP_TimeUs"
                | "PROBEX_DFP_Connection"
                | "PROBEX_DFP_HookValue"
                | "PROBEX_DFP_Protocol"
                | "PROBEX_DFP_BatchValue"
                | "PROBEX_GetTime"
        );
        if !local_read {
            self.operations += 1;
        }
        if self.operations > 10_000 || self.started.elapsed() > self.inputs.time_limit {
            return Err("Hardware operation/time budget exhausted".into());
        }
        let word = |v| u32::try_from(v).map_err(|_| "Expected a 32-bit value".to_owned());
        let byte = |v| u8::try_from(v).map_err(|_| "Expected an 8-bit value".to_owned());
        let reg = |v| {
            byte(v).and_then(|reg| {
                if reg % 4 == 0 {
                    Ok(reg)
                } else {
                    Err("Unaligned DP/AP register".into())
                }
            })
        };
        let dp = |v| {
            reg(v).and_then(|reg| {
                if reg <= 12 {
                    Ok(reg)
                } else {
                    Err("DP register must be 0, 4, 8 or 12".into())
                }
            })
        };
        match (name, args) {
            ("PROBEX_DFP_Protocol", [flags]) => {
                let protocol = match self.arm.link {
                    ArmLink::Swd => 2,
                    ArmLink::Jtag { .. } => 1,
                };
                return Ok((flags & !0xffff) | protocol);
            }
            ("PROBEX_DFP_BatchBegin", []) if self.batch.is_none() => {
                self.batch = Some(Vec::new());
                self.batch_port = None;
                self.batch_values.clear();
                self.posted_drains.clear();
                return Ok(0);
            }
            ("PROBEX_DFP_BatchEnd", []) => {
                let ops = self.batch.take().ok_or("No DFP batch is open")?;
                if let Some(dp) = self.batch_port.take() {
                    let selected = self
                        .arm
                        .dfp_ports
                        .active
                        .unwrap_or(self.arm.dfp_ports.default);
                    if selected != dp {
                        let caps = self.arm.dfp_capabilities()?;
                        self.arm
                            .wire
                            .arm_validate_dap_batch(
                                caps,
                                self.arm.link.batch_transport(),
                                self.arm.clock,
                                &ops,
                            )
                            .map_err(error)?;
                    }
                    self.arm.select_dfp_port(dp)?;
                }
                if !ops.is_empty() {
                    self.arm.require_dap()?;
                    self.batch_values = self.arm.exchange_batch(&ops, &self.posted_drains)?;
                }
                return Ok(0);
            }
            ("PROBEX_DFP_BatchValue", [ticket]) if self.batch.is_none() => {
                return self
                    .batch_values
                    .get(*ticket as usize)
                    .map(|item| item.value as i64)
                    .ok_or_else(|| "Invalid DFP batch result index".into());
            }
            ("PROBEX_DFP_SwjSequence", [bits, data]) => {
                return self.wire_op(ArmDapBatchOp::SwjOutput {
                    bits: byte(*bits)?,
                    data: *data as u64,
                });
            }
            ("PROBEX_DFP_JtagSequence", [bits, tms, tdi]) if (0..=1).contains(tms) => {
                return self.wire_op(ArmDapBatchOp::JtagShift {
                    bits: byte(*bits)?,
                    tms: *tms != 0,
                    tdi: *tdi as u64,
                });
            }
            ("PROBEX_DFP_SwdTargetSelect", [targetsel, wake]) if (0..=1).contains(wake) => {
                return self.wire_op(ArmDapBatchOp::SwdTargetSelect {
                    targetsel: word(*targetsel)?,
                    wake_from_dormant: *wake != 0,
                });
            }
            _ => {}
        }
        if let ("PROBEX_DFP_AccessEx", [op, port, ap, arch, flags, addr, val]) = (name, args) {
            if *arch != 5 || !matches!(*op, 2..=9) {
                self.access_port(*port)?;
                return self.extended_access(*op, *ap, *arch, *flags, *addr, *val);
            }
            return self.call("PROBEX_DFP_Access", &[*op, *port, *ap, *flags, *addr, *val]);
        }
        if let ("PROBEX_DFP_Access", [op, port, ap, flags, addr, val]) = (name, args) {
            self.access_port(*port)?;
            if matches!(*op, 4..=11) && (*addr as u64 > u64::from(u32::MAX) || *op >= 10) {
                return self.extended_access(*op, *ap, 5, *flags, *addr, *val);
            }
            if self.arm.dfp_ports.setup
                && matches!(self.arm.link, ArmLink::Swd)
                && (*op, *addr, *flags) == (1, 12, 0)
            {
                let value = self.wire_op(ArmDapBatchOp::SwdTargetSelect {
                    targetsel: word(*val)?,
                    wake_from_dormant: false,
                })?;
                return Ok(if self.batch.is_some() { value } else { 0 });
            }
            if self.batch.is_some() || *flags != 0 {
                return self.batch_access(*op, *ap, *flags, *addr, *val);
            }
        }
        if self.batch.is_some() {
            return Err(format!(
                "Unsupported operation arguments in DFP batch: {name}"
            ));
        }
        let arm = &mut self.arm;
        let value = match (name, args) {
            ("PROBEX_DFP_JtagPort", [port, index, ir]) if arm.dfp_ports.active.is_none() => {
                arm.dfp_ports
                    .jtag
                    .insert(word(*port)?, (byte(*index)?, byte(*ir)?));
                0
            }
            ("PROBEX_DFP_DefaultPort", [port]) if arm.dfp_ports.active.is_none() => {
                arm.dfp_ports.default = word(*port)?;
                0
            }
            ("PROBEX_DFP_DefaultApV2", [base]) if arm.dfp_ports.active.is_none() => {
                if *base & 0xfff != 0 {
                    return Err("DFP APv2 base address must be 4 KiB aligned".into());
                }
                arm.dfp_ports.apv2 = Some(*base as u64);
                0
            }
            ("PROBEX_DFP_BufferSet" | "PROBEX_DFP_BufferGet" | "PROBEX_DFP_BufferSize", _) => {
                return self.buffers.local(name, args);
            }
            (
                "PROBEX_DFP_BufferRead" | "PROBEX_DFP_BufferWrite",
                [port, ap, arch, id, offset, addr, length, mode],
            ) => {
                let reading = name == "PROBEX_DFP_BufferRead";
                let mode = memory_mode(*mode)?;
                let width = mode.width;
                let mut range = Buffers::range(*offset, *length, width)?;
                if !reading {
                    let size = self.buffers.size(*id);
                    if size == 0 {
                        return Err("DFP BufferWrite requires an initialized buffer".into());
                    }
                    range.end = range
                        .end
                        .min(size / width * width)
                        .max(range.start.min(size));
                    if range.start >= range.end {
                        return Ok(0);
                    }
                }
                let bytes = if reading {
                    self.buffers.resize(*id, range)?
                } else {
                    self.buffers.read(*id, range)?
                };
                arm.select_dfp_port(word(*port)?)?;
                arm.dfp_buffer_transfer(
                    (*ap as u64, byte(*arch)?),
                    *addr as u64,
                    mode,
                    reading,
                    bytes,
                    self.started + self.inputs.time_limit,
                )?;
                return Ok(if reading { 0 } else { bytes.len() as i64 });
            }
            (
                "PROBEX_DFP_FlashWriteBuffer",
                [port, ap, arch, addr, offset, length, mode, filler],
            ) => {
                let (source, default_filler) = self
                    .inputs
                    .page
                    .ok_or("DFP FlashWriteBuffer used outside a program page")?;
                let mode = memory_mode(*mode)?;
                if mode.ap_space {
                    return Err("FlashWriteBuffer requires a MEM-AP target address".into());
                }
                let range = Buffers::range(*offset, *length, mode.width)?;
                let pattern = if *filler == -1 {
                    default_filler.to_le_bytes()
                } else {
                    filler.to_le_bytes()
                };
                let pattern = &pattern[..mode.width];
                let mut data: Vec<_> = range
                    .map(|index| {
                        source
                            .get(index)
                            .copied()
                            .unwrap_or(pattern[index % pattern.len()])
                    })
                    .collect();
                arm.select_dfp_port(word(*port)?)?;
                arm.dfp_buffer_transfer(
                    (*ap as u64, byte(*arch)?),
                    *addr as u64,
                    mode,
                    false,
                    &mut data,
                    self.started + self.inputs.time_limit,
                )?;
                return Ok(*length);
            }
            ("PROBEX_DFP_Connection", []) => {
                if arm.debug_connection {
                    1
                } else {
                    2
                }
            }
            ("PROBEX_DFP_TimeUs", []) => return Ok(self.started.elapsed().as_micros() as i64),
            ("PROBEX_DFP_HookValue", [index]) => {
                return self
                    .inputs
                    .values
                    .get(*index as usize)
                    .map(|v| *v as i64)
                    .ok_or("Invalid DFP hook parameter".into());
            }
            ("PROBEX_DFP_DelayUs", [us]) if (0..=3_000_000).contains(us) => {
                let target = Instant::now() + Duration::from_micros(*us as u64);
                loop {
                    let rem = target.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    arm.check_cancel()?;
                    thread::sleep(rem.min(Duration::from_millis(25)));
                }
                0
            }
            ("PROBEX_DFP_Pins", [output, mask, delay]) => {
                arm.drive_swj_pins(byte(*output & 0xff)?, byte(*mask)?, word(*delay)?)?
            }
            ("PROBEX_DFP_Access", [op, _, ap, 0, addr, val]) => match *op {
                0 => arm.transfer(false, true, dp(*addr)?, 0),
                1 => arm.transfer(false, false, dp(*addr)?, *val as u32),
                2 => arm.ap_access(true, byte(*ap)?, reg(*addr)?, 0),
                3 => arm.ap_access(false, byte(*ap)?, reg(*addr)?, *val as u32),
                4..=9 => arm.dfp_memory(*op, byte(*ap)?, word(*addr)?, *val as u32),
                10..=11 => {
                    return Err("ProbeX does not implement native 64-bit MEM-AP transfers".into());
                }
                12 => arm.transfer(false, false, 0, *addr as u32),
                _ => return Err("Unknown DFP access operation".into()),
            }?,
            ("PROBEX_DFP_Access", [_, dp, ..]) => {
                return Err(format!("ProbeX does not select DFP debug port {dp}"));
            }
            ("PROBEX_ARM_SwdConnect", []) if matches!(arm.link, ArmLink::Swd) => arm.connect()?,
            ("PROBEX_ARM_SwdConnect", []) => {
                return Err("PROBEX_ARM_SwdConnect requires the SWD interface".into());
            }
            ("PROBEX_ARM_PowerUp", []) => arm.power_up()?,
            ("PROBEX_ARM_DPRead", [addr]) => arm.transfer(false, true, dp(*addr)?, 0)?,
            ("PROBEX_ARM_DPWrite", [addr, val]) => {
                arm.transfer(false, false, dp(*addr)?, word(*val)?)?
            }
            ("PROBEX_ARM_APRead", [ap, addr]) => arm.ap_access(true, byte(*ap)?, reg(*addr)?, 0)?,
            ("PROBEX_ARM_APWrite", [ap, addr, val]) => {
                arm.ap_access(false, byte(*ap)?, reg(*addr)?, word(*val)?)?
            }
            ("PROBEX_ARM_SelectAP", [ap]) => {
                arm.ap = byte(*ap)?;
                0
            }
            ("PROBEX_ARM_NReset", [op]) => u32::from(arm.reset(match op {
                0 => ArmNresetOp::Query,
                1 => ArmNresetOp::Assert,
                2 => ArmNresetOp::Release,
                _ => return Err("nRESET expects 0=query, 1=assert or 2=release".into()),
            })?),
            ("PROBEX_MEM_ReadU32", [addr]) if addr % 4 == 0 => arm.word(word(*addr)?)?,
            ("PROBEX_MEM_WriteU32", [addr, val]) if addr % 4 == 0 => {
                arm.write(word(*addr)?, &word(*val)?.to_le_bytes())?;
                0
            }
            ("PROBEX_TARGET_Halt", []) => {
                arm.halt()?;
                0
            }
            ("PROBEX_TARGET_IsHalted", []) => u32::from(arm.word(DHCSR)? & (1 << 17) != 0),
            ("PROBEX_SYS_Sleep", [ms]) if (0..=1000).contains(ms) => {
                thread::sleep(Duration::from_millis(*ms as u64));
                0
            }
            ("PROBEX_GetTime", []) => self.started.elapsed().as_millis() as u32,
            ("PROBEX_Abort", [code]) => return Err(format!("Script aborted: {code}")),
            _ => {
                return Err(format!(
                    "Cortex-M script API: unsupported call or arguments for {name}"
                ));
            }
        };
        Ok(i64::from(value))
    }

    fn report(&mut self, message: &str, value: Option<u32>) -> Result<(), String> {
        (self.report)(Progress::Message(match value {
            Some(value) => format!("{message}{value:#x}"),
            None => message.to_owned(),
        }));
        Ok(())
    }
}

#[test]
fn diagnostics_are_bounded_but_drain_the_full_pipe() {
    let mut source = std::io::repeat(0x41).take(1024 * 1024);
    assert_eq!(drain_stderr(&mut source), vec![0x41; 2048]);
    assert_eq!(source.limit(), 0);
}
