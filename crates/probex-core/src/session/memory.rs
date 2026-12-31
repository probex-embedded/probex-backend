// SPDX-License-Identifier: BSD-3-Clause

//! Memory and register access.
//!
//! Memory helpers in this module use the legacy repeatable-RAM policy. Width
//! selection, streaming and byte/RMW helpers are not MMIO-safe. Explicit exact
//! SBA access is implemented separately by `read_memory_exact`/`write_memory_exact`.
//!
//! Split out of `session.rs` by responsibility. The line limit is what forced
//! the question; the answer is that "how a word gets to the target" and "what
//! the session's state is" are different concerns, and the second was being
//! read past the first.
//!
//! A child module of `session`, so it can reach the session's private fields -
//! which is deliberate: these are `Session` operations, not a separate object
//! that happens to hold a transport.

use super::Session;
use crate::errors::{FirmwareStatus, ProberError};
use crate::protocol::TUNNEL_RISCV;

impl Session {
    // Use the same effective flash threshold as breakpoint classification.
    // Check the complete range before issuing any reads, including split reads.
    pub(super) fn check_flash_read(&self, address: u64, length: usize) -> Result<(), ProberError> {
        if length == 0 {
            return Ok(());
        }
        let last = u128::from(address) + length as u128 - 1;
        if last > u128::from(u32::MAX) || self.flash_address(last as u32) {
            self.check_flash_execution()?;
        }
        Ok(())
    }

    /// Read repeatable RAM using the legacy optimized policy.
    /// May widen, stream, retry, or select another backend; not safe for MMIO,
    /// FIFO, or read-clear registers. Use `read_memory_exact` for explicit SBA.
    pub fn read_memory(
        &mut self,
        address: u64,
        access_size: u8,
        length: usize,
    ) -> Result<Vec<u8>, ProberError> {
        self.read_memory_opcode(address, access_size, length, 0x12)
    }

    /// Select a legacy RAM backend, not an access-safety policy. This does not
    /// guarantee no replay or make MMIO reads safe. See `read_memory_exact`.
    pub fn read_memory_via(
        &mut self,
        address: u64,
        access_size: u8,
        length: usize,
        method: probex_proto::MemoryReadMethod,
    ) -> Result<Vec<u8>, ProberError> {
        use probex_proto::MemoryReadMethod;
        let info = self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?;
        let opcode = match method {
            MemoryReadMethod::Sba => 0x27,
            MemoryReadMethod::ProgramBuffer => 0x1e,
            MemoryReadMethod::Abstract => 0x2e,
        };
        if !info.supports_explicit_memory_method(method) {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::UnsupportedOpcode,
                tunnel: TUNNEL_RISCV,
                opcode,
                message: format!("probe firmware does not advertise {method:?} memory access"),
            });
        }
        self.read_memory_opcode(address, access_size, length, opcode)
    }

    // Only different transports and XLENs use their own access methods.
    // A missing capability on an RV32 JTAG probe is a version mismatch.
    fn dm_capture_target(&mut self, required: u128) -> Result<bool, ProberError> {
        let info = self.interface_info().ok_or(ProberError::NotInitialized)?;
        let caps = info.capability_mask();
        // Older Direct DMI firmware has only the individual register commands.
        if matches!(info.transport, 5..=7) && caps & required != required {
            return Ok(false);
        }
        if !matches!(info.transport, 1 | 2 | 5 | 6 | 7) || self.target_xlen()? != 32 {
            return Ok(false);
        }
        if caps & required != required {
            return Err(ProberError::Protocol(
                "RV32 capture requires matching probe firmware for the requested DM operations"
                    .into(),
            ));
        }
        let dm = self.dm_info()?;
        if dm.progbufsize < 3 || dm.datacount == 0 {
            return Err(ProberError::Protocol(
                "RV32 capture requires three ProgBuf words and DATA0".into(),
            ));
        }
        Ok(true)
    }

    /// Read one halted RV32 snapshot. None is reserved for other target types.
    pub fn read_dm_stop(
        &mut self,
        ranges: &[(u32, u32)],
        depth: u8,
    ) -> Result<Option<probex_proto::DmStop>, ProberError> {
        self.read_dm_stop_with_plan(ranges, depth, None)
    }

    pub fn read_dm_stop_with_plan(
        &mut self,
        ranges: &[(u32, u32)],
        depth: u8,
        follow: Option<&probex_proto::DmFollow>,
    ) -> Result<Option<probex_proto::DmStop>, ProberError> {
        Self::validate_stop_plan(ranges, depth)?;
        if !self.dm_capture_target(crate::CAP_DM_STOP | crate::CAP_DM_READV)? {
            return Ok(None);
        }
        let reply = self.stop_exchange(ranges, depth, None, follow)?;
        Self::decode_stop(&reply[2..], ranges, depth, follow).map(Some)
    }

    /// Interface and DM prerequisites, independent of the selected hart.
    pub fn dm_wait_capable(&self) -> bool {
        let required = crate::CAP_DM_WAIT | crate::CAP_DM_STOP | crate::CAP_DM_READV;
        self.dm
            .is_some_and(|dm| dm.progbufsize >= 3 && dm.datacount > 0)
            && self.interface_info().is_some_and(|info| {
                matches!(info.transport, 1 | 2 | 5 | 6 | 7)
                    && info.capability_mask() & required == required
            })
    }

    /// Test eligibility without reading MISA or switching harts on a running target.
    pub fn supports_dm_wait(&self, hart: u32) -> bool {
        self.cached_hart_xlen_bytes(hart) == Some(4) && self.dm_wait_capable()
    }

    /// Poll only an already selected RV32 hart. Do not probe XLEN on a running hart.
    pub fn wait_dm_stop(
        &mut self,
        hart: u32,
        ranges: &[(u32, u32)],
        depth: u8,
        limit: u8,
    ) -> Result<(crate::HartState, probex_proto::DmObservation), ProberError> {
        self.wait_dm_stop_with_plan(hart, ranges, depth, limit, None)
    }

    pub fn wait_dm_stop_with_plan(
        &mut self,
        hart: u32,
        ranges: &[(u32, u32)],
        depth: u8,
        limit: u8,
        follow: Option<&probex_proto::DmFollow>,
    ) -> Result<(crate::HartState, probex_proto::DmObservation), ProberError> {
        Self::validate_stop_plan(ranges, depth)?;
        if !(1..=64).contains(&limit)
            || self.cached_hart_xlen_bytes(hart) != Some(4)
            || !self
                .dm_capture_target(crate::CAP_DM_WAIT | crate::CAP_DM_STOP | crate::CAP_DM_READV)?
        {
            return Err(ProberError::InvalidArgument {
                reason: "DM wait needs a selected RV32 hart and 1..64 polls".into(),
            });
        }
        let reply = self.stop_exchange(ranges, depth, Some(limit), follow)?;
        let bad = || ProberError::Protocol("inconsistent WAIT_STOP_SNAPSHOT observation".into());
        if reply.len() < 13 {
            return Err(bad());
        }
        let state = super::parse_hart_state(&reply)?;
        let flags = [8, 10, 12, 14, 16, 18, 7]
            .iter()
            .enumerate()
            .fold(0u8, |v, (i, shift)| {
                v | (((state.dmstatus >> shift) & 1) as u8) << i
            });
        let polls = reply[11];
        let capture_status = reply[12];
        if state.hart != hart {
            self.forget_hart_selection();
            return Err(bad());
        }
        if state.flags != flags
            || !(1..=limit).contains(&polls)
            || !state.authenticated
            || state.halted == state.running
            || state.nonexistent
            || state.unavailable
            || state.dmstatus & (1 << 24) != 0
        {
            return Err(bad());
        }
        let capture = if state.halted && !state.have_reset {
            if capture_status == 0 {
                Some(Self::decode_stop(&reply[13..], ranges, depth, follow)?)
            } else {
                if reply.len() != 13 || FirmwareStatus::from_u8(capture_status).is_none() {
                    return Err(bad());
                }
                None
            }
        } else {
            if reply.len() != 13 || capture_status != 0 || (!state.have_reset && polls != limit) {
                return Err(bad());
            }
            None
        };
        self.note_hart(hart, &state);
        Ok((
            state,
            probex_proto::DmObservation {
                polls,
                capture_status,
                capture,
            },
        ))
    }

    fn validate_stop_plan(ranges: &[(u32, u32)], depth: u8) -> Result<(), ProberError> {
        if depth > 8
            || ranges.len() > 64
            || ranges.iter().any(|&(a, b)| a >= b || (a | b) & 1 != 0)
            || ranges.windows(2).any(|w| w[0].1 > w[1].0)
        {
            return Err(ProberError::InvalidArgument {
                reason: "invalid stop CFI intervals".into(),
            });
        }
        Ok(())
    }

    fn stop_exchange(
        &mut self,
        ranges: &[(u32, u32)],
        depth: u8,
        polls: Option<u8>,
        follow: Option<&probex_proto::DmFollow>,
    ) -> Result<Vec<u8>, ProberError> {
        let op = if polls.is_some() { 0x3e } else { 0x3c };
        if depth > 0 {
            self.check_flash_execution()?;
        }
        let limit = self.transport.max_payload();
        if 3 + usize::from(polls.is_some()) + 8 * ranges.len() > limit
            || 36 + 11 * usize::from(polls.is_some()) + 8 * usize::from(depth) > limit
        {
            return Err(ProberError::Protocol(
                "stop snapshot exceeds negotiated payload".into(),
            ));
        }
        let mut req = vec![op];
        req.extend(polls);
        req.extend([depth, ranges.len() as u8]);
        for &(start, end) in ranges {
            req.extend_from_slice(&start.to_le_bytes());
            req.extend_from_slice(&end.to_le_bytes());
        }
        if let Some(guard) = follow {
            if guard.pairs.is_empty()
                || guard.pairs.len() > usize::from(depth)
                || !self.dm_capture_target(crate::CAP_DM_WALK)?
            {
                return Err(ProberError::InvalidArgument {
                    reason: "invalid guarded DM walk".into(),
                });
            }
            let (walk, max_reply) = self.encode_walk(&guard.walk)?;
            req.push(guard.pairs.len() as u8);
            for word in guard.regs {
                req.extend_from_slice(&word.to_le_bytes());
            }
            for pair in &guard.pairs {
                req.extend_from_slice(pair);
            }
            req.extend_from_slice(&walk[1..]);
            if req.len() > limit
                || 36 + 11 * usize::from(polls.is_some()) + guard.pairs.len() * 8 + max_reply
                    > limit
            {
                return Err(ProberError::Protocol(
                    "combined DM capture exceeds negotiated payload".into(),
                ));
            }
        }
        let reply = self.transport.exchange(TUNNEL_RISCV, &req)?;
        let bad = || ProberError::Protocol("inconsistent or incomplete STOP_SNAPSHOT".into());
        if reply.len() < 2 || reply[0] != op {
            return Err(bad());
        }
        if reply[1] != 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(reply[1]).unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_RISCV,
                opcode: op,
                message:
                    "STOP_SNAPSHOT failed. Check the hart and scratch restoration before continuing"
                        .into(),
            });
        }
        Ok(reply)
    }

    fn decode_stop(
        reply: &[u8],
        ranges: &[(u32, u32)],
        depth: u8,
        follow: Option<&probex_proto::DmFollow>,
    ) -> Result<probex_proto::DmStop, ProberError> {
        let bad = || ProberError::Protocol("inconsistent or incomplete STOP_SNAPSHOT".into());
        if reply.len() < 34 || reply[1] > depth || reply.len() < 34 + 8 * usize::from(reply[1]) {
            return Err(bad());
        }
        let word = |i| u32::from_le_bytes(reply[i..i + 4].try_into().unwrap());
        let regs = std::array::from_fn(|n| word(2 + n * 4));
        let cause = reply[0];
        if u32::from(cause) != (regs[6] >> 6) & 7 {
            return Err(bad());
        }
        let (mut pc, mut sp, mut fp) = (regs[0], regs[1], regs[3]);
        let mut stack = Vec::new();
        for level in 0..depth {
            if pc == 0
                || pc & 1 != 0
                || fp & 3 != 0
                || fp < sp
                || fp - sp < 8
                || fp - regs[1] > 1 << 20
            {
                break;
            }
            let lookup = if level == 0 { pc } else { pc - 2 };
            if !ranges.iter().any(|&(lo, hi)| (lo..hi).contains(&lookup)) {
                break;
            }
            let i = 34 + stack.len() * 8;
            let pair = reply.get(i..i + 8).ok_or_else(bad)?;
            stack.push((fp - 8, pair.try_into().unwrap()));
            sp = fp;
            fp = word(i);
            pc = word(i + 4);
        }
        if stack.len() != usize::from(reply[1]) {
            return Err(bad());
        }
        let tail = &reply[34 + stack.len() * 8..];
        let walk = match follow {
            Some(guard) if regs == guard.regs && stack.iter().map(|(_, p)| p).eq(&guard.pairs) => {
                Some(Box::new(Self::decode_walk(&guard.walk, tail)?))
            }
            _ if tail.is_empty() => None,
            _ => return Err(bad()),
        };
        Ok(probex_proto::DmStop {
            regs,
            cause,
            stack,
            walk,
        })
    }

    /// Execute all indirect reads under one scratch-register save and restore.
    /// The returned trace is further checked against the DWARF paths by the caller.
    pub fn read_dm_walk(
        &mut self,
        plan: &probex_proto::DmWalk,
    ) -> Result<probex_proto::DmWalkResult, ProberError> {
        const OP: u8 = 0x3d;
        let (req, _) = self.encode_walk(plan)?;
        let bad = || ProberError::Protocol("inconsistent DM_WALK receipt".into());
        if !self.dm_capture_target(crate::CAP_DM_WALK)? {
            return Err(bad());
        }
        let reply = self.transport.exchange(TUNNEL_RISCV, &req)?;
        if reply.len() < 2 || reply[0] != OP {
            return Err(bad());
        }
        if reply[1] != 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(reply[1]).unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_RISCV,
                opcode: OP,
                message: "DM_WALK failed. Verify the hart and scratch state before continuing"
                    .into(),
            });
        }
        Self::decode_walk(plan, &reply[2..])
    }

    fn encode_walk(&self, plan: &probex_proto::DmWalk) -> Result<(Vec<u8>, usize), ProberError> {
        use probex_proto::DmRoot;
        const OP: u8 = 0x3d;
        let invalid = || ProberError::InvalidArgument {
            reason: "invalid DM_WALK plan or payload size".into(),
        };
        if plan.spans.len() > 32
            || plan.ranges.len() > 4
            || !(1..=64).contains(&plan.paths.len())
            || !(1..=1024).contains(&plan.budget)
        {
            return Err(invalid());
        }
        let regs = 4 * plan.mask.count_ones() as usize;
        let mut total = regs;
        let mut req = vec![OP, plan.spans.len() as u8];
        req.extend_from_slice(&plan.mask.to_le_bytes());
        for &(addr, len) in &plan.spans {
            if addr % 4 != 0
                || !(4..=256).contains(&len)
                || len % 4 != 0
                || addr.checked_add(u32::from(len) - 1).is_none()
            {
                return Err(invalid());
            }
            total += usize::from(len);
            if total > regs + 1024 {
                return Err(invalid());
            }
            self.check_flash_read(addr.into(), len.into())?;
            req.extend_from_slice(&addr.to_le_bytes());
            req.push((len / 4) as u8);
        }
        req.extend_from_slice(&plan.budget.to_le_bytes());
        req.push(plan.ranges.len() as u8);
        req.push(plan.paths.len() as u8);
        for &(start, len) in &plan.ranges {
            if !(1..=65536).contains(&len) || start.checked_add(len - 1).is_none() {
                return Err(invalid());
            }
            self.check_flash_read(start.into(), len as usize)?;
            req.extend_from_slice(&start.to_le_bytes());
            req.extend_from_slice(&len.to_le_bytes());
        }
        for path in &plan.paths {
            if !(1..=3).contains(&path.offsets.len()) || !matches!(path.width, 1 | 2 | 4 | 8) {
                return Err(invalid());
            }
            let (offset, literal) = match path.root {
                DmRoot::Literal(p) => (u16::MAX, p),
                DmRoot::Offset(off) => {
                    let pos = usize::from(off);
                    let mut base = regs;
                    let valid = (pos < regs && pos % 4 == 0)
                        || plan.spans.iter().any(|&(_, len)| {
                            let start = base;
                            base += usize::from(len);
                            pos >= start && pos + 4 <= base
                        });
                    if !valid {
                        return Err(invalid());
                    }
                    (off, 0)
                }
            };
            req.extend_from_slice(&offset.to_le_bytes());
            req.push(path.offsets.len() as u8);
            req.push(path.width);
            req.extend_from_slice(&literal.to_le_bytes());
            for i in 0..3 {
                req.extend_from_slice(&path.offsets.get(i).copied().unwrap_or(0).to_le_bytes());
            }
        }
        let budget = usize::from(plan.budget);
        let max_runs = (3 * plan.paths.len()).min(budget / 4);
        let limit = self.transport.max_payload();
        if req.len() > limit || 3 + total + budget + 6 * max_runs > limit {
            return Err(invalid());
        }
        Ok((req, 1 + total + budget + 6 * max_runs))
    }

    fn decode_walk(
        plan: &probex_proto::DmWalk,
        reply: &[u8],
    ) -> Result<probex_proto::DmWalkResult, ProberError> {
        let bad = || ProberError::Protocol("inconsistent DM_WALK receipt".into());
        let regs = 4 * plan.mask.count_ones() as usize;
        let total = regs
            + plan
                .spans
                .iter()
                .map(|(_, n)| usize::from(*n))
                .sum::<usize>();
        let budget = usize::from(plan.budget);
        let max_runs = (3 * plan.paths.len()).min(budget / 4);
        let count = usize::from(*reply.get(total).ok_or_else(bad)?);
        if count > max_runs {
            return Err(bad());
        }
        let mut records = Vec::with_capacity(count);
        let mut cursor = 1 + total;
        let mut used = 0;
        for _ in 0..count {
            let h = reply.get(cursor..cursor + 6).ok_or_else(bad)?;
            let &(start, len) = plan.ranges.get(usize::from(h[0])).ok_or_else(bad)?;
            let addr = u32::from_le_bytes(h[1..5].try_into().unwrap());
            let bytes = usize::from(h[5]) * 4;
            used += bytes;
            if used > budget
                || addr % 4 != 0
                || bytes == 0
                || bytes > 256
                || addr < start
                || u64::from(addr) + bytes as u64 > u64::from(start) + u64::from(len)
            {
                return Err(bad());
            }
            cursor += 6;
            records.push((
                h[0],
                addr,
                reply.get(cursor..cursor + bytes).ok_or_else(bad)?.to_vec(),
            ));
            cursor += bytes;
        }
        if cursor != reply.len() {
            return Err(bad());
        }
        Ok(probex_proto::DmWalkResult {
            registers: reply[..regs]
                .chunks_exact(4)
                .map(|w| u64::from(u32::from_le_bytes(w.try_into().unwrap())))
                .collect(),
            data: reply[regs..total].to_vec(),
            records,
        })
    }

    /// One halted-hart DM transaction. None means that the interface cannot
    /// execute this shape. Once submitted a failed request is never replayed.
    pub fn try_dm_readv(
        &mut self,
        mask: u32,
        spans: &[(u32, u16)],
    ) -> Result<Option<(Vec<u64>, Vec<u8>)>, ProberError> {
        const OP: u8 = 0x3b;
        let length: usize = spans.iter().map(|(_, n)| usize::from(*n)).sum();
        if spans.is_empty()
            || spans.len() > 32
            || length > 1024
            || spans.iter().any(|&(a, n)| {
                a % 4 != 0
                    || n == 0
                    || n > 256
                    || n % 4 != 0
                    || a.checked_add(u32::from(n) - 1).is_none()
            })
        {
            return Err(ProberError::InvalidArgument {
                reason: "invalid DM read vector".into(),
            });
        }
        for &(addr, len) in spans {
            self.check_flash_read(addr.into(), len.into())?;
        }
        if !self.dm_capture_target(crate::CAP_DM_READV)? {
            return Ok(None);
        }
        let reg_bytes = mask.count_ones() as usize * 4;
        let limit = self.transport.max_payload();
        if 6 + 5 * spans.len() > limit || 2 + reg_bytes + length > limit {
            return Err(ProberError::Protocol(
                "DM_READV exceeds negotiated payload".into(),
            ));
        }
        let mut req = vec![OP, spans.len() as u8];
        req.extend_from_slice(&mask.to_le_bytes());
        for &(a, n) in spans {
            req.extend_from_slice(&a.to_le_bytes());
            req.push((n / 4) as u8);
        }
        let reply = self.transport.exchange(TUNNEL_RISCV, &req)?;
        if reply.len() < 2 || reply[0] != OP {
            return Err(ProberError::Protocol(
                "invalid DM read vector response".into(),
            ));
        }
        if reply[1] != 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::from_u8(reply[1]).unwrap_or(FirmwareStatus::InternalFault),
                tunnel: TUNNEL_RISCV,
                opcode: OP,
                message: "DM vector failed. Check halt and scratch restoration before continuing"
                    .into(),
            });
        }
        if reply.len() != 2 + reg_bytes + length {
            return Err(ProberError::Protocol("incorrect DM vector length".into()));
        }
        let regs = reply[2..2 + reg_bytes]
            .chunks_exact(4)
            .map(|w| u64::from(u32::from_le_bytes(w.try_into().unwrap())))
            .collect();
        Ok(Some((regs, reply[2 + reg_bytes..].to_vec())))
    }

    /// Read repeatable RAM words at physical SBA addresses in request order.
    pub fn read_ram_words_sba(&mut self, addresses: &[u32]) -> Result<Vec<u32>, ProberError> {
        const OPCODE: u8 = 0x26;
        const HEADER: usize = 4;
        const ITEM: usize = 9;
        use crate::CAP_MEMORY_BATCH;

        let info = self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?;
        let limit = self.transport.max_payload().saturating_sub(HEADER) / ITEM;
        if addresses.is_empty()
            || addresses.len() > 1024
            || limit == 0
            || addresses.iter().any(|address| address % 4 != 0)
        {
            return Err(ProberError::InvalidArgument {
                reason: "SBA batch requires 1..1024 aligned RAM word addresses".into(),
            });
        }
        if info.capabilities & CAP_MEMORY_BATCH == 0 {
            return Err(ProberError::FirmwareError {
                status: FirmwareStatus::UnsupportedOpcode,
                tunnel: TUNNEL_RISCV,
                opcode: OPCODE,
                message: "probe does not advertise memory batches".into(),
            });
        }
        for &address in addresses {
            self.check_flash_read(u64::from(address), 4)?;
        }
        let mut values = Vec::with_capacity(addresses.len());
        for chunk in addresses.chunks(limit) {
            let count = chunk.len() as u16;
            let mut request = vec![OPCODE, 1]; // Physical SBA only.
            request.extend_from_slice(&count.to_le_bytes());
            for &address in chunk {
                request.push(4);
                request.extend_from_slice(&u64::from(address).to_le_bytes());
            }
            let reply = self.transport.exchange(TUNNEL_RISCV, &request)?;
            if reply.first() != Some(&OPCODE) || reply.len() < 2 {
                return Err(ProberError::Protocol("invalid SBA batch reply".into()));
            }
            if reply[1] != 0 {
                return Err(ProberError::FirmwareError {
                    status: FirmwareStatus::from_u8(reply[1])
                        .unwrap_or(FirmwareStatus::InternalFault),
                    tunnel: TUNNEL_RISCV,
                    opcode: OPCODE,
                    message: "probe could not read the SBA batch".into(),
                });
            }
            if reply.len() != HEADER + chunk.len() * 4 || reply[2..4] != count.to_le_bytes() {
                return Err(ProberError::Protocol("incomplete SBA batch reply".into()));
            }
            values.extend(
                reply[HEADER..]
                    .chunks_exact(4)
                    .map(|word| u32::from_le_bytes(word.try_into().unwrap())),
            );
        }
        Ok(values)
    }

    fn read_memory_opcode(
        &mut self,
        address: u64,
        access_size: u8,
        length: usize,
        opcode: u8,
    ) -> Result<Vec<u8>, ProberError> {
        // An interrupted ROM command may leave NOR busy. UI code/Memory
        // polling must not wedge the system bus while recovery is pending.
        // The runtime's own transfers use its RAM loan, below the Flash map.
        self.check_flash_read(address, length)?;
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }

        if ![1, 2, 4, 8].contains(&access_size) {
            return Err(ProberError::InvalidAccessSize(access_size));
        }

        // Check alignment
        let alignment = access_size as usize;
        if address as usize % alignment != 0 {
            return Err(ProberError::UnalignedAccess {
                address,
                size: length,
                alignment,
            });
        }

        // Calculate count (number of elements, not bytes)
        if length % alignment != 0 {
            return Err(ProberError::InvalidAccessSize(access_size));
        }
        if matches!(opcode, 0x12 | 0x1e) && self.rvswd_memory_queue_needed(access_size, length) {
            return self.exchange_queued_memory(opcode, address, access_size, length, None);
        }
        if matches!(opcode, 0x27 | 0x1e) {
            if let Some(data) =
                self.try_read_sba_dma(address, access_size, length, opcode == 0x1e)?
            {
                return Ok(data);
            }
        }
        const JTAG: u8 = 1;
        if (opcode == 0x27
            && access_size == 4
            && length > self.max_transfer_bytes(access_size)
            && self
                .interface_info
                .as_ref()
                .is_some_and(|info| info.transport == JTAG))
            || (opcode == 0x27 && self.arm_memap_sba_queue_needed(access_size, length))
        {
            // Keep each request on explicit SBA. The next repeatable RAM
            // chunk can be queued while USB returns the previous reply.
            return self.exchange_queued_memory(opcode, address, access_size, length, None);
        }
        if opcode == 0x12
            && length > self.max_transfer_bytes(access_size)
            && length <= u32::MAX as usize
            && self
                .interface_info
                .as_ref()
                .is_some_and(|info| info.capabilities & crate::CAP_MEMORY_READ_STREAM != 0)
        {
            return self.read_memory_streamed(
                address,
                access_size,
                length,
                self.max_transfer_bytes(access_size),
            );
        }
        if opcode == 0x12 && self.arm_memap_sba_queue_needed(access_size, length) {
            return self.exchange_queued_memory(opcode, address, access_size, length, None);
        }
        /*
         * One request cannot carry an arbitrary length: the firmware refuses a
         * transfer larger than the payload the link negotiated at HELLO, and it
         * refuses it as INVALID_ARGUMENT rather than truncating. Splitting is
         * this layer's job - a caller asking for a 20 KiB window should not have
         * to know the USB chunk size.
         */
        let mut out = Vec::with_capacity(length);
        let mut remaining = length;
        let mut cursor = address;

        while remaining > 0 {
            let this = remaining.min(self.max_transfer_bytes(access_size));
            let count = this / alignment;

            // Firmware payload format:
            // [opcode, width, count_lo, count_hi, addr[0..7]]
            let mut payload = vec![opcode];
            payload.push(access_size);
            payload.extend_from_slice(&(count as u16).to_le_bytes());
            payload.extend_from_slice(&cursor.to_le_bytes());

            // **A timeout here is usually the system bus, not the link.** The
            // probe reports the timeout; the debug module reports the bus, and
            // only the second says what to do about it.
            let response = match self.transport.exchange(TUNNEL_RISCV, &payload) {
                Ok(response) => response,
                Err(error) => return Err(self.explain_memory_timeout(error)),
            };

            // **The status, before the length.** A refused read comes back as a
            // bare `[opcode, status]`, so the length check below does catch it -
            // and reports "expected 4098, got 2", which sends the reader to look
            // at the transport for a fault the target already named. The
            // firmware writes `PROBER_STATUS_OK` into `payload[1]` on success
            // (`handle_memory`), so the byte is there to be read.
            if let Some(status) = response.get(1).copied().filter(|status| *status != 0) {
                let status =
                    FirmwareStatus::from_u8(status).unwrap_or(FirmwareStatus::InternalFault);
                let mut message =
                    format!("a read of {this} bytes at {cursor:#x} was refused by the target");
                // **Ask the debug module why, while it can still be asked.**
                // A refused memory read is usually the system bus being stuck,
                // and the DM will say so in `sbcs` - where the bare status sends
                // the reader to look at the transport instead. On a bench where
                // every operation can report the same status, that is the
                // difference between a diagnosable fault and a target that looks
                // dead.
                if status == FirmwareStatus::Timeout {
                    if let Some(note) = self.system_bus_note() {
                        message.push_str(&format!("; {note}"));
                    }
                }
                return Err(ProberError::FirmwareError {
                    status,
                    tunnel: TUNNEL_RISCV,
                    opcode,
                    message,
                });
            }

            // Response format: [opcode, status, data...]
            if response.len() < 2 + this {
                return Err(ProberError::ResponseLength {
                    expected: 2 + this,
                    actual: response.len(),
                });
            }
            out.extend_from_slice(&response[2..2 + this]);

            remaining -= this;
            cursor += this as u64;
        }

        Ok(out)
    }

    /// Read a byte range at the widest access width its alignment allows.
    ///
    /// The mirror of what `session::rtt` needs for a ring buffer, and here for
    /// the same reason: `read_memory` requires **both** the address and the
    /// length to divide by the access size, so a caller with an arbitrary range
    /// has to split it itself or fall back to byte access. Measured on this
    /// fixture at 30 MHz, one 4096-byte read costs 9735 us at width 1 and
    /// 2589 us at width 4 - reading a range byte-wise gives up three quarters
    /// of the link for nothing.
    ///
    /// The head and tail that cannot be aligned go byte-wise; everything
    /// between them does not.
    pub fn read_aligned(&mut self, address: u64, len: usize) -> Result<Vec<u8>, ProberError> {
        const WIDEST: u64 = 4;

        self.check_flash_read(address, len)?;

        let mut out = Vec::with_capacity(len);
        let mut cursor = address;
        let mut remaining = len;

        let head = ((WIDEST - cursor % WIDEST) % WIDEST).min(remaining as u64) as usize;
        if head > 0 {
            out.extend_from_slice(&self.read_memory(cursor, 1, head)?);
            cursor += head as u64;
            remaining -= head;
        }

        let whole = remaining / WIDEST as usize * WIDEST as usize;
        if whole > 0 {
            out.extend_from_slice(&self.read_memory(cursor, WIDEST as u8, whole)?);
            cursor += whole as u64;
            remaining -= whole;
        }

        if remaining > 0 {
            out.extend_from_slice(&self.read_memory(cursor, 1, remaining)?);
        }

        Ok(out)
    }

    /// Read a repeatable RAM byte range through an explicitly selected backend.
    pub fn read_aligned_via(
        &mut self,
        address: u64,
        length: usize,
        method: probex_proto::MemoryReadMethod,
    ) -> Result<Vec<u8>, ProberError> {
        let spans = Self::aligned_ram_spans(address, length, method)?;
        self.check_flash_read(address, length)?;
        let mut data = Vec::with_capacity(length);
        for (offset, length, width) in spans {
            if length != 0 {
                data.extend(self.read_memory_via(
                    address + offset as u64,
                    width,
                    length,
                    method,
                )?);
            }
        }
        Ok(data)
    }

    /// Write a repeatable RAM byte range through an explicitly selected backend.
    pub fn write_bytes_via(
        &mut self,
        address: u64,
        data: &[u8],
        method: probex_proto::MemoryReadMethod,
    ) -> Result<(), ProberError> {
        let spans = Self::aligned_ram_spans(address, data.len(), method)?;
        self.check_code_write(address, data.len())?;
        for (offset, length, width) in spans {
            if length != 0 {
                self.write_memory_via(
                    address + offset as u64,
                    width,
                    &data[offset..offset + length],
                    method,
                )?;
            }
        }
        Ok(())
    }

    fn aligned_ram_spans(
        address: u64,
        length: usize,
        method: probex_proto::MemoryReadMethod,
    ) -> Result<[(usize, usize, u8); 3], ProberError> {
        if length != 0 && address.checked_add((length - 1) as u64).is_none() {
            return Err(ProberError::InvalidArgument {
                reason: "RAM byte range overflows the address space".into(),
            });
        }
        let head = (((4 - address % 4) % 4) as usize).min(length);
        let available = length - head;
        // Keep long ProgBuf requests in complete DATA4 groups.
        let unit = if method == probex_proto::MemoryReadMethod::ProgramBuffer && available >= 16 {
            16
        } else {
            4
        };
        let body = available / unit * unit;
        Ok([
            (0, head, 1),
            (head, body, 4),
            (head + body, available - body, 1),
        ])
    }

    /// The largest byte count one memory request can carry.
    ///
    /// The request header is opcode, width, a 16-bit count and an 8-byte
    /// address; the response header is opcode and status. Everything left of
    /// the negotiated payload is data, rounded down to a whole 8-byte unit so
    /// every supported access width divides it evenly.
    fn max_transfer_bytes(&self, access_size: u8) -> usize {
        let usable = self.transport.max_payload().saturating_sub(16);
        let unit = usize::from(access_size.max(1));
        // SDI repeats multiple wire frames per element. At 2 MHz a
        // 512-word progbuf read outlasts the USB deadline. Bound the
        // number of elements, including byte transfers, before issuing it.
        let elements = match self.configured_transport {
            Some((5, hz)) => (hz / 16_000).max(1) as usize,
            _ => usize::MAX,
        };
        (usable / unit).min(elements) * unit
    }

    /// White-box wrapper around `rvswd_memory_queue_needed` for ignored HIL diagnostics.
    #[cfg(feature = "hil-diagnostics")]
    pub fn rvswd_memory_queue_needed_for_hil(&self, width: u8, length: usize) -> bool {
        self.rvswd_memory_queue_needed(width, length)
    }

    fn rvswd_memory_queue_needed(&self, width: u8, length: usize) -> bool {
        const WCH_RVSWD: u8 = 6;
        self.interface_info
            .as_ref()
            .is_some_and(|info| info.transport == WCH_RVSWD)
            && length > self.max_transfer_bytes(width)
    }

    fn arm_memap_sba_queue_needed(&self, width: u8, length: usize) -> bool {
        const ARM_MEMAP_DMI: u8 = 7;
        width == 4
            && length > self.max_transfer_bytes(width)
            && self.interface_info.as_ref().is_some_and(|info| {
                info.transport == ARM_MEMAP_DMI
                    && info.capabilities & crate::protocol::CAP_MEMORY_SBA_ONLY != 0
            })
    }

    fn exchange_queued_memory(
        &mut self,
        opcode: u8,
        address: u64,
        width: u8,
        length: usize,
        write_data: Option<&[u8]>,
    ) -> Result<Vec<u8>, ProberError> {
        let limit = self.max_transfer_bytes(width);
        if limit == 0 || address.checked_add((length - 1) as u64).is_none() {
            return Err(ProberError::InvalidArgument {
                reason: "queued memory request has no usable payload or overflows the address"
                    .into(),
            });
        }
        let mut requests = (0..length).step_by(limit).map(|offset| {
            let size = limit.min(length - offset);
            let count = (size / usize::from(width)) as u16;
            let mut payload = vec![opcode, width];
            payload.extend_from_slice(&count.to_le_bytes());
            payload.extend_from_slice(&(address + offset as u64).to_le_bytes());
            if let Some(data) = write_data {
                payload.extend_from_slice(&data[offset..offset + size]);
            }
            let expected = if write_data.is_some() { 2 } else { size + 2 };
            (payload, expected)
        });
        let mut data = Vec::with_capacity(if write_data.is_some() { 0 } else { length });
        self.transport
            .exchange_queued(TUNNEL_RISCV, &mut requests, &mut |reply| {
                data.extend_from_slice(&reply[2..]);
            })
            .map_err(|error| self.explain_memory_timeout(error))?;
        Ok(data)
    }

    /// Write memory
    /// Legacy repeatable-RAM writes, not exact MMIO transactions.
    /// Use `write_memory_exact` to prohibit widening, read-before-write and replay.
    pub fn write_memory(
        &mut self,
        address: u64,
        access_size: u8,
        data: &[u8],
    ) -> Result<(), ProberError> {
        self.write_memory_impl(address, access_size, data, true)
    }

    fn write_memory_impl(
        &mut self,
        address: u64,
        access_size: u8,
        data: &[u8],
        protect_points: bool,
    ) -> Result<(), ProberError> {
        self.write_memory_opcode(address, access_size, data, protect_points, 0x13)
    }

    /// Backend selection retains the legacy repeatable-RAM assumption.
    pub fn write_memory_via(
        &mut self,
        address: u64,
        access_size: u8,
        data: &[u8],
        method: probex_proto::MemoryReadMethod,
    ) -> Result<(), ProberError> {
        use probex_proto::MemoryReadMethod;
        let info = self
            .interface_info
            .as_ref()
            .ok_or(ProberError::NotInitialized)?;
        let opcode = match method {
            MemoryReadMethod::Sba => 0x28,
            MemoryReadMethod::ProgramBuffer => 0x1f,
            MemoryReadMethod::Abstract => 0x2f,
        };
        if !info.supports_explicit_memory_method(method) {
            return Err(ProberError::Protocol(format!(
                "probe firmware does not advertise {method:?} memory access"
            )));
        }
        self.write_memory_opcode(address, access_size, data, true, opcode)
    }

    fn write_memory_opcode(
        &mut self,
        address: u64,
        access_size: u8,
        data: &[u8],
        protect_points: bool,
        opcode: u8,
    ) -> Result<(), ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }

        if ![1, 2, 4, 8].contains(&access_size) {
            return Err(ProberError::InvalidAccessSize(access_size));
        }

        // Check alignment
        let alignment = access_size as usize;
        if address as usize % alignment != 0 {
            return Err(ProberError::UnalignedAccess {
                address,
                size: data.len(),
                alignment,
            });
        }

        // Calculate count (number of elements, not bytes)
        if data.len() % alignment != 0 {
            return Err(ProberError::InvalidAccessSize(access_size));
        }
        if protect_points {
            self.check_code_write(address, data.len())?;
        }
        if matches!(opcode, 0x13 | 0x1f) && self.rvswd_memory_queue_needed(access_size, data.len())
        {
            self.exchange_queued_memory(opcode, address, access_size, data.len(), Some(data))?;
            return Ok(());
        }
        if matches!(opcode, 0x28 | 0x1f)
            && self.try_write_sba_dma(address, access_size, data, opcode == 0x1f)?
        {
            return Ok(());
        }
        const JTAG: u8 = 1;
        let sba_write_window = opcode == 0x28
            && access_size == 4
            && self.configured_transport == Some((JTAG, 50_000_000))
            && self.interface_info.as_ref().is_some_and(|info| {
                info.capability_mask() & crate::protocol::CAP_WIDE_WRITE_WINDOW != 0
            });
        // The negotiated SBA window returns the confirmed prefix and drains
        // remaining USB OUT packets after an error without writing them.
        if (opcode == 0x13 || sba_write_window)
            && data.len() > self.max_transfer_bytes(access_size)
            && self.try_write_memory_streamed(address, access_size, data)?
        {
            return Ok(());
        }
        // Legacy SBA writes target repeatable RAM. A second packet may
        // already be in flight when the first packet reports an error.
        if (opcode == 0x28
            && access_size == 4
            && matches!(
                self.configured_transport,
                Some((JTAG, 4_000_000..=30_000_000 | 60_000_000 | 75_000_000))
            )
            && data.len() > self.max_transfer_bytes(access_size))
            || (matches!(opcode, 0x13 | 0x28)
                && self.arm_memap_sba_queue_needed(access_size, data.len()))
        {
            self.exchange_queued_memory(opcode, address, access_size, data.len(), Some(data))?;
            return Ok(());
        }
        // Same splitting rule as `read_memory`: the firmware refuses an
        // oversized transfer rather than truncating it.
        let mut remaining = data;
        let mut cursor = address;

        while !remaining.is_empty() {
            let this = remaining.len().min(self.max_transfer_bytes(access_size));
            let chunk = &remaining[..this];
            let count = chunk.len() / alignment;

            // Firmware payload format:
            // [opcode, width, count_lo, count_hi, addr[0..7], data...]
            let mut payload = vec![opcode];
            payload.push(access_size);
            payload.extend_from_slice(&(count as u16).to_le_bytes());
            payload.extend_from_slice(&cursor.to_le_bytes());
            payload.extend_from_slice(chunk);

            // **The reply used to be discarded, so a refused write reported
            // success.** The firmware answers every memory operation with
            // `[opcode, status]` - `handle_memory` ends a write with
            // `reply_status(reply, opcode, status)` - and this threw both bytes
            // away. There is nothing to inspect afterwards: a write that did
            // not happen leaves memory holding whatever was there, which reads
            // back as plausible data. `read_registers_batch`, a few hundred
            // lines below in this file, already refuses to make that trade
            // ("a failed register is an error, not a zero"); a write needs it
            // more, because the failure is invisible rather than wrong.
            let response = self.transport.exchange(TUNNEL_RISCV, &payload)?;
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
                    tunnel: TUNNEL_RISCV,
                    opcode,
                    message: format!(
                        "a write of {this} bytes at {cursor:#x} was refused by the target"
                    ),
                });
            }

            remaining = &remaining[this..];
            cursor += this as u64;
        }
        Ok(())
    }

    /// Read a byte range at the widest access width its alignment allows.
    ///
    /// The mirror of [`Self::write_bytes`], and it exists for the same reason: a
    /// caller names a start and a length, not an access size. [`Self::read_memory`]
    /// requires **both** the address and the length to divide by the access
    /// size, and the ordinary case in a RISC-V debugger is a 4-byte instruction
    /// at a 2-byte-aligned address — the C extension puts functions there. That
    /// read came back `UnalignedAccess`, which is how a software breakpoint on
    /// `main` was refused.
    ///
    /// The ends that cannot be aligned go byte-wise and everything between them
    /// does not, exactly as [`Self::write_bytes`] does it.
    pub fn read_bytes(&mut self, address: u64, length: usize) -> Result<Vec<u8>, ProberError> {
        const WIDEST: u64 = 4;

        self.check_flash_read(address, length)?;

        let mut out = Vec::with_capacity(length);
        let mut cursor = address;
        let mut remaining = length;

        let head = ((WIDEST - cursor % WIDEST) % WIDEST).min(remaining as u64) as usize;
        if head > 0 {
            out.extend_from_slice(&self.read_memory(cursor, 1, head)?);
            cursor += head as u64;
            remaining -= head;
        }

        let whole = remaining / WIDEST as usize * WIDEST as usize;
        if whole > 0 {
            out.extend_from_slice(&self.read_memory(cursor, WIDEST as u8, whole)?);
            cursor += whole as u64;
            remaining -= whole;
        }

        if remaining > 0 {
            out.extend_from_slice(&self.read_memory(cursor, 1, remaining)?);
        }

        Ok(out)
    }

    /// Write a byte range at the widest access width its alignment allows.
    ///
    /// **A write from outside this crate has an arbitrary length**, and that is
    /// the whole reason this exists. [`Self::write_memory`] requires both the
    /// address and the length to divide by the access size, so a caller that
    /// picks one size for the entire request refuses most lengths - and the
    /// message it refuses with names the size the *caller* chose, not the length
    /// the *user* asked for.
    ///
    /// Measured on the bench: the daemon's memory-write handler passed `4`
    /// unconditionally, so a 92-byte write succeeded and a 94-byte write came
    /// back `E01: invalid access size 4`. The G18 fixture is 186 bytes and the
    /// gate could not load it; the fixture before it happened to be 188, which
    /// is why nobody had seen this. **A length that is not a multiple of four is
    /// not an error a user can act on** - it is the ordinary case.
    ///
    /// So the ends that cannot be aligned go byte-wise and everything between
    /// them does not. Four rather than eight because four is the width the rest
    /// of this crate writes targets with (`breakpoints.rs`, `flash.rs`, the
    /// flashloader's `XLEN_BYTES`) and therefore the one that has been
    /// exercised; a wider default would be a change to the firmware path made
    /// here for no reason.
    ///
    /// **Byte-wise ends, not a byte-wise whole.** A caller could sidestep all of
    /// this with `write_memory(address, 1, data)`, and that is what the read
    /// path does. For a write it would multiply the probe frames by four, and
    /// `GDBSERVER-DESIGN.md` G3 is a gate about exactly that kind of quiet cost.
    pub fn write_bytes(&mut self, address: u64, data: &[u8]) -> Result<(), ProberError> {
        // Check the whole range before any chunk is written.
        self.check_code_write(address, data.len())?;
        self.write_patch_bytes(address, data)
    }

    /// Owned breakpoint patch/restore only; public writes must check overlap.
    pub(super) fn write_breakpoint_bytes(
        &mut self,
        address: u64,
        data: &[u8],
    ) -> Result<(), ProberError> {
        // Instruction patches use the CPU's address and cache view. SBA may
        // require a different system-bus alias for local instruction memory.
        let required = crate::protocol::CAP_MEMORY_METHOD | crate::CAP_PROGBUF_MEMORY;
        if self
            .interface_info
            .as_ref()
            .is_some_and(|i| i.capabilities & required == required)
        {
            self.write_memory_opcode(address, 1, data, false, 0x1f)
        } else {
            self.write_patch_bytes(address, data)
        }
    }

    pub(super) fn write_patch_bytes(
        &mut self,
        address: u64,
        data: &[u8],
    ) -> Result<(), ProberError> {
        const WIDEST: u64 = 4;

        let mut cursor = address;
        let mut remaining: &[u8] = data;

        // The bytes before the first aligned address, at most `WIDEST - 1`.
        let head = ((WIDEST - cursor % WIDEST) % WIDEST).min(remaining.len() as u64) as usize;
        if head > 0 {
            self.write_memory_impl(cursor, 1, &remaining[..head], false)?;
            cursor += head as u64;
            remaining = &remaining[head..];
        }

        let whole = remaining.len() / WIDEST as usize * WIDEST as usize;
        if whole > 0 {
            self.write_memory_impl(cursor, WIDEST as u8, &remaining[..whole], false)?;
            cursor += whole as u64;
            remaining = &remaining[whole..];
        }

        if !remaining.is_empty() {
            self.write_memory_impl(cursor, 1, remaining, false)?;
        }

        Ok(())
    }

    /// Read register
    pub fn read_register(&mut self, regno: u16, width: u8) -> Result<u64, ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }
        if width != 4 && width != 8 {
            return Err(ProberError::InvalidRegisterWidth(width));
        }

        /*
         * `[opcode, width, regno:u16]`, which is the order the firmware reads
         * (`tunnel_riscv_debug.c`, `handle_read_register`).
         *
         * This used to send the register number first and the width last. The
         * firmware took the register's low byte as the width and the width as
         * the register's high byte, and refused the result - for *every*
         * register, including plain `a0`. That reads exactly like a firmware
         * that does not implement the opcode, which is how it was recorded.
         */
        let mut payload = vec![0x10];
        payload.push(width);
        payload.extend_from_slice(&regno.to_le_bytes());

        let response = self.transport.exchange(TUNNEL_RISCV, &payload)?;

        if response.len() < 2 + width as usize {
            return Err(ProberError::ResponseLength {
                expected: 2 + width as usize,
                actual: response.len(),
            });
        }

        let value = if width == 4 {
            u32::from_le_bytes([response[2], response[3], response[4], response[5]]) as u64
        } else {
            u64::from_le_bytes([
                response[2],
                response[3],
                response[4],
                response[5],
                response[6],
                response[7],
                response[8],
                response[9],
            ])
        };

        Ok(value)
    }

    /// Write register
    pub fn write_register(&mut self, regno: u16, width: u8, value: u64) -> Result<(), ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }

        if width != 4 && width != 8 {
            return Err(ProberError::InvalidRegisterWidth(width));
        }

        // `[opcode, width, regno:u16, value]`, the order `handle_write_register`
        // reads. Sending the register first put the width in the low byte of
        // the firmware's register number and the register's low byte in its
        // width, so this never wrote anything where it was asked to either.
        let mut payload = vec![0x11];
        payload.push(width);
        payload.extend_from_slice(&regno.to_le_bytes());

        if width == 4 {
            payload.extend_from_slice(&(value as u32).to_le_bytes());
        } else {
            payload.extend_from_slice(&value.to_le_bytes());
        }

        self.transport.exchange(TUNNEL_RISCV, &payload)?;
        Ok(())
    }

    /// Read multiple registers (batched, uses firmware 0x1C)
    /// Read several registers in one firmware operation.
    ///
    /// ## The framing was wrong, and nothing had ever exercised it
    ///
    /// CONTRACTS.md §2 makes this a hard rule - "寄存器读写不许退化成 33 次单发 ——
    /// 必须能走固件的 `READ/WRITE_REGISTERS_BATCH`(`0x1C` / `0x1D`)" - and this
    /// function had **never worked**. It sent the count as a `u32` where the
    /// firmware reads a `u16`, and each entry as a bare `u32` register number
    /// where the firmware expects `(width, regno: u16)`. The firmware answered
    /// `LENGTH_MISMATCH` every time, which is also why the single-register
    /// opcode being refused (`INVALID_ARGUMENT`, measured on hardware) mattered:
    /// both register paths were dead, and neither showed up until something
    /// tried to use one.
    ///
    /// ## Width is 4, and that is a limitation worth naming
    ///
    /// The firmware's batch entries carry a width, and the donor uses 4 or 8.
    /// This crate's API returns `u32`, so it asks for 4. On an RV64 target that
    /// would truncate every register, which is why `read_registers_batch` is not
    /// how this crate reads `misa` on a target it has not yet sized - see below.
    pub fn read_registers_batch(&mut self, regnos: &[u32]) -> Result<Vec<u32>, ProberError> {
        let sized: Vec<_> = regnos
            .iter()
            .map(|&r| u16::try_from(r).map(|r| (r, 4)))
            .collect::<Result<_, _>>()
            .map_err(|_| ProberError::Protocol("Register number exceeds 16 bits".into()))?;
        self.read_registers_batch_sized(&sized)
            .map(|values| values.into_iter().map(|v| v as u32).collect())
    }

    pub fn read_registers_batch_sized(
        &mut self,
        regnos: &[(u16, u8)],
    ) -> Result<Vec<u64>, ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }

        if regnos.is_empty() {
            return Err(ProberError::InvalidState {
                reason: "Register list cannot be empty".to_string(),
            });
        }

        if regnos.len() > u16::MAX as usize || regnos.iter().any(|(_, w)| !matches!(w, 4 | 8)) {
            return Err(ProberError::InvalidState {
                reason: "Invalid register count or width".into(),
            });
        }

        // [0x1C, count:u16, (width, regno:u16) × count]
        let mut payload = vec![0x1C];
        payload.extend_from_slice(&(regnos.len() as u16).to_le_bytes());
        for &(regno, width) in regnos {
            payload.push(width);
            payload.extend_from_slice(&regno.to_le_bytes());
        }

        let response = self.transport.exchange(TUNNEL_RISCV, &payload)?;

        // [opcode, status, count:u16, (status, width, value[width]) × count]
        // The request fixes every width, hence the only valid response length.
        let expected = 4 + regnos
            .iter()
            .map(|(_, width)| 2 + usize::from(*width))
            .sum::<usize>();
        if response.len() != expected {
            return Err(ProberError::ResponseLength {
                expected,
                actual: response.len(),
            });
        }
        if response[0] != 0x1c {
            return Err(ProberError::Protocol(format!(
                "invalid READ_REGISTERS_BATCH response header {:02x?}",
                &response[..2]
            )));
        }

        let returned = u16::from_le_bytes([response[2], response[3]]) as usize;
        if returned != regnos.len() {
            return Err(ProberError::Protocol(format!(
                "READ_REGISTERS_BATCH answered for {returned} registers when {} were asked for",
                regnos.len()
            )));
        }

        let mut values = Vec::with_capacity(regnos.len());
        let mut failure = None;
        let mut offset = 4;
        for (index, &(regno, expected_width)) in regnos.iter().enumerate() {
            if offset + 2 + expected_width as usize > response.len() {
                return Err(ProberError::Protocol(format!(
                    "READ_REGISTERS_BATCH reply is truncated at register {index}"
                )));
            }

            let status = response[offset];
            let width = response[offset + 1];
            if width != expected_width {
                return Err(ProberError::Protocol(format!(
                    "register {regno:#06x} came back {width} bytes wide, not {expected_width}"
                )));
            }

            if status != 0 {
                // **A failed register is an error, not a zero.** Returning 0 for
                // a register the firmware could not read is the same class of
                // claim as a stub returning `Ok`: the caller cannot tell it from
                // a register that really is zero.
                let status = FirmwareStatus::from_u8(status).ok_or_else(|| {
                    ProberError::Protocol(format!(
                        "unknown READ_REGISTERS_BATCH status {status:#04x} at register {index}"
                    ))
                })?;
                failure.get_or_insert((regno, status));
            }

            let start = offset + 2;
            let mut bytes = [0u8; 8];
            bytes[..expected_width as usize]
                .copy_from_slice(&response[start..start + expected_width as usize]);
            values.push(u64::from_le_bytes(bytes));
            offset = start + expected_width as usize;
        }

        if response[1] != failure.map_or(0, |(_, status)| status as u8) {
            return Err(ProberError::Protocol(
                "register read batch status does not match receipt".into(),
            ));
        }
        if let Some((regno, status)) = failure {
            return Err(ProberError::FirmwareError {
                status,
                tunnel: TUNNEL_RISCV,
                opcode: 0x1c,
                message: format!("register {regno:#06x} could not be read"),
            });
        }
        Ok(values)
    }

    /// Write several registers in one firmware operation.
    ///
    /// `[0x1D, count:u16, (width, regno:u16, value[width]) × count]`, for the
    /// same reason the read side is framed this way - see above.
    pub fn write_registers_batch(&mut self, writes: &[(u32, u32)]) -> Result<(), ProberError> {
        let sized = writes
            .iter()
            .map(|&(regno, value)| {
                u16::try_from(regno)
                    .map(|regno| (regno, 4, u64::from(value)))
                    .map_err(|_| ProberError::Protocol("register number exceeds 16 bits".into()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.write_registers_batch_sized(&sized)
    }

    /// The firmware attempts every item, even after an item fails. A failure
    /// returns all item statuses in request order; even a non-OK item may have
    /// taken effect. A lost or invalid reply leaves every outcome unknown. Neither outcome is safe to replay blindly.
    pub fn write_registers_batch_sized(
        &mut self,
        writes: &[(u16, u8, u64)],
    ) -> Result<(), ProberError> {
        if self.interface_info.is_none() {
            return Err(ProberError::NotInitialized);
        }

        if writes.is_empty() {
            return Err(ProberError::InvalidState {
                reason: "Register write list cannot be empty".to_string(),
            });
        }

        let mut payload = vec![0x1D];
        let count = u16::try_from(writes.len())
            .map_err(|_| ProberError::Protocol("too many register writes".into()))?;
        payload.extend_from_slice(&count.to_le_bytes());
        for &(regno, width, value) in writes {
            if !matches!(width, 4 | 8) {
                return Err(ProberError::InvalidRegisterWidth(width));
            }
            if width == 4 && value > u64::from(u32::MAX) {
                return Err(ProberError::Protocol("value exceeds register width".into()));
            }
            payload.push(width);
            payload.extend_from_slice(&regno.to_le_bytes());
            payload.extend_from_slice(&value.to_le_bytes()[..usize::from(width)]);
        }

        if payload.len() > self.transport.max_payload() {
            return Err(ProberError::RequestTooLarge {
                actual: payload.len(),
                maximum: self.transport.max_payload(),
            });
        }

        // A write can take effect even if the response is lost or malformed.
        // Never retry this operation, and report that uncertainty to the caller.
        let unknown = |message: String| ProberError::RegisterBatchWriteUnknown { message };
        let response = self
            .transport
            .exchange(TUNNEL_RISCV, &payload)
            .map_err(|e| unknown(e.to_string()))?;
        let expected = 4 + writes.len();
        if response.len() != expected {
            return Err(unknown(format!(
                "invalid response length {}, expected {expected}",
                response.len()
            )));
        }
        if response[0] != 0x1d {
            return Err(unknown(format!(
                "invalid response header {:02x?}",
                &response[..2]
            )));
        }
        let returned = u16::from_le_bytes([response[2], response[3]]) as usize;
        if returned != writes.len() {
            return Err(unknown(format!(
                "response count {returned}, expected {}",
                writes.len()
            )));
        }
        let statuses = response[4..]
            .iter()
            .map(|&status| {
                FirmwareStatus::from_u8(status)
                    .ok_or_else(|| unknown(format!("invalid item status {status:#04x}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let first_failure = statuses
            .iter()
            .find(|status| **status != FirmwareStatus::Ok);
        if response[1] != first_failure.map_or(0, |status| *status as u8) {
            return Err(unknown(
                "register write batch status does not match receipt".into(),
            ));
        }
        if first_failure.is_some() {
            return Err(ProberError::RegisterBatchWriteFailed {
                statuses,
                failed_items_may_have_taken_effect: true,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod explicit_path_tests {
    use super::*;
    use crate::{TransportError, TunnelTransport};
    use probex_proto::MemoryReadMethod;
    use std::sync::{Arc, Mutex};
    struct Model(Arc<Mutex<Vec<u8>>>);
    impl TunnelTransport for Model {
        fn exchange(&mut self, _: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.0.lock().unwrap().push(p[0]);
            let count = u16::from_le_bytes([p[2], p[3]]) as usize;
            let mut reply = vec![p[0], 0];
            if p[0] == 0x26 {
                assert_eq!(p[1], 1);
                assert_eq!(p.len(), 4 + 9 * count);
                reply.extend_from_slice(&p[2..4]);
                for item in p[4..].chunks_exact(9) {
                    assert_eq!(item[0], 4);
                    reply.extend_from_slice(&item[1..5]);
                }
            } else {
                reply.extend(vec![0x5a; count * p[1] as usize]);
            }
            Ok(reply)
        }
        fn exchange_stream(&mut self, _: u8, _: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
            panic!("explicit paths must not use AUTO stream")
        }
        fn exchange_deferred_response_with_status(
            &mut self,
            _: u8,
            _: &[Vec<u8>],
        ) -> Result<(Vec<u8>, u8), TransportError> {
            unreachable!()
        }
        fn max_payload(&self) -> usize {
            1024
        }
        fn set_max_payload(&mut self, _: usize) {}
        fn set_session_nonce(&mut self, _: u32) {}
    }
    #[test]
    fn sdi_transfer_budget_respects_wire_rate_width_and_usb_window() {
        let mut session = Session::new(Box::new(Model(Arc::default())));
        session.configured_transport = Some((5, 2_000_000));
        assert_eq!(session.max_transfer_bytes(4), 500);
        assert_eq!(session.max_transfer_bytes(1), 125);
        session.configured_transport = Some((5, 9_000_000));
        assert_eq!(session.max_transfer_bytes(4), 1008);
        session.configured_transport = Some((6, 100_000));
        assert_eq!(session.max_transfer_bytes(4), 1008);
    }

    #[test]
    fn explicit_paths_never_use_auto_or_fall_back() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut session = Session::new(Box::new(Model(calls.clone())));
        session.interface_info = Some(crate::protocol::InterfaceInfo {
            major: 1,
            minor: 28,
            transport: 1,
            generation: 0,
            capabilities: crate::protocol::CAP_MEMORY_SBA_ONLY
                | crate::protocol::CAP_MEMORY_METHOD
                | crate::CAP_PROGBUF_MEMORY
                | crate::CAP_MEMORY_READ_STREAM,
            capabilities_ext: [0; 3],
            busy_response_count: None,
            idcode: 0,
            dtmcs: 0,
            adaptive_extra_idle: 0,
            busy_retry_limit: 0,
        });
        assert_eq!(
            session
                .read_memory_via(0x1000, 4, 2048, MemoryReadMethod::Sba)
                .unwrap(),
            vec![0x5a; 2048]
        );
        assert!(calls.lock().unwrap().iter().all(|op| *op == 0x27));
        calls.lock().unwrap().clear();
        assert_eq!(
            session
                .read_memory_via(0x1001, 1, 5, MemoryReadMethod::ProgramBuffer)
                .unwrap(),
            vec![0x5a; 5]
        );
        assert_eq!(*calls.lock().unwrap(), [0x1e]);
        calls.lock().unwrap().clear();
        session
            .write_memory_via(0x1000, 4, &vec![0x5a; 2048], MemoryReadMethod::Sba)
            .unwrap();
        assert!(calls.lock().unwrap().iter().all(|op| *op == 0x28));
        calls.lock().unwrap().clear();
        session
            .write_memory_via(0x1001, 1, &[1, 2, 3], MemoryReadMethod::ProgramBuffer)
            .unwrap();
        assert_eq!(*calls.lock().unwrap(), [0x1f]);
        calls.lock().unwrap().clear();
        session
            .write_breakpoint_bytes(0x1002, &[0x02, 0x90])
            .unwrap();
        assert_eq!(*calls.lock().unwrap(), [0x1f]);
        calls.lock().unwrap().clear();
        assert_eq!(
            session.read_flashloader_ram(0, 4, 20480).unwrap(),
            vec![0x5a; 20480]
        );
        assert!(calls.lock().unwrap().iter().all(|op| *op == 0x1e));
        calls.lock().unwrap().clear();
        session
            .write_flashloader_ram(0, 4, &vec![0x5a; 20480])
            .unwrap();
        assert!(calls.lock().unwrap().iter().all(|op| *op == 0x1f));
        session.interface_info.as_mut().unwrap().capabilities = 0;
        calls.lock().unwrap().clear();
        assert!(session
            .read_memory_via(0x1000, 4, 4, MemoryReadMethod::Sba)
            .is_err());
        assert!(session
            .read_memory_via(0x1000, 4, 4, MemoryReadMethod::ProgramBuffer)
            .is_err());
        assert!(calls.lock().unwrap().is_empty());
        assert!(session
            .write_memory_via(0x1000, 4, &[1, 2, 3, 4], MemoryReadMethod::Sba)
            .is_err());
        assert!(session
            .write_memory_via(0x1000, 4, &[1, 2, 3, 4], MemoryReadMethod::ProgramBuffer)
            .is_err());
        assert!(calls.lock().unwrap().is_empty());
    }

    #[test]
    fn ram_words_sba_batches_and_preserves_order() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut session = Session::new(Box::new(Model(calls.clone())));
        session.interface_info = Some(crate::protocol::InterfaceInfo {
            major: 1,
            minor: 28,
            transport: 1,
            generation: 0,
            capabilities: 1 << 29,
            capabilities_ext: [0; 3],
            busy_response_count: None,
            idcode: 0,
            dtmcs: 0,
            adaptive_extra_idle: 0,
            busy_retry_limit: 0,
        });
        let addresses: Vec<u32> = (0..115).rev().map(|i| 0x1000 + 8 * i).collect();
        assert_eq!(session.read_ram_words_sba(&addresses).unwrap(), addresses);
        assert_eq!(*calls.lock().unwrap(), [0x26, 0x26]);
        assert!(session.read_ram_words_sba(&[0x1000, 0x2001]).is_err());
        session.interface_info.as_mut().unwrap().capabilities = 0;
        assert!(matches!(
            session.read_ram_words_sba(&[0x1000]),
            Err(ProberError::FirmwareError {
                status: FirmwareStatus::UnsupportedOpcode,
                ..
            })
        ));
        assert_eq!(*calls.lock().unwrap(), [0x26, 0x26]);
    }

    #[test]
    fn flash_read_guard_covers_whole_range_before_any_transport() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut session = Session::new(Box::new(Model(calls.clone())));
        session.interface_info = Some(crate::protocol::InterfaceInfo {
            major: 1,
            minor: 28,
            transport: 1,
            generation: 0,
            capabilities: crate::protocol::CAP_MEMORY_SBA_ONLY
                | crate::protocol::CAP_MEMORY_METHOD
                | crate::CAP_PROGBUF_MEMORY
                | crate::CAP_MEMORY_READ_STREAM,
            capabilities_ext: [0; 3],
            busy_response_count: None,
            idcode: 0,
            dtmcs: 0,
            adaptive_extra_idle: 0,
            busy_retry_limit: 0,
        });
        let base = u64::from(super::super::FLASH_BASE);
        session.flash_runtime.execution_uncertain = true;

        // Ending at the boundary does not touch flash; crossing or starting
        // in flash is rejected before even the first byte is fetched.
        assert_eq!(session.read_memory(base - 4, 4, 4).unwrap(), vec![0x5a; 4]);
        calls.lock().unwrap().clear();
        assert!(session.read_memory(base - 4, 4, 8).is_err());
        assert!(session.read_memory(base - 1024, 4, 2048).is_err());
        assert!(session
            .read_memory_via(base - 4, 4, 8, MemoryReadMethod::Sba)
            .is_err());
        assert!(session
            .read_memory_via(base - 4, 4, 8, MemoryReadMethod::ProgramBuffer)
            .is_err());
        assert!(session.read_aligned(base - 3, 4).is_err());
        assert!(session.read_bytes(base - 3, 4).is_err());
        assert!(session.read_memory(base, 1, 1).is_err());
        assert!(session.read_memory(u64::MAX, 1, 1).is_err());
        assert!(session.read_memory(0, 1, usize::MAX).is_err());
        assert!(session.read_memory(base, 1, 0).unwrap().is_empty());
        assert!(session.read_aligned(base, 0).unwrap().is_empty());
        assert!(session.read_bytes(base, 0).unwrap().is_empty());
        assert!(calls.lock().unwrap().is_empty());

        session.flash_runtime.execution_uncertain = false;
        assert_eq!(session.read_memory(base - 4, 4, 8).unwrap(), vec![0x5a; 8]);

        let text = include_str!("../../../../flashloader/unified/manifests/hpm5151.json");
        let mut manifest: serde_json::Value = serde_json::from_str(text).unwrap();
        manifest["xpi_nor"]["flash_base"] = "0x60000000".into();
        let loader =
            super::super::flashloader::Loader::with_bundled_image(&manifest.to_string()).unwrap();
        session.set_flash_loader(loader).unwrap();
        session.flash_runtime.execution_uncertain = true;
        calls.lock().unwrap().clear();
        let lower_base = 0x6000_0000;
        assert_eq!(
            session.read_memory(lower_base - 4, 4, 4).unwrap(),
            vec![0x5a; 4]
        );
        calls.lock().unwrap().clear();
        assert!(session.read_memory(lower_base - 4, 4, 8).is_err());
        assert!(session.read_aligned(lower_base - 3, 4).is_err());
        assert!(session.read_memory(lower_base, 4, 4).is_err());
        assert!(calls.lock().unwrap().is_empty());
    }
    #[test]
    fn mixed_register_batch_preserves_all_64_bits_and_rejects_wrong_reply_width() {
        struct Registers {
            reply: Vec<u8>,
        }
        impl TunnelTransport for Registers {
            fn exchange(&mut self, tunnel: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
                assert_eq!(tunnel, TUNNEL_RISCV);
                assert_eq!(p, [0x1c, 2, 0, 4, 5, 0x10, 8, 0x28, 0x10]);
                Ok(self.reply.clone())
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
                1024
            }
            fn set_max_payload(&mut self, _: usize) {}
            fn set_session_nonce(&mut self, _: u32) {}
        }
        for wrong_width in [false, true] {
            let mut reply = vec![0x1c, 0, 2, 0, 0, 4];
            reply.extend(0x12345678u32.to_le_bytes());
            reply.extend([0, if wrong_width { 4 } else { 8 }]);
            reply.extend(0xfff8123456789abcu64.to_le_bytes());
            let mut session = Session::new(Box::new(Registers { reply }));
            session.interface_info = Some(crate::protocol::InterfaceInfo {
                major: 1,
                minor: 28,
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
            let values = session.read_registers_batch_sized(&[(0x1005, 4), (0x1028, 8)]);
            if wrong_width {
                assert!(values.is_err())
            } else {
                assert_eq!(values.unwrap(), [0x12345678, 0xfff8123456789abc]);
            }
        }
    }

    #[test]
    fn batch_read_rejects_bad_envelopes_counts_and_trailing_data() {
        struct Reply(Vec<u8>);
        impl TunnelTransport for Reply {
            fn exchange(&mut self, _: u8, _: &[u8]) -> Result<Vec<u8>, TransportError> {
                Ok(self.0.clone())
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
                1024
            }
            fn set_max_payload(&mut self, _: usize) {}
            fn set_session_nonce(&mut self, _: u32) {}
        }
        for reply in [
            vec![0x1d, 0, 1, 0, 0, 4, 0, 0, 0, 0],
            vec![0x1c, 1, 1, 0, 0, 4, 0, 0, 0, 0],
            vec![0x1c, 0, 2, 0, 0, 4, 0, 0, 0, 0],
            vec![0x1c, 0, 1, 0, 0, 4, 0, 0, 0],
            vec![0x1c, 0, 1, 0, 0, 4, 0, 0, 0, 0, 0],
            vec![0x1c, 0, 1, 0, 0xff, 4, 0, 0, 0, 0],
        ] {
            let mut session = Session::new(Box::new(Reply(reply)));
            session.interface_info = Some(crate::protocol::InterfaceInfo {
                major: 1,
                minor: 28,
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
            assert!(session.read_registers_batch_sized(&[(0x1005, 4)]).is_err());
        }
    }

    #[test]
    fn batch_write_receipts_report_partial_and_unknown_without_replay() {
        struct Reply {
            response: Option<Result<Vec<u8>, TransportError>>,
            calls: Arc<Mutex<usize>>,
        }
        impl TunnelTransport for Reply {
            fn exchange(&mut self, _: u8, _: &[u8]) -> Result<Vec<u8>, TransportError> {
                *self.calls.lock().unwrap() += 1;
                self.response.take().unwrap()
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
                1024
            }
            fn set_max_payload(&mut self, _: usize) {}
            fn set_session_nonce(&mut self, _: u32) {}
        }
        let replies = vec![
            Ok(vec![0x1d, 8, 3, 0, 0, 8, 0]), // failure between successes
            Ok(vec![0x1d, 0, 3, 0, 0, 0, 0]),
            Ok(vec![0x1d, 0]),                   // truncated
            Ok(vec![0x1d, 0, 3, 0, 0, 0, 0, 0]), // trailing data
            Ok(vec![0x1c, 0, 3, 0, 0, 0, 0]),    // wrong opcode
            Ok(vec![0x1d, 1, 3, 0, 0, 0, 0]),    // wrong overall status
            Ok(vec![0x1d, 0, 2, 0, 0, 0, 0]),    // wrong count
            Ok(vec![0x1d, 0, 3, 0, 0, 0xff, 0]), // unknown status
            Ok(vec![0x1d, 0, 3, 0, 0, 8, 0]),    // falsely successful envelope
            Err(TransportError::Protocol("lost response".into())),
        ];
        for (index, response) in replies.into_iter().enumerate() {
            let calls = Arc::new(Mutex::new(0));
            let mut session = Session::new(Box::new(Reply {
                response: Some(response),
                calls: calls.clone(),
            }));
            session.interface_info = Some(crate::protocol::InterfaceInfo {
                major: 1,
                minor: 28,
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
            let result = session.write_registers_batch_sized(&[(1, 4, 1), (2, 4, 2), (3, 4, 3)]);
            match index {
                0 => {
                    let error = result.unwrap_err();
                    assert!(
                        matches!(&error, ProberError::RegisterBatchWriteFailed { statuses, failed_items_may_have_taken_effect: true }
                        if statuses == &[FirmwareStatus::Ok, FirmwareStatus::IoFault, FirmwareStatus::Ok])
                    );
                    let daemon: probex_proto::DaemonError = error.into();
                    let encoded = serde_json::to_vec(&daemon).unwrap();
                    assert_eq!(
                        serde_json::from_slice::<probex_proto::DaemonError>(&encoded).unwrap(),
                        daemon
                    );
                }
                1 => assert!(result.is_ok()),
                _ => assert!(matches!(
                    result,
                    Err(ProberError::RegisterBatchWriteUnknown { .. })
                )),
            }
            assert_eq!(*calls.lock().unwrap(), 1, "response case {index}");
        }
    }

    #[test]
    fn mixed_register_writes_keep_all_bits_and_reject_narrow_overflow_before_transport() {
        struct Writes(Arc<Mutex<Vec<Vec<u8>>>>);
        impl TunnelTransport for Writes {
            fn exchange(&mut self, tunnel: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
                assert_eq!(tunnel, TUNNEL_RISCV);
                self.0.lock().unwrap().push(p.to_vec());
                Ok(vec![0x1d, 0, 2, 0, 0, 0])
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
                1024
            }
            fn set_max_payload(&mut self, _: usize) {}
            fn set_session_nonce(&mut self, _: u32) {}
        }
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut s = Session::new(Box::new(Writes(calls.clone())));
        s.interface_info = Some(crate::protocol::InterfaceInfo {
            major: 1,
            minor: 28,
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
        s.write_registers_batch_sized(&[(0x1028, 8, 0x7ff8123456789abc), (0x1005, 4, 0x12345678)])
            .unwrap();
        let mut expected = vec![0x1d, 2, 0, 8, 0x28, 0x10];
        expected.extend(0x7ff8123456789abcu64.to_le_bytes());
        expected.extend([4, 5, 0x10]);
        expected.extend(0x12345678u32.to_le_bytes());
        assert_eq!(*calls.lock().unwrap(), [expected]);
        assert!(s
            .write_registers_batch_sized(&[(0x1028, 4, u64::MAX)])
            .is_err());
        assert!(s.write_registers_batch_sized(&[(0x1028, 2, 0)]).is_err());
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn arm_memap_dmi_pipelines_multi_chunk_sba_reads_and_writes_via_exchange_queued() {
        #[derive(Default)]
        struct Recorded {
            serial: Vec<u8>,
            queued_batches: Vec<Vec<(u8, u64, usize)>>,
            ram: Vec<u8>,
        }
        struct PipelinedModel(Arc<Mutex<Recorded>>);
        impl TunnelTransport for PipelinedModel {
            fn exchange(&mut self, tunnel: u8, p: &[u8]) -> Result<Vec<u8>, TransportError> {
                assert_eq!(tunnel, TUNNEL_RISCV);
                let mut rec = self.0.lock().unwrap();
                rec.serial.push(p[0]);
                let width = usize::from(p[1]);
                let count = usize::from(u16::from_le_bytes([p[2], p[3]]));
                let bytes = width * count;
                let addr = u64::from_le_bytes(p[4..12].try_into().unwrap()) as usize;
                let mut reply = vec![p[0], 0];
                if matches!(p[0], 0x12 | 0x1e | 0x27) {
                    reply.extend_from_slice(&rec.ram[addr..addr + bytes]);
                } else {
                    rec.ram[addr..addr + bytes].copy_from_slice(&p[12..12 + bytes]);
                }
                Ok(reply)
            }
            fn exchange_queued(
                &mut self,
                tunnel: u8,
                requests: &mut dyn Iterator<Item = (Vec<u8>, usize)>,
                on_reply: &mut dyn FnMut(Vec<u8>),
            ) -> Result<(), TransportError> {
                assert_eq!(tunnel, TUNNEL_RISCV);
                let collected: Vec<_> = requests.collect();
                let mut batch = Vec::with_capacity(collected.len());
                for (p, expected) in collected {
                    let width = usize::from(p[1]);
                    let count = usize::from(u16::from_le_bytes([p[2], p[3]]));
                    let bytes = width * count;
                    let addr = u64::from_le_bytes(p[4..12].try_into().unwrap()) as usize;
                    batch.push((p[0], addr as u64, bytes));
                    let mut rec = self.0.lock().unwrap();
                    let mut reply = vec![p[0], 0];
                    if matches!(p[0], 0x12 | 0x27) {
                        reply.extend_from_slice(&rec.ram[addr..addr + bytes]);
                    } else {
                        rec.ram[addr..addr + bytes].copy_from_slice(&p[12..12 + bytes]);
                    }
                    assert_eq!(reply.len(), expected);
                    drop(rec);
                    on_reply(reply);
                }
                self.0.lock().unwrap().queued_batches.push(batch);
                Ok(())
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
                1024
            }
            fn set_max_payload(&mut self, _: usize) {}
            fn set_session_nonce(&mut self, _: u32) {}
        }

        let state = Arc::new(Mutex::new(Recorded {
            ram: vec![0; 8192],
            ..Default::default()
        }));
        let mut session = Session::new(Box::new(PipelinedModel(state.clone())));
        session.configured_transport = Some((7, 20_000_000));
        session.interface_info = Some(crate::protocol::InterfaceInfo {
            major: 1,
            minor: 31,
            transport: 7,
            generation: 1,
            capabilities: crate::protocol::CAP_MEMORY_SBA_ONLY
                | crate::protocol::CAP_MEMORY_METHOD
                | crate::CAP_PROGBUF_MEMORY,
            capabilities_ext: [0; 3],
            busy_response_count: None,
            idcode: 0x2ba0_1477,
            dtmcs: 0x0000_0071,
            adaptive_extra_idle: 0,
            busy_retry_limit: 0,
        });

        // Multi-chunk SBA write (0x28) and read (0x27) pipeline through exchange_queued.
        let pattern: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(37) ^ 0xa5) as u8)
            .collect();
        session
            .write_memory_via(0x100, 4, &pattern, MemoryReadMethod::Sba)
            .unwrap();
        let read_sba = session
            .read_memory_via(0x100, 4, pattern.len(), MemoryReadMethod::Sba)
            .unwrap();
        assert_eq!(read_sba, pattern);

        // Multi-chunk AUTO write (0x13) and read (0x12) also pipeline on ARM_MEMAP_DMI.
        let pattern2: Vec<u8> = pattern.iter().map(|b| !b).collect();
        session.write_memory(0x100, 4, &pattern2).unwrap();
        let read_auto = session.read_memory(0x100, 4, pattern2.len()).unwrap();
        assert_eq!(read_auto, pattern2);

        // Single-chunk and narrow transfers stay on the serial exchange path.
        session
            .write_memory_via(0x0, 4, &[1, 2, 3, 4], MemoryReadMethod::Sba)
            .unwrap();
        assert_eq!(
            session
                .read_memory_via(0x0, 1, 4, MemoryReadMethod::Sba)
                .unwrap(),
            vec![1, 2, 3, 4]
        );

        let rec = state.lock().unwrap();
        assert_eq!(rec.queued_batches.len(), 4);
        assert_eq!(rec.queued_batches[0].len(), 5); // 4096 / 1008 -> 5 chunks
        assert!(rec.queued_batches[0].iter().all(|(op, _, _)| *op == 0x28));
        assert!(rec.queued_batches[1].iter().all(|(op, _, _)| *op == 0x27));
        assert!(rec.queued_batches[2].iter().all(|(op, _, _)| *op == 0x13));
        assert!(rec.queued_batches[3].iter().all(|(op, _, _)| *op == 0x12));
        assert_eq!(rec.serial, vec![0x28, 0x27]);
    }
}
