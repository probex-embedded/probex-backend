// SPDX-License-Identifier: BSD-3-Clause
//! Incremental NOR programming through the unified loader's two-slot mailbox.
use super::{crc32, flashloader, FlashPhase, ProberError, Session, VerifyReport};
use probex_proto::{FlashGeometry, MemoryReadMethod};
use std::time::{Duration, Instant};

const CONTROL_SIZE: u64 = 64;
const SEQUENCE_OFFSET: u64 = 24;
const MAX_BATCH_BYTES: usize = 256 * 1024;
const CHECKSUM_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub(in crate::session) struct FlashPipeline {
    pub(in crate::session) cpu: u32,
    pub(in crate::session) sba: u64,
}

fn error(message: impl Into<String>) -> ProberError {
    ProberError::Protocol(message.into())
}

impl Session {
    pub(in crate::session) fn prepare_flash_pipeline(
        &self,
        loader: &flashloader::Loader,
        hart: u32,
        sector_size: u32,
    ) -> Result<Option<FlashPipeline>, ProberError> {
        let manifest = loader.manifest();
        if sector_size == 0
            || sector_size % 4 != 0
            || self
                .interface_info
                .as_ref()
                .is_none_or(|info| info.capabilities & crate::protocol::CAP_MEMORY_SBA_ONLY == 0)
            || loader
                .plan(flashloader::Entry::ProgramPingPong, &[])
                .is_err()
        {
            return Ok(None);
        }
        let needed = CONTROL_SIZE + 2 * u64::from(sector_size);
        let allow_nonzero_load = matches!(
            manifest.code_flash,
            Some(flashloader::CodeFlash::Ag32(_))
        );
        if (manifest.load_address != 0 && !allow_nonzero_load)
            || needed > u64::from(manifest.workspace_size)
        {
            return Ok(None);
        }
        let cpu = manifest.workspace_address()?;
        Ok(manifest
            .sba_address_for(hart, cpu, needed as u32)
            .map(|sba| FlashPipeline { cpu, sba }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn flash_delta(
        &mut self,
        loader: &flashloader::Loader,
        hart: u32,
        workspace: u32,
        pipeline: FlashPipeline,
        geometry: &FlashGeometry,
        base: u64,
        image: &[u8],
        progress: &mut impl FnMut(FlashPhase, usize, usize) -> Result<(), ProberError>,
    ) -> Result<VerifyReport, ProberError> {
        let flash_base = u64::from(loader.manifest().flash_base);
        let sector = geometry.sector_size as usize;
        let end = base + image.len() as u64;
        let first = base - (base - flash_base) % sector as u64;
        let limit = first + (end - first).div_ceil(sector as u64) * sector as u64;
        if limit > flash_base + geometry.total_size {
            return Err(error("image erase sectors exceed the detected flash"));
        }
        progress(FlashPhase::Compare, 0, image.len())?;
        let mut scanned = 0;
        let changed = changed_sectors(base, image, first, limit, sector, |start, len| {
            scanned = scanned.max((start - base) as usize);
            progress(FlashPhase::Compare, scanned, image.len())?;
            self.delta_crc(loader, hart, workspace, (start - flash_base) as u32, len)
        })?;
        progress(FlashPhase::Compare, image.len(), image.len())?;
        let mut dirty = Vec::new();
        for address in changed {
            let start = address.max(base);
            let stop = (address + sector as u64).min(end);
            let expected = &image[(start - base) as usize..(stop - base) as usize];
            let bytes = if expected.len() == sector {
                expected.to_vec()
            } else {
                let status = loader.call(
                    self,
                    hart,
                    flashloader::Entry::Read,
                    &[workspace, (address - flash_base) as u32, sector as u32],
                )?;
                if status != 0 {
                    return Err(error(format!(
                        "cannot preserve Flash sector {address:#x}: {status:#x}"
                    )));
                }
                let mut bytes = self.read_flashloader_ram(u64::from(workspace), 4, sector)?;
                let offset = (start - address) as usize;
                bytes[offset..offset + expected.len()].copy_from_slice(expected);
                bytes
            };
            dirty.push((address, bytes));
        }
        if !dirty.is_empty() {
            let total = dirty.len();
            let mut runs = Vec::new();
            let mut cursor = 0;
            while cursor < total {
                let start = cursor;
                cursor += 1;
                while cursor < total
                    && (cursor - start) * sector < MAX_BATCH_BYTES
                    && dirty[cursor].0 == dirty[cursor - 1].0 + sector as u64
                {
                    cursor += 1;
                }
                runs.push(start..cursor);
            }
            if runs.iter().any(|run| run.len() > 1) {
                let marker = 0x474E4950u32.to_le_bytes();
                self.write_flashloader_ram(u64::from(workspace), 4, &marker)?;
                if self.read_memory_via(pipeline.sba, 4, marker.len(), MemoryReadMethod::Sba)?
                    != marker
                {
                    return Err(error(
                        "Flash pipeline workspace SBA alias did not verify before erase",
                    ));
                }
            }
            progress(FlashPhase::Erase, 0, total)?;
            for run in &runs {
                let address = dirty[run.start].0;
                let offset = (address - flash_base) as u32;
                let status = loader.call(
                    self,
                    hart,
                    flashloader::Entry::Erase,
                    &[offset, (run.len() * sector) as u32],
                )?;
                if status != 0 {
                    return Err(error(format!(
                        "Flash erase failed at {address:#x}: {status:#x}"
                    )));
                }
                progress(FlashPhase::Erase, run.end, total)?;
            }
            progress(FlashPhase::Program, 0, total * sector)?;
            for run in &runs {
                let offset = (dirty[run.start].0 - flash_base) as u32;
                let done = run.end * sector;
                let batch: Vec<&[u8]> = dirty[run.clone()]
                    .iter()
                    .map(|(_, bytes)| bytes.as_slice())
                    .collect();
                self.program_flash_batch(
                    loader,
                    hart,
                    pipeline,
                    offset,
                    &batch,
                    sector,
                    |completed| {
                        progress(
                            FlashPhase::Program,
                            (run.start + completed) * sector,
                            total * sector,
                        )
                    },
                )?;
                progress(FlashPhase::Program, done, total * sector)?;
            }
            progress(FlashPhase::Verify, 0, total * sector)?;
            for run in &runs {
                for (index, chunk) in dirty[run.clone()]
                    .chunks((CHECKSUM_BYTES / sector).max(1))
                    .enumerate()
                {
                    let address = chunk[0].0;
                    let expected: Vec<u8> = chunk
                        .iter()
                        .flat_map(|(_, bytes)| bytes.iter().copied())
                        .collect();
                    if self.delta_crc(
                        loader,
                        hart,
                        workspace,
                        (address - flash_base) as u32,
                        expected.len(),
                    )? != crc32(&expected)
                    {
                        return Err(error(format!(
                            "post-program Flash checksum mismatch at {address:#x}"
                        )));
                    }
                    let done = (run.start + index * (CHECKSUM_BYTES / sector).max(1) + chunk.len())
                        * sector;
                    progress(FlashPhase::Verify, done, total * sector)?;
                }
            }
        }
        Ok(VerifyReport {
            total_bytes: image.len(),
            mismatches: Vec::new(),
        })
    }

    fn delta_crc(
        &mut self,
        loader: &flashloader::Loader,
        hart: u32,
        workspace: u32,
        offset: u32,
        len: usize,
    ) -> Result<u32, ProberError> {
        let output = workspace + CONTROL_SIZE as u32;
        let status = loader.call(
            self,
            hart,
            flashloader::Entry::VerifyChecksum,
            &[offset, len as u32, output],
        )?;
        if status != 0 {
            return Err(error(format!(
                "Flash checksum at offset {offset:#x} failed: {status:#x}"
            )));
        }
        let bytes = self.read_flashloader_ram(u64::from(output), 4, 4)?;
        Ok(u32::from_le_bytes(
            bytes
                .try_into()
                .map_err(|_| error("short Flash checksum"))?,
        ))
    }

    /// Program every complete sector, even when verification/erase are disabled.
    /// Benchmarks must exercise the same mailbox as downloads without delta skips.
    /// Leave a partial final sector for the ordinary byte-counted program entry.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn program_flash_pipeline(
        &mut self,
        loader: &flashloader::Loader,
        hart: u32,
        pipeline: FlashPipeline,
        offset: u32,
        image: &[u8],
        sector: usize,
        progress: &mut impl FnMut(FlashPhase, usize, usize) -> Result<(), ProberError>,
    ) -> Result<usize, ProberError> {
        let complete = image.len() / sector * sector;
        if complete == 0 || (complete == sector && !loader.manifest().program_aligned_images_direct)
        {
            return Ok(0);
        }
        let batch_bytes = (MAX_BATCH_BYTES / sector).max(1) * sector;
        let mut written = 0;
        for bytes in image[..complete].chunks(batch_bytes) {
            let batch: Vec<&[u8]> = bytes.chunks_exact(sector).collect();
            self.program_flash_batch(
                loader,
                hart,
                pipeline,
                offset + written as u32,
                &batch,
                sector,
                |done| progress(FlashPhase::Program, written + done * sector, image.len()),
            )?;
            written += bytes.len();
            progress(FlashPhase::Program, written, image.len())?;
        }
        Ok(written)
    }

    #[allow(clippy::too_many_arguments)]
    fn program_flash_batch(
        &mut self,
        loader: &flashloader::Loader,
        hart: u32,
        pipeline: FlashPipeline,
        offset: u32,
        batch: &[&[u8]],
        sector: usize,
        mut progress: impl FnMut(usize) -> Result<(), ProberError>,
    ) -> Result<(), ProberError> {
        let workspace = pipeline.cpu;
        let sba_base = pipeline.sba;
        if batch.len() == 1 && !loader.manifest().program_aligned_images_direct {
            self.write_flashloader_ram(u64::from(workspace), 4, batch[0])?;
            let status = loader.call(
                self,
                hart,
                flashloader::Entry::Program,
                &[offset, workspace, sector as u32],
            )?;
            return if status == 0 {
                Ok(())
            } else {
                Err(error(format!("Flash program failed: {status:#x}")))
            };
        }
        let buffer = |slot: usize| CONTROL_SIZE + (slot * sector) as u64;
        let args = [
            offset,
            workspace,
            workspace + buffer(0) as u32,
            workspace + buffer(1) as u32,
            sector as u32,
            batch.len() as u32,
            0x4000_0000,
        ];
        let mut control = [0u8; CONTROL_SIZE as usize];
        control[..4].copy_from_slice(&0x474E4950u32.to_le_bytes());
        control[4..8].copy_from_slice(&1u32.to_le_bytes());
        control[24..28].copy_from_slice(&1u32.to_le_bytes());
        self.write_flashloader_ram(u64::from(workspace) + buffer(0), 4, batch[0])?;
        self.write_flashloader_ram(u64::from(workspace), 4, &control)?;
        if self.read_memory_via(sba_base, 4, control.len(), MemoryReadMethod::Sba)? != control
            || self.read_memory_via(sba_base + buffer(0), 4, sector, MemoryReadMethod::Sba)?
                != batch[0]
        {
            return Err(error("Flash pipeline workspace SBA alias did not verify"));
        }
        let status = loader.call_with_service(
            self,
            hart,
            flashloader::Entry::ProgramPingPong,
            &args,
            |session| {
                let started = Instant::now();
                let service = (|| {
                    for (index, bytes) in batch.iter().enumerate().skip(1) {
                        let slot = index & 1;
                        loop {
                            if started.elapsed() >= Duration::from_secs(55) {
                                return Err(error("Flash ping-pong service deadline expired"));
                            }
                            let raw = session.read_memory_via(
                                sba_base,
                                4,
                                CONTROL_SIZE as usize,
                                MemoryReadMethod::Sba,
                            )?;
                            let completed = (word(&raw, 16)? as usize).min(batch.len());
                            progress(completed)?;
                            if word(&raw, 8)? >= 2 {
                                return Err(error(
                                    "Flash ping-pong loader stopped before accepting all sectors",
                                ));
                            }
                            if word(&raw, SEQUENCE_OFFSET as usize + slot * 4)? == 0 {
                                break;
                            }
                            if session.hart_state(hart)?.halted {
                                return Err(error(
                                    "Flash ping-pong loader halted while waiting for a slot",
                                ));
                            }
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        let dest = sba_base + buffer(slot);
                        session.write_memory_via(dest, 4, bytes, MemoryReadMethod::Sba)?;
                        // The alias and first buffer were checked before resume.
                        // Verification is a separate phase (or a separate speed
                        // test stage), avoiding a readback of each staging buffer.
                        session.write_memory_via(
                            sba_base + SEQUENCE_OFFSET + (slot * 4) as u64,
                            4,
                            &((index + 1) as u32).to_le_bytes(),
                            MemoryReadMethod::Sba,
                        )?;
                    }
                    Ok(())
                })();
                if service.is_err() {
                    // The loader observes cancellation between sectors. Outer loan
                    // recovery still requires a confirmed halt before touching RAM.
                    let _ = session.write_memory_via(
                        sba_base + 12,
                        4,
                        &1u32.to_le_bytes(),
                        MemoryReadMethod::Sba,
                    );
                }
                service
            },
        )?;
        let raw = self.read_flashloader_ram(u64::from(workspace), 4, CONTROL_SIZE as usize)?;
        if status != 0 || word(&raw, 8)? != 2 || word(&raw, 16)? != batch.len() as u32 {
            return Err(error(format!(
                "Flash ping-pong failed or incomplete: {status:#x}"
            )));
        }
        Ok(())
    }
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, ProberError> {
    let bytes = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| error("short Flash ping-pong mailbox"))?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

/// Skip matching blocks with one loader call; inspect sectors only inside changed blocks.
fn changed_sectors(
    base: u64,
    image: &[u8],
    first: u64,
    limit: u64,
    sector: usize,
    mut checksum: impl FnMut(u64, usize) -> Result<u32, ProberError>,
) -> Result<Vec<u64>, ProberError> {
    let end = base + image.len() as u64;
    let block = (CHECKSUM_BYTES / sector).max(1) * sector;
    let mut changed = Vec::new();
    for address in (first..limit).step_by(block) {
        let stop = (address + block as u64).min(limit);
        let start = address.max(base);
        let expected_end = stop.min(end);
        let expected = &image[(start - base) as usize..(expected_end - base) as usize];
        if checksum(start, expected.len())? == crc32(expected) {
            continue;
        }
        for part in (address..stop).step_by(sector) {
            let start = part.max(base);
            let end = (part + sector as u64).min(end);
            let expected = &image[(start - base) as usize..(end - base) as usize];
            if stop - address <= sector as u64
                || checksum(start, expected.len())? != crc32(expected)
            {
                changed.push(part);
            }
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_image_checks_blocks_and_changed_image_checks_only_affected_sectors() {
        let image = vec![0x5a; 128 * 1024 + 7];
        let base = 0x8000_0000;
        for corrupt in [false, true] {
            let mut actual = image.clone();
            if corrupt {
                actual[65536 + 4097] ^= 1;
            }
            let mut calls = Vec::new();
            let changed =
                changed_sectors(base, &image, base, base + 33 * 4096, 4096, |addr, len| {
                    calls.push((addr, len));
                    let at = (addr - base) as usize;
                    Ok(crc32(&actual[at..at + len]))
                })
                .unwrap();
            assert_eq!(
                changed,
                if corrupt {
                    vec![base + 17 * 4096]
                } else {
                    vec![]
                }
            );
            assert_eq!(calls.len(), if corrupt { 19 } else { 3 });
            assert_eq!(calls.last().unwrap().1, 7);
        }
    }

    #[test]
    fn unaligned_edges_never_checksum_bytes_outside_the_image() {
        let base = 0x8000_0003;
        let image = vec![0x55; 4096];
        let mut calls = Vec::new();
        let changed = changed_sectors(
            base,
            &image,
            base - 3,
            base - 3 + 8192,
            4096,
            |addr, len| {
                assert!(addr >= base && addr + len as u64 <= base + image.len() as u64);
                calls.push((addr, len));
                Ok(0)
            },
        )
        .unwrap();
        assert_eq!(changed, [base - 3, base - 3 + 4096]);
        assert_eq!(calls, [(base, 4096), (base, 4093), (base + 4093, 3)]);
    }
}
