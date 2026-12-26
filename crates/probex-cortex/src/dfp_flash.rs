// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[derive(Clone, Copy)]
pub struct Sector {
    pub(super) region: Range,
    argument: u64,
}

pub fn check_script(script: Option<&Script>) -> Result<(), String> {
    let script = script.ok_or("Choose a DFP Flash sequence script")?;
    for (setup, operation) in [
        ("DfpFlashEraseSetup", "DfpFlashEraseSector"),
        ("DfpFlashProgramSetup", "DfpFlashProgramPage"),
    ] {
        if !script.has(setup) && !script.has(operation) {
            return Err(format!("DFP Flash requires {operation} or {setup}"));
        }
    }
    Ok(())
}

pub fn plan(
    flash: &DfpFlashRegion,
    image: &[Segment],
    erase: &[Range],
    settings: &Settings,
) -> Result<Vec<Sector>, String> {
    check_flash_ownership(
        flash.ownership,
        settings.security_state,
        &flash.name,
        Some(&settings.core),
    )?;
    check_script(settings.script.as_ref())?;
    if flash.page_size == 0 || (image.is_empty() && erase.is_empty()) {
        return Err("DFP Flash requires page geometry and a non-empty operation".into());
    }
    image::validate(image)?;

    let mut blocks = Vec::new();
    for block in &flash.blocks {
        let length = block
            .size
            .checked_mul(block.count)
            .ok_or("DFP Flash block size overflow")?;
        let region = Range::new(block.start, length)?;
        if !flash.region.contains(region) {
            return Err("DFP erase block crosses a Flash region boundary".into());
        }
        blocks.push((region, block));
    }
    blocks.sort_by_key(|(region, _)| region.start);
    if blocks.windows(2).any(|w| w[0].0.overlaps(w[1].0)) {
        return Err("Overlapping DFP Flash erase blocks".into());
    }
    let mut sectors = BTreeMap::new();
    for piece in erase
        .iter()
        .copied()
        .chain(image.iter().map(|piece| piece.region))
    {
        Range::new(piece.start, piece.size)?;
        let mut covered = 0;
        for &(region, block) in &blocks {
            let begin = u64::from(piece.start.max(region.start));
            let end = piece.end().min(region.end());
            if begin >= end {
                continue;
            }
            covered += end - begin;
            let width = u64::from(block.size);
            let first = (begin - u64::from(region.start)) / width;
            let last = (end - u64::from(region.start)).div_ceil(width);
            for index in first..last {
                let address = region.start + (index * width) as u32;
                sectors.entry(address).or_insert(Sector {
                    region: Range::new(address, block.size)?,
                    argument: block.arg,
                });
                if sectors.len() > 65_536 {
                    return Err("DFP Flash operation exceeds 65536 erase sectors".into());
                }
            }
        }
        if !flash.region.contains(piece) || covered != u64::from(piece.size) {
            return Err(format!(
                "Image at {:#010x} crosses a gap in the DFP Flash geometry",
                piece.start
            ));
        }
    }
    if sectors
        .values()
        .map(|sector| u64::from(sector.region.size))
        .sum::<u64>()
        > MAX_WORK_BYTES
    {
        return Err("DFP Flash sectors exceed 64 MiB".into());
    }
    Ok(sectors.into_values().collect())
}

pub fn prepare_sequence(
    flash: &DfpFlashRegion,
    image: &[Segment],
    settings: &Settings,
) -> Result<(), String> {
    plan(flash, image, &[], settings).map(|_| ())
}

#[cfg(test)]
pub fn execute_for_test(
    arm: &mut Arm<'_>,
    flash: &DfpFlashRegion,
    image: &[Segment],
    settings: &Settings,
    report: &mut dyn FnMut(Progress),
) -> Result<(), String> {
    let sectors = plan(flash, image, &[], settings)?;
    execute(arm, flash, image, &sectors, settings, &mut None, report)
}

pub fn program_sequence<'a>(
    wire: Box<dyn CortexWire + 'a>,
    flash: &DfpFlashRegion,
    image: &[Segment],
    settings: Settings,
    report: impl FnMut(Progress),
) -> Result<(), String> {
    program_sequence_with_cancel(wire, flash, image, settings, report, || Ok(()))
}

pub fn program_sequence_with_cancel<'a>(
    wire: Box<dyn CortexWire + 'a>,
    flash: &DfpFlashRegion,
    image: &[Segment],
    settings: Settings,
    report: impl FnMut(Progress),
    check_cancel: impl Fn() -> Result<(), String> + 'a,
) -> Result<(), String> {
    check_cancel()?;
    let sectors = plan(flash, image, &[], &settings)?;
    batch::Prepared::single(batch::Operation::Sequence(flash, sectors), image, settings).program(
        wire,
        report,
        check_cancel,
    )
}

pub fn program_attached(
    arm: &mut Arm<'_>,
    flash: &DfpFlashRegion,
    image: &[Segment],
    sectors: &[Sector],
    settings: &Settings,
    globals: &mut Option<BTreeMap<String, i64>>,
    report: &mut dyn FnMut(Progress),
) -> Result<(), String> {
    let script = settings.script.as_ref();
    arm.apply_security_view(settings.security_state, &settings.core)?;
    arm.check_core(&settings.core)?;
    arm.halt()?;
    arm.hook(script, "AfterHalt", globals, report)?;
    arm.dfp_algorithm = None;
    arm.hook(script, "HandleBeforeFlashProg", globals, report)?;
    let outcome = execute(arm, flash, image, sectors, settings, globals, report);
    let after = arm.hook(script, "HandleAfterFlashProg", globals, report);
    arm.dfp_algorithm = None;
    combine(outcome, after, "HandleAfterFlashProg")
}

pub(super) fn execute(
    arm: &mut Arm<'_>,
    flash: &DfpFlashRegion,
    image: &[Segment],
    sectors: &[Sector],
    settings: &Settings,
    globals: &mut Option<BTreeMap<String, i64>>,
    report: &mut dyn FnMut(Progress),
) -> Result<(), String> {
    let script = settings.script.as_ref();
    let first = u64::from(sectors[0].region.start);
    let end = sectors.last().unwrap().region.end();
    // Some DFPs require DebugCodeMemRemap before the first preservation read.
    let mut prepare_read = script.is_some_and(|s| s.has("DfpFlashVerify"));
    let mut payload = Vec::with_capacity(sectors.len());
    for (index, sector) in sectors.iter().enumerate() {
        arm.check_cancel()?;
        report(Progress::Stage("Prepare", index, sectors.len()));
        let range = sector.region;
        let pieces = image::overlapping(image, range);
        let mut contents = if pieces.is_empty() {
            let pattern = flash.blank_value.to_le_bytes();
            (0..range.size as usize)
                .map(|offset| pattern[(range.start as usize + offset) % pattern.len()])
                .collect()
        } else if pieces.len() == 1 && pieces[0].region.contains(range) {
            vec![0; range.size as usize]
        } else {
            if prepare_read {
                arm.hook_with_args(
                    script,
                    "DfpFlashVerify",
                    globals,
                    report,
                    [3, first, end - first, 0],
                )?;
                prepare_read = false;
            }
            let mut data = vec![0; range.size as usize];
            arm.debug_memory(range.start, &mut data, true)
                .map_err(|e| {
                    format!(
                        "Cannot preserve DFP Flash sector at {:#010x}: {e}",
                        range.start
                    )
                })?;
            data
        };
        for piece in pieces {
            let address = range.start.max(piece.region.start);
            let length = (range.end().min(piece.region.end()) - u64::from(address)) as usize;
            let src = (address - piece.region.start) as usize;
            let dst = (address - range.start) as usize;
            contents[dst..dst + length].copy_from_slice(&piece.bytes[src..src + length]);
        }
        payload.push(contents);
    }

    for (mode, setup, operation, done, stage) in [
        (
            1,
            "DfpFlashEraseSetup",
            "DfpFlashEraseSector",
            "DfpFlashEraseDone",
            "Erase",
        ),
        (
            2,
            "DfpFlashProgramSetup",
            "DfpFlashProgramPage",
            "DfpFlashProgramDone",
            "Program",
        ),
    ] {
        if mode == 2 && image.is_empty() {
            continue;
        }
        let values = [mode, first, end - first, 0];
        arm.hook_with_args(script, setup, globals, report, values)?;
        if let Some((loader, ram)) = arm.dfp_algorithm.take() {
            run_selected_loader(arm, &loader, ram, settings, mode, sectors, &payload, report)?;
        } else {
            if !script.is_some_and(|script| script.has(operation)) {
                return Err(format!(
                    "{setup} selected no algorithm and {operation} is missing"
                ));
            }
            arm.hook_with_args(script, "DfpFlashInit", globals, report, values)?;
            let run = (|| {
                for (index, (sector, bytes)) in sectors.iter().zip(&payload).enumerate() {
                    arm.check_cancel()?;
                    report(Progress::Stage(stage, index, sectors.len()));
                    if mode == 1 {
                        let region = sector.region;
                        arm.hook_with_flash_data(
                            script,
                            operation,
                            globals,
                            report,
                            DfpHookArgs {
                                values: [
                                    mode,
                                    u64::from(region.start),
                                    u64::from(region.size),
                                    sector.argument,
                                ],
                                time_limit: flash_timeout(flash.erase_timeout_ms),
                                ..Default::default()
                            },
                        )?;
                    } else {
                        let range = sector.region;
                        let mut offset = 0;
                        let pattern = flash.blank_value.to_le_bytes();
                        while offset < bytes.len() {
                            arm.check_cancel()?;
                            let address = range.start + offset as u32;
                            let remaining =
                                flash.page_size - (address - flash.region.start) % flash.page_size;
                            let chunk = (bytes.len() - offset).min(remaining as usize);
                            let data = &bytes[offset..offset + chunk];
                            if !data.iter().enumerate().all(|(i, &byte)| {
                                byte == pattern[(address as usize + i) % pattern.len()]
                            }) {
                                arm.hook_with_flash_data(
                                    script,
                                    operation,
                                    globals,
                                    report,
                                    DfpHookArgs {
                                        values: [
                                            mode,
                                            u64::from(address),
                                            chunk as u64,
                                            sector.argument,
                                        ],
                                        page: Some((data, flash.filler)),
                                        time_limit: flash_timeout(flash.program_timeout_ms),
                                    },
                                )?;
                                report(Progress::TransferredBytes(chunk));
                            }
                            offset += chunk;
                        }
                    }
                }
                Ok(())
            })();
            let cleanup = arm.hook_with_args(script, "DfpFlashUninit", globals, report, values);
            combine(run, cleanup, "DfpFlashUninit")?;
        }
        arm.hook_with_args(script, done, globals, report, values)?;
    }

    arm.hook_with_args(
        script,
        "DfpFlashVerify",
        globals,
        report,
        [3, first, end - first, 0],
    )?;
    for (index, (sector, expected)) in sectors.iter().zip(payload).enumerate() {
        arm.check_cancel()?;
        report(Progress::Stage("Verify", index, sectors.len()));
        let mut actual = vec![0; expected.len()];
        arm.debug_memory(sector.region.start, &mut actual, true)?;
        if let Some(offset) = actual.iter().zip(&expected).position(|(a, b)| a != b) {
            return Err(format!(
                "Verify mismatch at {:#010x}",
                sector.region.start + offset as u32
            ));
        }
    }
    arm.check_cancel()?;
    report(Progress::Stage("Verify", sectors.len(), sectors.len()));
    Ok(())
}

fn flash_timeout(ms: u32) -> Duration {
    Duration::from_millis(u64::from(ms.clamp(1, 120_000)))
}

#[allow(clippy::too_many_arguments)]
fn run_selected_loader(
    arm: &mut Arm<'_>,
    loader: &Loader,
    ram: Range,
    settings: &Settings,
    mode: u64,
    sectors: &[Sector],
    contents: &[Vec<u8>],
    report: &mut dyn FnMut(Progress),
) -> Result<(), String> {
    if !settings
        .ram
        .is_some_and(|configured| configured.contains(ram))
    {
        return Err("DFP-selected FLM work area is outside the configured RAM".into());
    }
    let layout = Layout::new(loader, ram, settings.stack_bytes)?;
    if loader.flash.overlaps(layout.ram) {
        return Err("DFP-selected FLM work RAM overlaps Flash".into());
    }
    for sector in sectors {
        if !loader.flash.contains(sector.region)
            || (mode == 1 && loader.sector(sector.region.start)? != sector.region)
        {
            return Err(format!(
                "Selected FLM does not match DFP Flash geometry at {:#010x}",
                sector.region.start
            ));
        }
    }
    arm.with_flash_work_area(loader, &layout, &settings.core, |arm| {
        arm.upload_loader(loader, &layout)?;
        arm.phase(loader, &layout, settings.cpu_hz, mode as u32, |arm| {
            for (index, (sector, bytes)) in sectors.iter().zip(contents).enumerate() {
                let stage = if mode == 1 { "Erase" } else { "Program" };
                arm.check_cancel()?;
                report(Progress::Stage(stage, index, sectors.len()));
                if mode == 1 {
                    arm.checked_call(
                        loader,
                        &layout,
                        loader.erase_sector,
                        [sector.region.start, 0, 0],
                        loader.erase_ms,
                    )?;
                } else {
                    for (address, data) in page_chunks(loader, sector.region, bytes) {
                        arm.check_cancel()?;
                        if data.iter().all(|&byte| byte == loader.erased) {
                            continue;
                        }
                        arm.write(layout.buffer, data)?;
                        arm.checked_call(
                            loader,
                            &layout,
                            loader.program_page,
                            [address, data.len() as u32, layout.buffer],
                            loader.program_ms,
                        )?;
                        report(Progress::TransferredBytes(data.len()));
                    }
                }
            }
            Ok(())
        })
    })
}
