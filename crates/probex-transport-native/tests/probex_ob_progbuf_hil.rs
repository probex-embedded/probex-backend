// SPDX-License-Identifier: BSD-3-Clause

//! ProbeX OB and HPM5100EVK fixture. Select the fixture explicitly with PROBER_HIL_PROBE.
//! The hart is halted while its designated DLM scratch range is borrowed.

use std::{error::Error, io, time::Duration};

use probex_core::Session;
use probex_proto::MemoryReadMethod::{ProgramBuffer, Sba};
use probex_transport_native::UsbTransport;

const CHIP_ID: u64 = 0x2001_ff00;
const SCRATCH: u64 = 0x0020_2000;
const MAX_BYTES: usize = 8196;
const SAFE_CLOCK: u32 = 8_000_000;
const TEST_CLOCK: u32 = 25_000_000;
const ABSTRACTCS: u32 = 0x16;
const ABSTRACTAUTO: u32 = 0x18;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn check(valid: bool, message: &str) -> Result<()> {
    if !valid {
        return Err(io::Error::other(message).into());
    }
    Ok(())
}

#[test]
#[ignore = "requires the dedicated ProbeX OB and HPM5100EVK fixture"]
fn accelerated_program_buffer_preserves_data_at_25_mhz() -> Result<()> {
    let probe = std::env::var("PROBER_HIL_PROBE")?;
    let transport = UsbTransport::open(&probe, Duration::from_secs(5))?;
    let mut session = Session::new(Box::new(transport));
    session.init()?;
    let firmware = session.firmware_info()?;
    check(firmware.profile_name == "probex_ob", "expected ProbeX OB")?;
    check(
        session.configure_transport(1, SAFE_CLOCK)? == SAFE_CLOCK
            && session
                .interface_info()
                .is_some_and(|i| i.idcode == 0x1000_563d)
            && session.read_memory_via(CHIP_ID, 4, 4, Sba)? == 0x5601_0400_u32.to_le_bytes(),
        "expected the HPM5100EVK target",
    )?;
    check(session.hart_state(0)?.running, "expected a running fixture")?;
    session.halt(0)?;
    let backup = (|| -> Result<_> {
        let dpc = session.read_register(0x7b1, 4)?;
        check(
            (0x8000_0000..0x8010_0000).contains(&dpc),
            "fixture must run from XIP",
        )?;
        Ok((dpc, session.read_memory_via(SCRATCH, 4, MAX_BYTES, Sba)?))
    })();
    let (dpc, backup) = match backup {
        Ok(snapshot) => snapshot,
        Err(error) => {
            session.resume(0)?;
            return Err(error);
        }
    };

    let outcome = (|| -> Result<()> {
        for (offset, bytes) in [(0, 128), (0, 272), (4, 512), (0, 4096), (0, MAX_BYTES)] {
            let address = SCRATCH + offset;
            for seed in [0x08, 0xa5, 0x5a, 0xf3b9_14c2] {
                // Cover both transitions between adjacent bits and changing words.
                let mut state: u32 = seed;
                let pattern: Vec<_> = (0..bytes)
                    .map(|index| {
                        state ^= state << 13;
                        state ^= state >> 17;
                        state ^= state << 5;
                        if index % 16 == 0 {
                            seed as u8
                        } else {
                            state as u8
                        }
                    })
                    .collect();
                session.write_memory_via(address, 4, &pattern, Sba)?;
                check(
                    session.configure_transport(1, TEST_CLOCK)? == TEST_CLOCK,
                    "wrong test clock",
                )?;
                let data = session.read_memory_via(address, 4, bytes, ProgramBuffer)?;
                check(data.len() == bytes, "short Program Buffer read")?;
                let abstractcs = session.dmi_read(ABSTRACTCS)?;
                check(
                    abstractcs & 0x1700 == 0 && session.dmi_read(ABSTRACTAUTO)? == 0,
                    "Program Buffer did not release the abstract command state",
                )?;
                let updated: Vec<_> = pattern.iter().map(|byte| !byte).collect();
                session.write_memory_via(address, 4, &updated, ProgramBuffer)?;
                check(
                    session.configure_transport(1, SAFE_CLOCK)? == SAFE_CLOCK,
                    "wrong reference clock",
                )?;
                let reference = session.read_memory_via(address, 4, bytes, Sba)?;
                check(
                    reference == updated,
                    "Program Buffer write disagrees with independent SBA",
                )?;
                if let Some(index) = data
                    .iter()
                    .zip(&pattern)
                    .position(|(actual, expected)| actual != expected)
                {
                    return Err(io::Error::other(format!(
                        "{bytes}-byte Program Buffer read differs at offset {index}: {:#04x} != {:#04x}",
                        data[index], pattern[index]
                    )).into());
                }
            }
        }
        Ok(())
    })();

    check(
        session.configure_transport(1, SAFE_CLOCK)? == SAFE_CLOCK,
        "wrong restore clock",
    )?;
    session.halt(0)?;
    session.write_memory_via(SCRATCH, 4, &backup, Sba)?;
    check(
        session.read_memory_via(SCRATCH, 4, MAX_BYTES, Sba)? == backup,
        "scratch restore mismatch",
    )?;
    check(
        session.read_register(0x7b1, 4)? == dpc,
        "Program Buffer changed the saved PC",
    )?;
    session.resume(0)?;
    check(session.hart_state(0)?.running, "fixture did not resume")?;
    session.release_transport()?;
    outcome
}
