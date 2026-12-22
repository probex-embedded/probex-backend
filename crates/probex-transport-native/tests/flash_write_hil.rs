// SPDX-License-Identifier: BSD-3-Clause

//! Hardware-in-loop check of the whole flash transaction: erase, program,
//! verify, restore.
//!
//! **This one writes flash.** The manifest calls erase and program destructive
//! operations and asks for a bounded, self-restoring path: the target range is
//! read first, the test image is written over it, verification is required to
//! pass, and the original bytes are put back and re-verified. Chip erase is not
//! invoked - the manifest says it never is.
//!
//! `cargo test -p probex-core --test flash_write_hil -- --ignored --nocapture`

use std::time::Duration;

use probex_core::{FlashLoader, Session};
use probex_transport_native::{auto_select_probe, UsbTransport};

const MANIFEST: &str = include_str!("../../../flashloader/unified/manifests/hpm5151.json");
const IMAGE: &[u8] = include_bytes!("../../../flashloader/unified/hpm_xpi_flash.bin");

/// One 4 KiB sector, away from the first one.
const SECTOR_OFFSET: u64 = 0x1000;

#[test]
#[ignore = "writes target flash; requires the probe attached and the daemon stopped"]
fn the_flash_transaction_writes_and_restores_a_sector() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 100_000)
        .expect("four-wire JTAG");

    let loader = FlashLoader::new(MANIFEST, IMAGE.to_vec()).expect("manifest and image agree");
    let flash_base = u64::from(loader.manifest().flash_base);
    let address = flash_base + SECTOR_OFFSET;

    session.halt(0).expect("halt");
    let range = loader.borrowed_range();
    let saved_ilm = session
        .read_memory(u64::from(range.base), 4, range.len as usize)
        .expect("save the borrowed prefix");

    // The bytes that are about to be overwritten.
    let original = session
        .read_memory(address, 4, 0x1000)
        .expect("read the sector being replaced");

    session.set_flash_loader(loader).expect("configure loader");

    // A pattern that is not all-ones and not the erased state, so a write that
    // silently did nothing cannot pass the verify step.
    let pattern: Vec<u8> = (0..1024u32)
        .map(|i| (i.wrapping_mul(7) ^ 0x5A) as u8)
        .collect();

    let mut phases = Vec::new();
    let report = session
        .flash(&pattern, address, true, |phase, done, total| {
            if done == total || done == 0 {
                phases.push(phase);
            }
        })
        .expect("the flash transaction must complete");
    println!("phases: {phases:?}");

    let report = report.expect("verification was requested, so a report must come back");
    assert_eq!(report.total_bytes, pattern.len());
    assert!(
        report.mismatches.is_empty(),
        "the image did not verify: {} mismatches, first {:?}",
        report.mismatches.len(),
        report.mismatches.first()
    );

    // Read it back through the debug link, independently of the loader.
    let read_back = session
        .read_memory(address, 4, pattern.len())
        .expect("read back");
    assert_eq!(
        read_back, pattern,
        "the flash does not hold what was written"
    );

    // Restore. Erase first: a NOR cell can only be cleared, so writing the
    // original bytes over the pattern would AND them together.
    let mut restore_phases = Vec::new();
    let restored = session.flash(&original, address, true, |phase, done, total| {
        if done == total {
            restore_phases.push(phase);
        }
    });
    restored.expect("the restore transaction must complete");

    let after = session
        .read_memory(address, 4, 0x1000)
        .expect("read the restored sector");
    assert_eq!(after, original, "the sector was not put back");

    let ilm = session.write_memory(u64::from(range.base), 4, &saved_ilm);
    ilm.expect("the borrowed prefix must be restored");

    println!("sector at {address:#x} written, verified and restored");
}
