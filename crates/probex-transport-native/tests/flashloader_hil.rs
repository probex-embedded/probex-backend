// SPDX-License-Identifier: BSD-3-Clause

//! Hardware-in-loop check for the **read-only** half of the flash path.
//!
//! The target-side loader is uploaded into the target's own ILM, so this test
//! borrows the `0x0..0x5000` prefix and puts it back. It never touches flash:
//! the manifest classifies `init`, `get_info` and `read` as probe operations,
//! and this exercises the first two.
//!
//! Run it with the probe attached and **the daemon stopped** - the daemon
//! holds the probe's USB interface:
//!
//! ```text
//! cargo test -p probex-core --test flashloader_hil -- --ignored --nocapture
//! ```

use std::time::Duration;

use probex_core::{FlashLoader, Session};
use probex_transport_native::{auto_select_probe, UsbTransport};

const MANIFEST: &str = include_str!("../../../flashloader/unified/manifests/hpm5151.json");
const IMAGE: &[u8] = include_bytes!("../../../flashloader/unified/hpm_xpi_flash.bin");

/// Four-wire JTAG, the transport this whole path is built on.
const JTAG_TRANSPORT: u8 = 1;
/// Slow enough that no timing margin is being tested here.
const JTAG_CLOCK_HZ: u32 = 100_000;

#[test]
#[ignore = "requires the probe attached and the daemon stopped"]
fn the_loader_runs_on_the_target_and_reports_flash_geometry() {
    let probe = auto_select_probe().expect("a probe must be attached");
    println!("probe: {} ({})", probe.label, probe.id);

    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    let clock = session
        .configure_transport(JTAG_TRANSPORT, JTAG_CLOCK_HZ)
        .expect("configure four-wire JTAG");
    println!("four-wire JTAG at {clock} Hz");

    let loader = FlashLoader::new(MANIFEST, IMAGE.to_vec()).expect("manifest and image agree");
    let range = loader.borrowed_range();

    session.halt(0).expect("halt the hart");
    let saved = session
        .read_memory(u64::from(range.base), 4, range.len as usize)
        .expect("save the memory the loader is about to borrow");
    println!("saved {} bytes at {:#x}", saved.len(), range.base);

    let geometry = loader.probe_geometry(&mut session, 0);

    // Restore before looking at the result: the borrowed prefix is the
    // target's memory whatever the probe did with it.
    let restored = session.write_memory(u64::from(range.base), 4, &saved);

    let geometry = geometry.expect("the loader must report flash geometry");
    restored.expect("the borrowed range must be put back");

    println!(
        "flash: total {} KiB, page {} B, sector {} KiB, block {} KiB",
        geometry.total_size / 1024,
        geometry.page_size,
        geometry.sector_size / 1024,
        geometry.block_size / 1024,
    );

    assert!(
        geometry.page_size > 0 && geometry.page_size.is_power_of_two(),
        "page size {} is not a power of two",
        geometry.page_size
    );
    assert!(
        geometry.sector_size >= geometry.page_size,
        "sector {} is smaller than page {}",
        geometry.sector_size,
        geometry.page_size
    );
    assert!(
        geometry.total_size >= u64::from(geometry.sector_size),
        "total {} is smaller than one sector {}",
        geometry.total_size,
        geometry.sector_size
    );
}
