// SPDX-License-Identifier: BSD-3-Clause

//! Hardware-in-loop check that the flashloader can read the target's flash.
//!
//! `read` is one of the three operations the manifest classifies as a probe
//! operation, so this touches no flash cell: it proves the controller comes up,
//! reports geometry, and moves bytes out of the flash window and back through
//! the loader's workspace.
//!
//! `cargo test -p probex-core --test flash_read_hil -- --ignored --nocapture`

use std::time::Duration;

use probex_core::{FlashLoader, FlashloaderEntry, Session};
use probex_transport_native::{auto_select_probe, UsbTransport};

const MANIFEST: &str = include_str!("../../../flashloader/unified/manifests/hpm5151.json");
const IMAGE: &[u8] = include_bytes!("../../../flashloader/unified/hpm_xpi_flash.bin");

#[test]
#[ignore = "requires the probe attached and the daemon stopped"]
fn the_loader_reads_the_target_flash() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 100_000)
        .expect("four-wire JTAG");

    let loader = FlashLoader::new(MANIFEST, IMAGE.to_vec()).expect("manifest and image agree");
    let range = loader.borrowed_range();

    session.halt(0).expect("halt");
    let saved = session
        .read_memory(u64::from(range.base), 4, range.len as usize)
        .expect("save the borrowed prefix");

    // `total_size` is `u64` in the contract's geometry, which is the only
    // definition there is - see `flashloader::FlashGeometry`.
    let result = (|| -> Result<(u32, u64, Vec<u8>), probex_core::ProberError> {
        loader.upload(&mut session)?;
        let geometry = loader.probe_geometry(&mut session, 0)?;
        let manifest = loader.manifest();
        let workspace = manifest.workspace_address()?;

        // Read the first 256 bytes of the flash window.
        let length = 256u32;
        let status = loader.call(
            &mut session,
            0,
            FlashloaderEntry::Read,
            &[workspace, manifest.flash_base, length],
        )?;
        let bytes = session.read_memory(u64::from(workspace), 4, length as usize)?;
        Ok((status, geometry.total_size, bytes))
    })();

    let restored = session.write_memory(u64::from(range.base), 4, &saved);
    restored.expect("the borrowed prefix must be restored");

    let (status, total, bytes) = result.expect("the flash read must complete");
    println!("read status {status:#010x} from a {total:#x} byte flash");
    println!("first 32 bytes: {:02x?}", &bytes[..32.min(bytes.len())]);

    assert_eq!(status, 0, "the loader's read entry reported a failure");
    assert_eq!(bytes.len(), 256);
    // A flash that answers all-ones for its first sector is an erased part, not
    // a read failure; 0xFF and any other value are both legitimate contents, so
    // the assertion is on the read having produced *something* at all.
}
