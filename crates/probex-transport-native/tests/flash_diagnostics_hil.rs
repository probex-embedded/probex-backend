// SPDX-License-Identifier: BSD-3-Clause

//! Probes for the flashloader's own behaviour, kept apart from the number.
//!
//! `flash_performance_hil` reports what a flash transaction costs; these report
//! *why*, and they exist because every attempt to explain a figure by reasoning
//! about it has been wrong here. They drive the loader entry points directly
//! rather than through `Session::flash`, which is the right shape for a probe -
//! it is asking what an entry does, not what the product does - and it is
//! exactly the shape that made the performance figure wrong three times when
//! the two lived in one file.
//!
//! What they established, in the order it was established:
//!
//! * a `Program` call costs about the same for 3328 bytes as for 13056, so the
//!   chunk size is the lever - it was `page_size * 16`, with the workspace
//!   three quarters idle;
//! * `erase` takes a range and issues BootROM block erases inside it, so one
//!   call per sector never reaches the block path;
//! * `verify_checksum` reads in 256-byte `rom_xpi_nor_read` calls from a fixed
//!   buffer, and shares the same flat per-call cost as everything else.
//!
//! `cargo test -p probex-core --test flash_diagnostics_hil -- --ignored --nocapture`

use std::time::{Duration, Instant};

use probex_core::{FlashLoader, FlashloaderEntry, Session};
use probex_transport_native::{auto_select_probe, UsbTransport};

const MANIFEST: &str = include_str!("../../../flashloader/unified/manifests/hpm5151.json");
const IMAGE: &[u8] = include_bytes!("../../../flashloader/unified/hpm_xpi_flash.bin");

/// Where the program phase's time goes, and therefore what could overlap.
///
/// The program loop is strictly serial: `write_memory` puts a chunk in the
/// loader's workspace, then `loader.call(Program, ...)` waits for the target to
/// write it. Nothing overlaps, so the phase costs *link + target* per chunk.
///
/// **Overlapping them is possible here and the firmware already has the
/// mechanism**: `riscv_debug_write_memory` tries system-bus access (SBA) before
/// falling back to the abstract command, and SBA does not need the hart halted
/// - so the host can fill the next buffer while the target programs the
///   current one. Whether that is worth doing is a question about the *split*,
///   which is what this measures: ping-pong turns `link + target` into
///   `max(link, target)`, so it buys `min(link, target)` per chunk and nothing
///   more.
///
/// It measures two chunk sizes, because the loop's chunk and the workspace's
/// capacity are different numbers and the gap between them is worth seeing.
#[test]
#[ignore = "writes target flash; requires the probe attached and the daemon stopped"]
fn the_program_phase_is_split_between_the_link_and_the_target() {
    const OFFSET: u64 = 0x2_0000;
    /// Enough runs that one scheduling hiccup does not set the figures.
    const ROUNDS: usize = 3;

    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");

    let loader = FlashLoader::new(MANIFEST, IMAGE.to_vec()).expect("manifest and image agree");
    let manifest = loader.manifest().clone();
    let address = u64::from(manifest.flash_base) + OFFSET;

    session.halt(0).expect("halt");
    let range = loader.borrowed_range();
    let saved = session
        .read_memory(u64::from(range.base), 4, range.len as usize)
        .expect("save the borrowed prefix");

    let result = (|| -> Result<(), probex_core::ProberError> {
        loader.upload(&mut session)?;
        let status = loader.call(&mut session, 0, FlashloaderEntry::Init, &[])?;
        assert_eq!(status, 0, "the loader could not bring the controller up");
        let workspace = manifest.workspace_address()?;
        loader.call(&mut session, 0, FlashloaderEntry::GetInfo, &[workspace])?;

        // Read the geometry the way `Session::flash` does: the loader writes
        // `hpm_flash_info_t` into the workspace, four little-endian words.
        let words = session.read_memory(u64::from(workspace), 4, 16)?;
        let mut fields = [0u32; 4];
        for (index, field) in fields.iter_mut().enumerate() {
            *field = u32::from_le_bytes([
                words[index * 4],
                words[index * 4 + 1],
                words[index * 4 + 2],
                words[index * 4 + 3],
            ]);
        }
        let geometry = probex_core::geometry_from_words(&fields);

        // **The loop's chunk is `page_size * 16`, and the workspace is bigger.**
        // That constant is what caps a transfer at 4 KiB when 13 KiB is
        // available, so both are measured.
        let loop_chunk = (geometry.page_size.max(1) as usize * 16)
            .min(manifest.workspace_size as usize)
            .max(4);
        // What the workspace actually holds, in whole pages.
        let fitted = (manifest.workspace_size as usize / geometry.page_size.max(1) as usize)
            * geometry.page_size.max(1) as usize;

        println!(
            "geometry: page {} B, sector {} B; workspace {} B",
            geometry.page_size, geometry.sector_size, manifest.workspace_size
        );
        println!("the loop's chunk is {loop_chunk} B; the workspace fits {fitted} B");

        // How much is programmed, in whole sectors: enough to show the
        // difference between chunk sizes without burning flash for a minute.
        let span = 4 * geometry.sector_size as usize;

        // **One pattern for the whole span, indexed by absolute offset.**
        // Keying it to the chunk would make the two configurations write
        // different bytes, and then a read-back could not be compared against
        // either.
        let expected: Vec<u8> = (0..span)
            .map(|i| ((i as u32).wrapping_mul(7) ^ 0x5A) as u8)
            .collect();

        for chunk in [loop_chunk, fitted] {
            /*
             * **Erase, then program, every round.**
             *
             * The first version of this re-programmed the same bytes over
             * themselves and reported 24.4 ms for both 4096 and 13056 bytes -
             * the same time for 3.2x the data, which cannot be right. Writing
             * the same pattern twice is not what a flash write is, and the
             * loader evidently does not spend the same time on the second one.
             *
             * So each round erases the range first, the way a real flash does,
             * and what is timed is programming into erased cells.
             */
            let mut best = Duration::MAX;
            let mut moves = 0usize;
            for _ in 0..ROUNDS {
                loader.call(
                    &mut session,
                    0,
                    FlashloaderEntry::Erase,
                    &[address as u32, span as u32],
                )?;

                let start = Instant::now();
                let mut written = 0usize;
                while written < span {
                    let this = chunk.min(span - written);
                    session.write_memory(
                        u64::from(workspace),
                        4,
                        &expected[written..written + this],
                    )?;
                    let status = loader.call(
                        &mut session,
                        0,
                        FlashloaderEntry::Program,
                        &[(address + written as u64) as u32, workspace, this as u32],
                    )?;
                    assert_eq!(status, 0, "programming {this} bytes at {written} failed");
                    written += this;
                }
                let elapsed = start.elapsed();
                best = best.min(elapsed);
                moves += 1;
            }

            /*
             * **Read it back before believing the number.**
             *
             * The cost of a `Program` call turned out to be roughly *per call*
             * rather than per byte - 26 ms for 4096 bytes and 26 ms for 13056 -
             * and a timing like that is also what a loader which quietly
             * programmed only the first page would produce. So the data is
             * checked, not assumed: a wrong-but-fast configuration is worse
             * than the slow one it replaced.
             */
            let back = session.read_memory(address, 4, span)?;
            assert_eq!(
                back, expected,
                "the {chunk}-byte configuration did not write what it was given, so its \
                 timing measures nothing"
            );

            let per_byte = |d: Duration| (span as f64 / 1024.0) / d.as_secs_f64();
            let calls = span.div_ceil(chunk);
            println!();
            println!("--- {chunk} B per call, {calls} call(s) for {span} B, best of {moves} ---");
            println!(
                "  {best:>12?}  = {:.1} KiB/s   (read back and compared)",
                per_byte(best)
            );
        }

        println!();
        println!("note: the target's own page-program time is the floor. Ping-pong removes the");
        println!("note: *smaller* of link and target from each chunk, and here the link is the");
        println!("note: small one - which is why chunk size, not overlap, is the lever that");
        println!("note: reaches the target's share.");

        loader.call(
            &mut session,
            0,
            FlashloaderEntry::Erase,
            &[address as u32, span as u32],
        )?;
        loader.call(&mut session, 0, FlashloaderEntry::Deinit, &[])?;
        Ok(())
    })();

    session
        .write_memory(u64::from(range.base), 4, &saved)
        .expect("restore the borrowed prefix");
    result.expect("the measurement must complete");
}

/// What the loader can do that this host never asks it to.
///
/// The unified blob exposes eleven entry points; this host calls five of them.
/// Three of the five it skips are performance entries that the loader is
/// already built for:
///
/// * **`erase` takes a range, not a sector.** `flash_erase` aligns a prefix,
///   then issues BootROM *block* erases for every complete block, then a
///   suffix. Calling it once per 4096-byte sector never reaches that path at
///   all - `left >= block_size` is false every time - so every erase is a
///   single sector plus a host round trip.
/// * **`verify_checksum` computes CRC-32 on the target.** Its own comment says
///   "without transferring the region back to the host", which is exactly what
///   this host does today: it pulls the flash back through the link to compare
///   it.
/// * `erase_chip` is the whole-device entry, a different operation rather than
///   a faster one, and out of scope here.
///
/// This measures the first two against what the host does now.
#[test]
#[ignore = "writes target flash; requires the probe attached and the daemon stopped"]
fn the_loader_can_erase_by_block_and_checksum_on_the_target() {
    const OFFSET: u64 = 0x4_0000;
    const ROUNDS: usize = 3;

    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");

    let loader = FlashLoader::new(MANIFEST, IMAGE.to_vec()).expect("manifest and image agree");
    let manifest = loader.manifest().clone();
    let address = u64::from(manifest.flash_base) + OFFSET;

    session.halt(0).expect("halt");
    let range = loader.borrowed_range();
    let saved = session
        .read_memory(u64::from(range.base), 4, range.len as usize)
        .expect("save the borrowed prefix");

    let result = (|| -> Result<(), probex_core::ProberError> {
        loader.upload(&mut session)?;
        let status = loader.call(&mut session, 0, FlashloaderEntry::Init, &[])?;
        assert_eq!(status, 0, "init failed");
        let workspace = manifest.workspace_address()?;
        loader.call(&mut session, 0, FlashloaderEntry::GetInfo, &[workspace])?;

        let words = session.read_memory(u64::from(workspace), 4, 16)?;
        let mut fields = [0u32; 4];
        for (index, field) in fields.iter_mut().enumerate() {
            *field = u32::from_le_bytes([
                words[index * 4],
                words[index * 4 + 1],
                words[index * 4 + 2],
                words[index * 4 + 3],
            ]);
        }
        let geometry = probex_core::geometry_from_words(&fields);
        let span = 16 * 1024u64;
        println!(
            "sector {} B, block {} B; erasing and verifying {span} B",
            geometry.sector_size, geometry.block_size
        );

        // ---- erase: one call per sector, versus one call for the range ----
        let per_sector = {
            let mut best = Duration::MAX;
            for _ in 0..ROUNDS {
                let start = Instant::now();
                let mut at = address;
                while at < address + span {
                    loader.call(
                        &mut session,
                        0,
                        FlashloaderEntry::Erase,
                        &[at as u32, geometry.sector_size],
                    )?;
                    at += u64::from(geometry.sector_size);
                }
                best = best.min(start.elapsed());
            }
            best
        };
        let whole_range = {
            let mut best = Duration::MAX;
            for _ in 0..ROUNDS {
                let start = Instant::now();
                loader.call(
                    &mut session,
                    0,
                    FlashloaderEntry::Erase,
                    &[address as u32, span as u32],
                )?;
                best = best.min(start.elapsed());
            }
            best
        };
        println!();
        println!("--- erase {span} B, best of {ROUNDS} ---");
        println!(
            "  one call per sector:  {per_sector:>12?}  = {:.1} KiB/s",
            (span as f64 / 1024.0) / per_sector.as_secs_f64()
        );
        println!(
            "  one call for the range: {whole_range:>10?}  = {:.1} KiB/s",
            (span as f64 / 1024.0) / whole_range.as_secs_f64()
        );

        // ---- verify: read back through the link, versus a target checksum ----
        let expected: Vec<u8> = (0..span)
            .map(|i| ((i as u32).wrapping_mul(7) ^ 0x5A) as u8)
            .collect();
        let mut written = 0usize;
        while written < span as usize {
            let this = (span as usize - written).min(13056);
            session.write_memory(u64::from(workspace), 4, &expected[written..written + this])?;
            loader.call(
                &mut session,
                0,
                FlashloaderEntry::Program,
                &[(address + written as u64) as u32, workspace, this as u32],
            )?;
            written += this;
        }

        let through_the_link = {
            let start = Instant::now();
            let back = session.read_memory(address, 4, span as usize)?;
            assert_eq!(back, expected, "the read-back is not what was written");
            start.elapsed()
        };

        /*
         * CRC-32/ISO-HDLC, the polynomial the loader's own comment names.
         *
         * **Two address forms, because the entry is inconsistent about which it
         * wants.** `flash_verify_checksum` range-checks `address` against
         * `device_info.size_in_kbytes << 10` - the device size, not the window
         * - which only makes sense for an offset *within* the flash. It then
         * hands that same value to `flash_read`, which adds `flash_base` to it
         * **only when `ROMAPI_SUPPORTS_HYBRIDXPI()`**, a runtime BootROM-version
         * check. So on a target where that is false - and this one reads
         * absolute addresses correctly through `flash_read`, so it is - the two
         * halves disagree: an absolute address is rejected by the range check,
         * and an offset passes it and is then read as an absolute address
         * somewhere else entirely.
         */
        let checksum_at = workspace + 64;
        let want = crc32(&expected);

        let absolute = loader.call(
            &mut session,
            0,
            FlashloaderEntry::VerifyChecksum,
            &[address as u32, span as u32, checksum_at],
        )?;
        println!();
        println!(
            "  verify_checksum with the absolute address {address:#010x}: status {absolute:#x}"
        );

        let offset_form = loader.call(
            &mut session,
            0,
            FlashloaderEntry::VerifyChecksum,
            &[OFFSET as u32, span as u32, checksum_at],
        )?;
        let offset_crc = if offset_form == 0 {
            let raw = session.read_memory(u64::from(checksum_at), 4, 4)?;
            Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
        } else {
            None
        };
        println!(
            "  verify_checksum with the offset {OFFSET:#x}: status {offset_form:#x}, crc {offset_crc:?}"
        );
        println!("  host CRC of what was written:      {want:#010x}");

        let target_crc = {
            let start = Instant::now();
            let status = loader.call(
                &mut session,
                0,
                FlashloaderEntry::VerifyChecksum,
                &[address as u32, span as u32, checksum_at],
            )?;
            let _ = status;
            start.elapsed()
        };
        // **Nothing is asserted about the CRC yet.** Whether this entry can
        // replace the read-back is the question the measurement is asking, and
        // the answer depends on the two address forms above rather than on what
        // the loader's comment says it does.
        // Repeated checksums over the same range, to separate the cost of the
        // read from whatever settles after a program.
        let repeat = {
            let start = Instant::now();
            for _ in 0..5 {
                loader.call(
                    &mut session,
                    0,
                    FlashloaderEntry::VerifyChecksum,
                    &[OFFSET as u32, span as u32, checksum_at],
                )?;
            }
            start.elapsed() / 5
        };
        println!();
        println!(
            "  target checksum, repeated:  {repeat:>10?}  = {:.1} KiB/s",
            (span as f64 / 1024.0) / repeat.as_secs_f64()
        );
        println!("--- verify {span} B ---");
        println!(
            "  read back over the link: {through_the_link:>10?}  = {:.1} KiB/s",
            (span as f64 / 1024.0) / through_the_link.as_secs_f64()
        );
        println!(
            "  target checksum:         {target_crc:>10?}  = {:.1} KiB/s",
            (span as f64 / 1024.0) / target_crc.as_secs_f64()
        );
        println!("  target checksum path measured at {target_crc:?} for the timing above");

        loader.call(
            &mut session,
            0,
            FlashloaderEntry::Erase,
            &[address as u32, span as u32],
        )?;
        loader.call(&mut session, 0, FlashloaderEntry::Deinit, &[])?;
        Ok(())
    })();

    session
        .write_memory(u64::from(range.base), 4, &saved)
        .expect("restore the borrowed prefix");
    result.expect("the measurement must complete");
}

/// CRC-32/ISO-HDLC: reflected `0xEDB88320`, initial and final XOR `0xFFFFFFFF`.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Why the target checksum is slow, and whether the flash can just be read.
///
/// `flash_verify_checksum` looks like the cheap way to verify - it sends one
/// word back instead of the whole image - and it measured at 660 KiB/s, which
/// is *slower* than pulling the same range back over SBA. The reason is in the
/// loader:
///
/// ```c
/// uint32_t checksum_buffer[64];           /* 256 bytes */
/// ...
/// if (chunk_size > sizeof(checksum_buffer)) chunk_size = sizeof(checksum_buffer);
/// stat = flash_read(flash_base, checksum_buffer, address + processed, chunk_size);
/// ```
///
/// So a 16 KiB range is **64 separate `rom_xpi_nor_read` calls**, and it is the
/// per-read overhead that costs, not the CRC and not the link. The buffer is a
/// fixed-size static in the loader, so no amount of host-side tuning changes
/// it.
///
/// **Reading the flash directly should be better, and it is also riskier.** The
/// flash is XIP-mapped at `flash_base`, so the host can read it with a plain
/// `read_memory` - one hop instead of flash -> loader buffer -> host. But that
/// path may be served from the target's XIP cache, and the loader only
/// "invalidates stale XIP cache state in `deinit`". A verify that reads a
/// cached copy of the *previous* contents would report a failed write as a
/// success, which is the worst thing a verify can do.
///
/// So this measures both and, more importantly, tests that: the range is read
/// *before* it is programmed, so the cache holds the old contents, and then
/// read again after. If the second read still shows the old contents, the fast
/// path is not usable until `deinit` and the checksum is the right answer after
/// all.
#[test]
#[ignore = "writes target flash; requires the probe attached and the daemon stopped"]
fn the_target_checksum_is_slow_and_the_xip_read_may_be_unsafe() {
    const OFFSET: u64 = 0x6_0000;
    const ROUNDS: usize = 5;

    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");

    let loader = FlashLoader::new(MANIFEST, IMAGE.to_vec()).expect("manifest and image agree");
    let manifest = loader.manifest().clone();
    let flash_base = u64::from(manifest.flash_base);
    let address = flash_base + OFFSET;
    let span = 16384u64;

    session.halt(0).expect("halt");
    let range = loader.borrowed_range();
    let saved = session
        .read_memory(u64::from(range.base), 4, range.len as usize)
        .expect("save the borrowed prefix");

    let result = (|| -> Result<(), probex_core::ProberError> {
        loader.upload(&mut session)?;
        assert_eq!(
            loader.call(&mut session, 0, FlashloaderEntry::Init, &[])?,
            0
        );
        let workspace = manifest.workspace_address()?;
        loader.call(&mut session, 0, FlashloaderEntry::GetInfo, &[workspace])?;

        let blank = vec![0xFFu8; span as usize];
        let pattern: Vec<u8> = (0..span)
            .map(|i| ((i as u32).wrapping_mul(7) ^ 0x5A) as u8)
            .collect();

        // ---- the stale-cache question ----
        loader.call(
            &mut session,
            0,
            FlashloaderEntry::Erase,
            &[address as u32, span as u32],
        )?;

        // Read it while it is blank. This is what puts the *old* contents in
        // whatever cache the XIP path has.
        let before = session.read_memory(address, 4, span as usize)?;
        assert_eq!(before, blank, "the erase did not leave the range blank");

        // Program over it, without any read in between.
        let mut written = 0usize;
        while written < span as usize {
            let this = (span as usize - written).min(13056);
            session.write_memory(u64::from(workspace), 4, &pattern[written..written + this])?;
            loader.call(
                &mut session,
                0,
                FlashloaderEntry::Program,
                &[(address + written as u64) as u32, workspace, this as u32],
            )?;
            written += this;
        }

        let after = session.read_memory(address, 4, span as usize)?;
        let coherent = after == pattern;
        println!();
        println!("--- is a direct read of the flash coherent right after programming? ---");
        if coherent {
            println!("  yes: the read shows what was just programmed, not the erased image");
        } else {
            let first = after
                .iter()
                .zip(&pattern)
                .position(|(got, want)| got != want)
                .unwrap_or(0);
            println!(
                "  NO: byte {first} reads {:#04x} where {:#04x} was programmed - the read is \\
                 served from a stale cache",
                after[first], pattern[first]
            );
        }

        // ---- and the throughput of each ----
        let checksum_at = workspace + 64;
        let checksum = {
            let start = Instant::now();
            for _ in 0..ROUNDS {
                let status = loader.call(
                    &mut session,
                    0,
                    FlashloaderEntry::VerifyChecksum,
                    &[OFFSET as u32, span as u32, checksum_at],
                )?;
                assert_eq!(status, 0, "the target checksum failed");
            }
            start.elapsed() / ROUNDS as u32
        };
        let direct = {
            let start = Instant::now();
            for _ in 0..ROUNDS {
                let back = session.read_memory(address, 4, span as usize)?;
                assert_eq!(back, pattern);
            }
            start.elapsed() / ROUNDS as u32
        };
        let via_loader = {
            let start = Instant::now();
            for _ in 0..ROUNDS {
                let status = loader.call(
                    &mut session,
                    0,
                    FlashloaderEntry::Read,
                    &[workspace, address as u32, span as u32],
                )?;
                assert_eq!(status, 0);
                let back = session.read_memory(u64::from(workspace), 4, span as usize)?;
                assert_eq!(back, pattern);
            }
            start.elapsed() / ROUNDS as u32
        };

        // What the product actually does today: one checksum per `chunk`, and
        // the chunk is sized for the *program* phase.
        let chunked = {
            let start = Instant::now();
            let mut done = 0u64;
            while done < span {
                let this = (span - done).min(13056);
                let status = loader.call(
                    &mut session,
                    0,
                    FlashloaderEntry::VerifyChecksum,
                    &[(OFFSET + done) as u32, this as u32, checksum_at],
                )?;
                assert_eq!(status, 0);
                done += this;
            }
            start.elapsed()
        };
        let one_call = {
            let start = Instant::now();
            let status = loader.call(
                &mut session,
                0,
                FlashloaderEntry::VerifyChecksum,
                &[OFFSET as u32, span as u32, checksum_at],
            )?;
            assert_eq!(status, 0);
            start.elapsed()
        };
        println!();
        println!("--- checksum, the product's chunking versus one call ---");
        println!(
            "  two calls (chunk 13056):  {chunked:>12?}  = {:>7.1} KiB/s",
            (span as f64 / 1024.0) / chunked.as_secs_f64()
        );
        println!(
            "  one call for the range:  {one_call:>12?}  = {:>7.1} KiB/s",
            (span as f64 / 1024.0) / one_call.as_secs_f64()
        );

        /*
         * **How the per-call cost scales, at a size worth choosing a unit for.**
         *
         * The 16 KiB figures above say one call beats two, but not where to
         * stop. A 1 MiB image verified in 64 KiB units is sixteen calls, and if
         * each carries a floor then the unit is the thing to raise. So the same
         * range is checksummed as one 64 KiB call and as four of 16 KiB, over
         * flash that is only erased - a checksum does not care what it reads,
         * and this needs no program phase to set up.
         */
        let big = 256 * 1024u64;
        loader.call(
            &mut session,
            0,
            FlashloaderEntry::Erase,
            &[(address + span) as u32, big as u32],
        )?;
        let at = address + span;
        let one_big = {
            let start = Instant::now();
            loader.call(
                &mut session,
                0,
                FlashloaderEntry::VerifyChecksum,
                &[(at - flash_base) as u32, big as u32, checksum_at],
            )?;
            start.elapsed()
        };
        let four_small = {
            let start = Instant::now();
            for index in 0..16u64 {
                loader.call(
                    &mut session,
                    0,
                    FlashloaderEntry::VerifyChecksum,
                    &[
                        ((at - flash_base) + index * big / 16) as u32,
                        (big / 16) as u32,
                        checksum_at,
                    ],
                )?;
            }
            start.elapsed()
        };
        println!();
        println!("--- checksum over {big} B: one call versus sixteen ---");
        println!(
            "  one 256 KiB call:  {one_big:>12?}  = {:>7.1} KiB/s",
            (big as f64 / 1024.0) / one_big.as_secs_f64()
        );
        println!(
            "  sixteen 16 KiB calls: {four_small:>11?}  = {:>7.1} KiB/s",
            (big as f64 / 1024.0) / four_small.as_secs_f64()
        );

        /*
         * **How much of that is fixed, and how much is per byte.**
         *
         * If a call costs the same for 4 bytes as for 64 KiB then the cost is
         * the *entry*, not the work, and every phase's throughput is really a
         * statement about how many calls it makes. That would also explain why
         * `GetInfo` - which touches no flash at all - measured ten times faster.
         */
        println!();
        println!("--- one checksum call, by size ---");
        for size in [4u64, 256, 4096, 16384, 65536, 262_144] {
            let best = (0..3)
                .map(|_| {
                    let start = Instant::now();
                    let status = loader
                        .call(
                            &mut session,
                            0,
                            FlashloaderEntry::VerifyChecksum,
                            &[(at - flash_base) as u32, size as u32, checksum_at],
                        )
                        .expect("checksum");
                    assert_eq!(status, 0);
                    start.elapsed()
                })
                .min()
                .unwrap();
            println!(
                "  {size:>6} B: {best:>12?}  = {:>8.1} KiB/s",
                (size as f64 / 1024.0) / best.as_secs_f64()
            );
        }
        let no_flash = {
            (0..3)
                .map(|_| {
                    let start = Instant::now();
                    loader
                        .call(&mut session, 0, FlashloaderEntry::GetInfo, &[workspace])
                        .expect("info");
                    start.elapsed()
                })
                .min()
                .unwrap()
        };
        println!("  GetInfo (touches no flash): {no_flash:?}");

        let rate = |d: Duration| (span as f64 / 1024.0) / d.as_secs_f64();
        println!();
        println!("--- reading {span} B back, best-effort average of {ROUNDS} ---");
        println!(
            "  target checksum (256 B reads): {checksum:>12?}  = {:>7.1} KiB/s",
            rate(checksum)
        );
        println!(
            "  direct SBA read of the flash:  {direct:>12?}  = {:>7.1} KiB/s",
            rate(direct)
        );
        println!(
            "  loader `read` + workspace:     {via_loader:>12?}  = {:>7.1} KiB/s",
            rate(via_loader)
        );
        println!("  (the checksum sends one word back; the other two move the whole range)");

        loader.call(
            &mut session,
            0,
            FlashloaderEntry::Erase,
            &[address as u32, span as u32],
        )?;
        loader.call(&mut session, 0, FlashloaderEntry::Deinit, &[])?;
        Ok(())
    })();

    session
        .write_memory(u64::from(range.base), 4, &saved)
        .expect("restore the borrowed prefix");
    result.expect("the measurement must complete");
}
