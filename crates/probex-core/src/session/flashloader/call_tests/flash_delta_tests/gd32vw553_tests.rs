// SPDX-License-Identifier: BSD-3-Clause
//! Run the normal host programming transaction with modeled loader entries.

use super::*;

const BASE: u64 = 0x0800_0000;
const PAGE: u32 = 4096;
const WORKSPACE: u32 = 0x2000_1000;
const OBSTAT: usize = 0x4002_201c;
const OBR: usize = 0x4002_2040;
const WRP0: usize = 0x4002_2048;
const WRP1: usize = 0x4002_204c;

fn target(name: &str, wire: u8) -> (Session, Arc<Mutex<Model>>) {
    let part = Gd32vw553Flash::for_part(name).unwrap();
    let loader = Loader::with_bundled_image(&part.manifest_reference()).unwrap();
    let (mut session, model) = session_with_loader(loader, false);
    let info = session.interface_info.as_mut().unwrap();
    info.transport = wire;
    info.idcode = 0x1030_7a6d;
    session.configured_transport = Some((wire, 1_000_000));
    {
        let mut state = model.lock().unwrap();
        state.mmio = [(OBSTAT, 0), (OBR, 0x200), (WRP0, 0x3ff), (WRP1, 0x3ff)].into();
        state.ram_base = 0x2000_0000;
        state.ram.fill(0x6c);
        state.registers.insert(REG_PC, 0x0800_2340);
        state.registers.insert(REG_SP, 0x2004_8000);
        state.geometry = [part.size(), PAGE, PAGE, PAGE];
        state
            .flash
            .as_mut()
            .unwrap()
            .bytes
            .resize(part.size() as usize, 0xa5);
    }
    (session, model)
}

fn assert_restored(state: &Model) {
    assert!(state.ram.iter().all(|&byte| byte == 0x6c));
    assert_eq!(state.registers[&REG_PC], 0x0800_2340);
    assert_eq!(state.registers[&REG_SP], 0x2004_8000);
    assert_eq!(state.registers[&CSR_MSTATUS], 0x20008);
}

#[test]
fn unaligned_write_preserves_and_verifies_both_pages_and_returns_sram() {
    for (name, wire, capacity) in [
        ("GD32VW553KIQ6", 1, 0x20_0000),
        ("GD32VW553HMQ7", 2, 0x40_0000),
    ] {
        let (mut session, model) = target(name, wire);
        let first = capacity - 2 * PAGE;
        let last = capacity - PAGE;
        let start = last as usize - 3;
        let image = [0x01, 0x02, 0xff, 0x80, 0x55, 0x00, 0x23];
        let mut expected = vec![0xa5; capacity as usize];
        expected[first as usize..last as usize].fill(0xc3);
        model
            .lock()
            .unwrap()
            .flash
            .as_mut()
            .unwrap()
            .bytes
            .copy_from_slice(&expected);
        expected[start..start + image.len()].copy_from_slice(&image);
        let mut done = false;
        let report = session
            .flash(&image, BASE + start as u64, true, |phase, _, _| {
                if phase == FlashPhase::Execute {
                    // Simulate use of the last byte of the loader's stack.
                    model.lock().unwrap().ram[0x23ff] ^= 1;
                } else if phase == FlashPhase::Done {
                    assert_restored(&model.lock().unwrap());
                    done = true;
                }
            })
            .unwrap()
            .unwrap();
        assert!(done && report.mismatches.is_empty());
        assert_eq!(report.total_bytes, image.len());
        let state = model.lock().unwrap();
        let flash = state.flash.as_ref().unwrap();
        assert!(flash.bytes == expected);
        let calls = &flash.calls;
        assert_eq!(
            calls.iter().map(|c| c.0).collect::<Vec<_>>(),
            [
                Entry::Init,
                Entry::GetInfo,
                Entry::Read,
                Entry::Read,
                Entry::Erase,
                Entry::Program,
                Entry::Program,
                Entry::Read,
                Entry::Read,
                Entry::Deinit,
            ]
        );
        assert_eq!(calls[0].1[0], capacity);
        assert_eq!(calls[1].1[0], WORKSPACE);
        assert_eq!(calls[4].1[..2], [first, 2 * PAGE]);
        for (i, offset) in [first, last].into_iter().enumerate() {
            assert_eq!(calls[2 + i].1[..3], [WORKSPACE, offset, PAGE]);
            assert_eq!(calls[5 + i].1[..3], [offset, WORKSPACE, PAGE]);
            assert_eq!(calls[7 + i].1[..3], [WORKSPACE, offset, PAGE]);
        }
    }
}

#[test]
fn verification_reports_corruption_outside_the_payload() {
    let (mut session, model) = target("GD32VW553HIQ7", 1);
    let mut completed = false;
    let report = session
        .flash(&[1, 2], BASE + 4095, true, |phase, done, _| {
            completed |= phase == FlashPhase::Done;
            if phase == FlashPhase::Verify && done == 0 {
                model.lock().unwrap().flash.as_mut().unwrap().bytes[8191] ^= 1;
            }
        })
        .unwrap()
        .unwrap();
    assert_eq!(report.mismatches.len(), 1);
    assert!(!completed, "corrupt readback must not report completion");
    let mismatch = &report.mismatches[0];
    assert_eq!(
        (mismatch.addr, mismatch.expected, mismatch.actual),
        (BASE + 8191, 0xa5, 0xa4)
    );
    assert_restored(&model.lock().unwrap());
}

#[test]
fn identity_and_read_protection_reject_before_sram_and_write_protection_before_erase() {
    for (idcode, obstat, obr, wrp1, reason) in [
        (0x7900_07a3, 0, 0x200, 0x3ff, "DTM"),
        (0x1030_7a6d, 2, 0x200, 0x3ff, "read protection"),
        (0x1030_7a6d, 0, 0, 0x3ff, "hardware watchdog"),
        (0x1030_7a6d, 0, 0x200, (9 << 16) | 9, "protected region"),
    ] {
        let (mut session, model) = target("GD32VW553KMQ7", 2);
        session.interface_info.as_mut().unwrap().idcode = idcode;
        model
            .lock()
            .unwrap()
            .mmio
            .extend([(OBSTAT, obstat), (OBR, obr), (WRP1, wrp1)]);
        // Protected page 9 must also prevent erasing the preceding page.
        let err = session
            .flash(&[1, 2], BASE + 9 * 4096 - 1, true, |_, _, _| {})
            .unwrap_err();
        assert!(err.to_string().contains(reason), "{err}");
        let state = model.lock().unwrap();
        let flash = state.flash.as_ref().unwrap();
        if wrp1 == 0x3ff {
            assert!(flash.calls.is_empty());
            assert!(!state.frames.iter().any(|p| p[0] == 0x13));
        } else {
            assert_eq!(
                flash.calls.iter().map(|c| c.0).collect::<Vec<_>>(),
                [Entry::Init, Entry::GetInfo, Entry::Deinit,]
            );
        }
        assert!(flash.bytes.iter().all(|&b| b == 0xa5));
        assert_restored(&state);
    }
}
