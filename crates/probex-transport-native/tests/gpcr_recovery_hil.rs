// SPDX-License-Identifier: BSD-3-Clause

//! **The GPCR soft reset, and what it cannot do.**
//!
//! This is the one mechanism of §3.5's five that does not touch the RISC-V
//! debug module on the wire: it addresses HPM's private TAP. CONTRACTS.md calls
//! it "恢复用" - the recovery path - and it is reached for when the DM has
//! stopped answering, because `ndm`, `hart` and the register-write resets all
//! need a live DM and the probe exposes no SRST or TRST line to fall back on
//! (`hpm_prober.c`: "HPM Prober does not currently expose SRST or TRST; reset
//! request ignored").
//!
//! **It does not recover a wedged debug module, and this fixture is how that
//! was established.** `firmware/src/target/riscv_debug.c` opens
//! `riscv_debug_gpcr_assert` with `refresh_dm_info()` and
//! `wait_abstract_idle()` - both DMI transactions - and returns before the
//! first private-TAP shift if either fails. Against a target whose DM has
//! stopped answering, the whole transaction comes back
//! `operation status 5` (`PROBER_STATUS_TIMEOUT`) and the SoC is untouched.
//!
//! So the recovery path is gated behind the thing it exists to bypass. What
//! this fixture does prove is that the geometry is right: with it, the firmware
//! accepts the mechanism and reports an operation result, where without it the
//! same request comes back `PROBER_STATUS_INVALID_ARGUMENT` before anything is
//! attempted.
//!
//! **Not a gate; a bench fixture.** It resets a target, so it has nothing to
//! assert beyond what the transaction answered.
//!
//! `cargo test -p probex-core --test gpcr_recovery_hil -- --ignored --nocapture`

use std::time::Duration;

use probex_core::{GpcrGeometry, ResetDelay, ResetKind, ResetRequest, Session};
use probex_transport_native::{auto_select_probe, UsbTransport};

/// The HPM5100 family's private-TAP geometry, from the qualified profile
/// (`hpm-private-jtag-common.json`): a 5-bit IR, `inst_addr`/`inst_data` 24 and
/// 25, a 16-bit GPCR address, and the soft-reset control at address 1, bit 31.
///
/// **HPM6800 and HPM6P00 extend the same profile and override none of it**, so
/// these six numbers are the same three boards' worth of geometry.
fn hpm5100_gpcr() -> GpcrGeometry {
    GpcrGeometry {
        ir_addr: 24,
        ir_data: 25,
        ir_bits: 5,
        address_bits: 16,
        address: 1,
        mask: 0x8000_0000,
    }
}

#[test]
#[ignore = "resets the target; requires the probe attached and the daemon stopped"]
fn a_wedged_debug_module_can_be_reset_through_the_private_tap() {
    let probe = auto_select_probe().expect("a probe must be attached");
    let transport = UsbTransport::open(&probe.id, Duration::from_secs(5)).expect("open the probe");
    let mut session = Session::new(Box::new(transport));
    session.init().expect("HELLO");
    session
        .configure_transport(1, 30_000_000)
        .expect("four-wire JTAG");

    let request = ResetRequest {
        kind: ResetKind::Soft,
        // Not `halt`: a mechanism that cannot carry the halt flag refuses the
        // request outright, and halting is what the dead DM was being asked to
        // do in the first place.
        halt: false,
        delay: ResetDelay {
            min_ms: 0,
            default_ms: 10,
            max_ms: 1_000,
        },
        writes: Vec::new(),
        gpcr: Some(hpm5100_gpcr()),
    };

    // **Reported rather than asserted.** On a healthy target this resets it; on
    // a wedged one it reports the firmware's own status, which is the finding
    // the module header records. Panicking on the second would make the fixture
    // red exactly when it is most informative.
    match session.reset(0, &request) {
        Ok(outcome) => println!(
            "GPCR soft reset accepted: mechanism {:?}, halted {}, hart {}",
            outcome.mechanism_used, outcome.halted, outcome.hart_index
        ),
        Err(error) => println!("GPCR soft reset refused: {error}"),
    }

    // **The session is stale from here**: the SoC underneath it has been
    // through a reset. Dropping it would send a shutdown the target may not
    // answer, which is the state this fixture exists to leave behind.
    std::mem::forget(session);
}
