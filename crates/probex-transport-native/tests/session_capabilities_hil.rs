// SPDX-License-Identifier: BSD-3-Clause
//! Run with PROBEX_HIL_PROBE=BUS:ADDR on an idle probe.
//! cargo test -p probex-transport-native --test session_capabilities_hil -- --ignored --nocapture --test-threads=1
use probex_core::{CsrOperation, FirmwareStatus, ProberError, Session, SwoCommand};
use probex_transport_native::UsbTransport;
use std::{env, time::Duration};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn connect() -> Result<Session> {
    let probe = env::var("PROBEX_HIL_PROBE")?;
    let mut s = Session::new(Box::new(UsbTransport::open(
        &probe,
        Duration::from_secs(3),
    )?));
    let hello = s.init()?;
    assert_eq!(hello.major, 2);
    assert!(s.interface_info().is_none());
    let links = s.enumerate_jtag()?;
    let fw = s.firmware_info()?;
    println!(
        "{probe} {} {} {} HELLO {}.{} RV {:?} SWD {} ARM JTAG {}",
        fw.profile_name,
        fw.version,
        fw.git_sha,
        hello.major,
        hello.minor,
        links.available_transports,
        links.arm_swd.is_some(),
        links.arm_jtag.is_some()
    );
    Ok(s)
}

#[test]
#[ignore = "requires an idle ProbeX with 1 MHz JTAG"]
fn probe_control_and_link_lifetime() -> Result<()> {
    let mut s = connect()?;
    let nonce = s.probe_session_nonce()?;
    let limits = s.probe_limits()?;
    assert!(limits.request_bytes > 0 && limits.response_bytes > 0);
    println!("limits {limits:?}");
    match s.probe_fault_record(false) {
        Ok(record) => println!("fault record present {}", record.is_some()),
        Err(ProberError::FirmwareError {
            status: FirmwareStatus::UnsupportedOpcode | FirmwareStatus::Unavailable,
            ..
        }) => println!("fault record unavailable"),
        Err(e) => return Err(e.into()),
    }
    let swo = s.arm_swo_capabilities()?;
    println!(
        "SWO {swo:?}, GPIO instances {}",
        s.gpio_capabilities()?.len()
    );
    println!("configuring JTAG pins");
    s.configure_transport_pins(1, 1_000_000)?;
    assert!(s.transport_status()?.configured);
    assert!(
        matches!(s.arm_swo(SwoCommand::Start{baud:2_000_000}),Err(ProberError::Protocol(message)) if message.contains("JTAG"))
    );
    println!("repeating HELLO");
    s.init()?;
    println!("checking new session");
    assert_ne!(nonce, s.probe_session_nonce()?);
    assert!(!s.transport_status()?.configured);
    assert!(matches!(
        s.jtag_transfer(0, 0, 6),
        Err(ProberError::Protocol(_))
    ));
    println!("rechecking SWO");
    assert_eq!(s.arm_swo_capabilities()?.is_some(), swo.is_some());
    println!("configuring JTAG pins");
    s.configure_transport_pins(1, 1_000_000)?;
    println!("releasing pins");
    s.release_transport()?;
    assert!(!s.transport_status()?.configured);
    assert!(s.interface_info().is_none());
    assert!(matches!(
        s.csr_batch(&[CsrOperation::Read(0x300)]),
        Err(ProberError::NotInitialized)
    ));
    for _ in 0..20 {
        let nonce = s.probe_session_nonce()?;
        s.reset_session()?;
        assert_ne!(nonce, s.probe_session_nonce()?);
        assert!(!s.transport_status()?.configured);
    }
    println!("20 reset/HELLO cycles passed");
    Ok(())
}

#[test]
#[ignore = "ProbeX OB with the 0x1000563d target and readable SRAM"]
fn ob_batch_read_and_reconnect() -> Result<()> {
    let mut s = connect()?;
    if s.firmware_info()?.profile_name != "probex_ob" {
        return Err("requires ProbeX OB".into());
    }
    let result = (|| -> Result<()> {
        s.configure_transport(1, 10_000_000)?;
        let info = s.interface_info().ok_or("missing interface")?;
        println!(
            "target {:#x}, capabilities {:#x}",
            info.idcode,
            info.capability_mask()
        );
        assert_eq!(info.idcode, 0x1000_563d);
        let before = s.hart_state(0)?;
        let address = 0x0021_fff0;
        let words = s.read_ram_words_sba(&[address, address + 4])?;
        let items = [(u64::from(address), 4), (u64::from(address + 4), 4)];
        let data = s
            .try_read_memory_batch(&items, true)?
            .ok_or("no batch support")?;
        assert_eq!(
            data,
            words
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<_>>()
        );
        s.reset_session()?;
        assert!(s.transport_status()?.configured);
        assert_eq!(
            s.interface_info().ok_or("not reconnected")?.idcode,
            0x1000_563d
        );
        let after = s.hart_state(0)?;
        assert_eq!(
            (before.running, before.halted),
            (after.running, after.halted)
        );
        println!(
            "two SRAM words matched, hart running={} halted={}",
            after.running, after.halted
        );
        Ok(())
    })();
    let release = s.release_transport();
    result?;
    release?;
    Ok(())
}

// Same HPM5100EVK fixture and DLM scratch area as probex_ob_progbuf_hil.
// Keep assertions outside the interval in which the hart is halted.
#[test]
#[ignore = "requires the dedicated running HPM5100EVK XIP fixture on ProbeX OB"]
fn ob_fill_and_batch_write_restore_scratch() -> Result<()> {
    use probex_proto::MemoryReadMethod::Sba;
    const BASE: u64 = 0x0020_2000;
    let mut s = connect()?;
    if s.firmware_info()?.profile_name != "probex_ob" {
        return Err("requires ProbeX OB".into());
    }
    s.configure_transport(1, 8_000_000)?;
    if !s.interface_info().is_some_and(|i| {
        i.idcode == 0x1000_563d && i.capabilities & probex_core::CAP_MEMORY_BATCH != 0
    }) || s.read_memory_via(0x2001_ff00, 4, 4, Sba)? != 0x5601_0400_u32.to_le_bytes()
        || !s.hart_state(0)?.running
    {
        return Err("expected a running HPM5100EVK with batch support".into());
    }
    s.halt(0)?;
    let snapshot = (|| -> Result<_> {
        let pc = s.read_register(0x7b1, 4)?;
        if !(0x8000_0000..0x8010_0000).contains(&pc) {
            return Err("expected XIP execution".into());
        }
        Ok((pc, s.read_memory_via(BASE, 4, 16, Sba)?))
    })();
    let (pc, backup) = match snapshot {
        Ok(v) => v,
        Err(e) => {
            s.resume(0)?;
            s.release_transport()?;
            return Err(e);
        }
    };
    let outcome = (|| -> Result<()> {
        let pattern = [0x3c, 0x5a, 0x73, 0x18];
        if s.try_fill_memory(BASE, &pattern, 4, true)? != Some(4)
            || s.read_memory_via(BASE, 4, 16, Sba)? != pattern.repeat(4)
        {
            return Err("fill verification failed".into());
        }
        let writes: &[(u64, &[u8])] = &[(BASE, &[1, 2, 3, 4]), (BASE + 8, &[5, 6, 7, 8])];
        let mut expected = pattern.repeat(4);
        expected[..4].copy_from_slice(writes[0].1);
        expected[8..12].copy_from_slice(writes[1].1);
        if s.try_write_memory_batch(writes, true)? != Some(2)
            || s.read_memory_via(BASE, 4, 16, Sba)? != expected
        {
            return Err("batch write verification failed".into());
        }
        Ok(())
    })();
    s.write_memory_via(BASE, 4, &backup, Sba)?;
    if s.read_memory_via(BASE, 4, 16, Sba)? != backup || s.read_register(0x7b1, 4)? != pc {
        return Err("scratch or PC mismatch, leaving target halted".into());
    }
    s.resume(0)?;
    let running = s.hart_state(0)?.running;
    s.release_transport()?;
    assert!(running);
    println!("16 bytes restored, PC unchanged, hart resumed");
    outcome
}
