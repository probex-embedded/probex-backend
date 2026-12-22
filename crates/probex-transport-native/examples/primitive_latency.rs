// SPDX-License-Identifier: BSD-3-Clause
//! HPM5100 JTAG / cJTAG bench. Temporarily halt a running hart and restore it.
//! cargo run --release -p probex-core --example primitive_latency -- 001:89
use probex_transport_native::UsbTransport;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn check(ok: bool, msg: &str) -> Result<()> {
    if !ok {
        return Err(msg.to_owned().into());
    }
    Ok(())
}

fn sample(
    p: &mut UsbTransport,
    requests: &[Vec<u8>],
    expected: &[Vec<u8>],
    depth: usize,
    rounds: usize,
) -> Result<Value> {
    let mut us = Vec::new();
    let before = p.metrics.clone();

    for _ in 0..rounds {
        let mut replies = Vec::with_capacity(depth);
        let start = Instant::now();
        if depth == 1 {
            replies.push(p.exchange(1, &requests[0])?);
        } else {
            let jobs: Vec<_> = requests
                .iter()
                .cycle()
                .take(depth)
                .map(Vec::as_slice)
                .collect();
            replies = p.exchange_primitive_reads(&jobs)?;
        }
        us.push(start.elapsed().as_secs_f64() * 1e6);
        check(
            replies.len() == depth
                && replies
                    .iter()
                    .zip(expected.iter().cycle())
                    .all(|(a, b)| a == b),
            "primitive reply mismatch",
        )?;
    }
    us.sort_by(f64::total_cmp);
    let count = (depth * rounds) as f64;
    Ok(
        json!({"requests":count,"depth":depth,"median_window_us":us[rounds/2],
        "p95_window_us":us[(rounds*95).div_ceil(100)-1],"requests_s":count*1e6/us.iter().sum::<f64>(),
        "out_us_per_request":(p.metrics.usb_write_seconds_total-before.usb_write_seconds_total)*1e6/count,
        "in_us_per_request":(p.metrics.usb_read_seconds_total-before.usb_read_seconds_total)*1e6/count}),
    )
}

fn registers(p: &mut UsbTransport) -> Result<Vec<Vec<u8>>> {
    (0..32u8)
        .map(|i| Ok(p.exchange(1, &[16, 4, i, 0x10])?))
        .collect()
}

fn run(p: &mut UsbTransport, hz: u32) -> Result<Value> {
    let regs = registers(p)?;
    let mut gpr = vec![0x1c, 16, 0];
    let mut expect = vec![0x1c, 0, 16, 0];
    for (i, r) in regs.iter().take(16).enumerate() {
        gpr.extend([4, i as u8, 0x10]);
        expect.extend([0, 4]);
        expect.extend(&r[2..]);
    }
    let requests = vec![vec![3, 17, 0, 0, 0], vec![7], vec![16, 4, 0xb1, 7], gpr];
    let names = ["dmstatus", "hart", "dpc", "gpr16"];
    let mut responses = vec![];
    for q in &requests {
        responses.push(p.exchange(1, q)?);
    }
    check(
        responses[0].len() == 6
            && responses[1].len() == 11
            && responses[1][10] & 1 == 1
            && responses[0][2..] == responses[1][6..10]
            && responses[2].len() == 6
            && responses[3] == expect,
        "scalar reference or GPR preflight failed",
    )?;
    let mut result = json!({});
    let rounds = |depth| match hz {
        ..=500_000 => {
            if depth == 1 {
                7
            } else {
                3
            }
        }
        500_001..=5_000_000 => {
            if depth == 1 {
                21
            } else {
                5
            }
        }
        _ => {
            if depth == 1 {
                101
            } else {
                31
            }
        }
    };
    for (i, name) in names.into_iter().enumerate() {
        for depth in [1, 2, 16] {
            result[name][depth.to_string()] =
                sample(p, &requests[i..=i], &responses[i..=i], depth, rounds(depth))?;
        }
    }
    result["mixed"] = sample(p, &requests, &responses, 16, rounds(16))?;
    check(
        regs == registers(p)? && p.exchange(1, &requests[2])? == responses[2],
        "GPR or DPC changed",
    )?;
    Ok(result)
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let id = args.next().ok_or("pass the probe USB ID")?;
    let mode = match args.next().as_deref() {
        None | Some("jtag") => 1,
        Some("cjtag") => 2,
        _ => return Err("expected jtag or cjtag".into()),
    };
    let hz = args
        .next()
        .as_deref()
        .unwrap_or("50000000")
        .parse::<u32>()?;
    check(args.next().is_none() && hz != 0, "unexpected arguments")?;
    let mut p = UsbTransport::open(&id, Duration::from_secs(3))?;
    let hello = p.exchange(0, &[1, 2, 2, 0, 0xf4, 0x1f])?;
    check(hello.len() == 15 && hello[2] == 2, "unexpected HELLO")?;
    p.set_max_payload(u16::from_le_bytes(hello[5..7].try_into()?) as usize);
    p.set_session_nonce(u32::from_le_bytes(hello[7..11].try_into()?));
    let mut config = vec![0x21, mode, 0, 0, 0];
    config.extend(hz.to_le_bytes());
    let link = p.exchange(0, &config)?;
    check(
        link.len() == 14 && link[2] == mode && link[10..] == config[5..],
        "wrong JTAG clock",
    )?;
    let info = p.exchange(1, &[1])?;
    check(
        info.len() >= 21
            && info[13..17] == 0x1000563du32.to_le_bytes()
            && info[17..21] == 0x7071u32.to_le_bytes(),
        "wrong target",
    )?;
    p.exchange(1, &[5])?;
    let state = p.exchange(1, &[7])?;
    check(
        state.len() == 11 && matches!(state[10] & 3, 1 | 2),
        "unknown hart state",
    )?;
    let resume = state[10] & 2 != 0;
    let result = (|| {
        if resume {
            check(
                p.exchange(1, &[8])?.get(10).is_some_and(|b| b & 1 != 0),
                "halt failed",
            )?;
        }
        run(&mut p, hz)
    })();
    if resume {
        p.exchange(1, &[9])?;
    }
    check(
        p.exchange(1, &[7])?
            .get(10)
            .is_some_and(|b| b & 3 == state[10] & 3),
        "hart state not restored",
    )?;
    println!("{}", serde_json::to_string_pretty(&result?)?);
    Ok(())
}
