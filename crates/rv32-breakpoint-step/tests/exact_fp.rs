use rv32_breakpoint_step::{plan_exact_fp, prototype::FpOperand, Error};
fn w(f7: u32, f3: u32, r2: u32, rd: u32) -> u32 {
    f7 << 25 | r2 << 20 | 1 << 15 | f3 << 12 | rd << 7 | 0x53
}
fn eval(ins: u32, a: u64, b: u64, fcsr: u32) -> rv32_breakpoint_step::FpEffect {
    let mut f = [0; 32];
    f[1] = a;
    f[2] = b;
    plan_exact_fp(ins, &[0; 32], &f, 64, fcsr, 0x2000)
        .unwrap()
        .unwrap()
}
#[test]
fn signs_min_max_nan_and_signed_zero() {
    let plus = 0xffffffff00000000;
    let minus = 0xffffffff80000000;
    let qnan = 0xffffffff7fc00001;
    let snan = 0xffffffff7f800001;
    let one = 0xffffffff3f800000;
    for (f3, result) in [(0, minus), (1, plus), (2, minus)] {
        assert_eq!(eval(w(0x10, f3, 2, 3), plus, minus, 0).value, result);
    }
    assert_eq!(eval(w(0x14, 0, 2, 3), plus, minus, 0).value, minus);
    assert_eq!(eval(w(0x14, 1, 2, 3), plus, minus, 0).value, plus);
    let v = eval(w(0x14, 0, 2, 3), snan, one, 1);
    assert_eq!(v.value, one);
    assert_eq!(v.fcsr, 17);
    let v = eval(w(0x14, 0, 2, 3), qnan, snan, 0);
    assert_eq!(v.value, 0xffffffff7fc00000);
    assert_eq!(v.fcsr, 16);
}
#[test]
fn compare_classify_and_x0_flags() {
    let one = 0xffffffff3f800000;
    let two = 0xffffffff40000000;
    let qnan = 0xffffffff7fc00001;
    let snan = 0xffffffff7f800001;
    for (f3, expected) in [(2, 0), (1, 1), (0, 1)] {
        assert_eq!(eval(w(0x50, f3, 2, 3), one, two, 0).value, expected);
    }
    assert_eq!(eval(w(0x50, 2, 2, 3), qnan, one, 0).fcsr, 0);
    assert_eq!(eval(w(0x50, 1, 2, 3), qnan, one, 0).fcsr, 16);
    assert_eq!(eval(w(0x50, 2, 2, 0), snan, one, 1).fcsr, 17);
    let patterns = [
        0xff800000, 0xbf800000, 0x80000001, 0x80000000, 0, 1, 0x3f800000, 0x7f800000, 0x7f800001,
        0x7fc00001,
    ];
    for (i, x) in patterns.into_iter().enumerate() {
        let e = eval(w(0x70, 1, 0, 3), 0xffffffff00000000 | x, 0, 0);
        assert_eq!(e.value, 1 << i);
        assert!(!e.dirty);
    }
    assert_eq!(eval(w(0x70, 1, 0, 3), 0x3f800000, 0, 0).value, 1 << 9);
}
#[test]
fn conversions_rounding_saturation_subnormal_and_fcsr() {
    let a = 0xffffffff3fc00000; // +1.5
    for (rm, expected) in [(0, 2), (1, 1), (2, 1), (3, 2), (4, 2)] {
        let e = eval(w(0x60, rm, 0, 3), a, 0, 0);
        assert_eq!(e.value, expected);
        assert_eq!(e.fcsr, 1);
    }
    let neg = 0xffffffffbf400000; // -0.75: unsigned round-toward-zero valid, down invalid
    assert_eq!(eval(w(0x60, 1, 1, 3), neg, 0, 0).value, 0);
    let v = eval(w(0x60, 2, 1, 3), neg, 0, 0);
    assert_eq!(v.value, 0);
    assert_eq!(v.fcsr, 16);
    let v = eval(w(0x60, 0, 0, 3), 0xffffffff7fc00000, 0, 0);
    assert_eq!(v.value, 0x7fffffff);
    assert_eq!(v.fcsr, 16);
    let v = eval(w(0x20, 0, 1, 3), 0x380fffffe0000000, 0, 0);
    assert_eq!(v.value, 0xffffffff00800000);
    assert_eq!(v.fcsr, 3);
    let v = eval(w(0x21, 0, 0, 3), 0xffffffff00000001, 0, 0);
    assert_eq!(v.value, 0x36a0000000000000);
    let mut regs = [0; 32];
    regs[1] = 0x01000001;
    let e = plan_exact_fp(w(0x68, 3, 0, 3), &regs, &[0; 32], 64, 0, 0x2000)
        .unwrap()
        .unwrap();
    assert_eq!(e.value, 0xffffffff4b800001);
    assert_eq!(e.fcsr, 1);
    assert_eq!(
        plan_exact_fp(w(0x60, 7, 0, 3), &regs, &[0; 32], 64, 7 << 5, 0x2000),
        Err(Error::IllegalInstruction)
    );
    assert_eq!(
        plan_exact_fp(w(0, 0, 2, 3), &regs, &[0; 32], 64, 0, 0x2000)
            .unwrap()
            .unwrap()
            .value,
        0xffffffff7fc00000
    );
    assert_eq!(
        eval(w(0x70, 0, 0, 3), 0x3f800000, 0, 0).destination,
        FpOperand::Integer(3)
    );
}

#[test]
fn softfloat_concurrent_rounding_and_flags_are_isolated() {
    use std::sync::{Arc, Barrier};
    let barrier = Arc::new(Barrier::new(12));
    let workers: Vec<_> = (0..12)
        .map(|i| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let mut f = [0u64; 32];
                let (ins, expected, flags) = match i % 4 {
                    0 => {
                        f[1] = 0xffffffff3f800000;
                        f[2] = 0xffffffff33800000;
                        (w(0, 0, 2, 3), 0xffffffff3f800000, 1)
                    }
                    1 => {
                        f[1] = 0xffffffff3f800000;
                        f[2] = 0xffffffff33800000;
                        (w(0, 3, 2, 3), 0xffffffff3f800001, 1)
                    }
                    2 => {
                        f[1] = 0xffffffff3f800000;
                        f[2] = 0xffffffff00000000;
                        (w(12, 0, 2, 3), 0xffffffff7f800000, 8)
                    }
                    _ => {
                        f[1] = 0xffffffffbf800000;
                        (w(0x2c, 0, 0, 3), 0xffffffff7fc00000, 16)
                    }
                };
                barrier.wait();
                for _ in 0..1000 {
                    let e = plan_exact_fp(ins, &[0; 32], &f, 64, 0, 0x2000)
                        .unwrap()
                        .unwrap();
                    assert_eq!((e.value, e.fcsr), (expected, flags));
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
}

#[test]
fn softfloat_fused_is_single_round_and_rejects_bad_rounding() {
    let mut f = [0u64; 32];
    f[1] = 0xffffffff3f800001;
    f[2] = 0xffffffff3f800001;
    f[4] = 0xffffffffbf800002;
    let fused = 4 << 27 | 2 << 20 | 1 << 15 | 3 << 7 | 0x43;
    let e = plan_exact_fp(fused, &[0; 32], &f, 64, 0, 0x2000)
        .unwrap()
        .unwrap();
    assert_eq!(e.value, 0xffffffff28800000);
    assert_eq!(e.fcsr, 0);
    for invalid in [5, 6, 7] {
        let dyn_fused = fused | 7 << 12;
        assert_eq!(
            plan_exact_fp(dyn_fused, &[0; 32], &f, 64, invalid << 5, 0x2000),
            Err(Error::IllegalInstruction)
        );
    }
    assert_eq!(
        plan_exact_fp(fused | 5 << 12, &[0; 32], &f, 64, 0, 0x2000),
        Ok(None)
    );
}
