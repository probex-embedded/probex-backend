//! QEMU guest vs the actual bit-exact Host planner, not fixture pass-through.
use rv32_breakpoint_step::{plan_exact_fp, prototype::FpOperand};
use std::{fs, path::PathBuf, process::Command};
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[derive(Clone, Copy)]
struct Case {
    w: u32,
    a: u64,
    b: u64,
    c: u64,
    x: u32,
    fcsr: u32,
    float: bool,
}
fn word(f7: u32, f3: u32, r2: u32) -> u32 {
    f7 << 25 | r2 << 20 | 1 << 15 | f3 << 12 | 3 << 7 | 0x53
}
#[test]
#[ignore = "requires local RISC-V binutils and qemu-system-riscv32"]
fn qemu_vs_host_exact_fp() {
    let mut cases = Vec::new();
    let s = [
        0u64, 0x80000000, 1, 0x007fffff, 0x00800000, 0x3f000000, 0x3fc00000, 0xbf400000,
        0x4f000000, 0x7f800000, 0xff800000, 0x7fc00001, 0x7f800001,
    ];
    let d = [
        0u64,
        0x8000000000000000,
        1,
        0x000fffffffffffff,
        0x0010000000000000,
        0x3fe0000000000000,
        0x3ff8000000000000,
        0xbfe8000000000000,
        0x41e0000000000000,
        0x7ff0000000000000,
        0xfff0000000000000,
        0x7ff8000000000001,
        0x7ff0000000000001,
    ];
    for (double, values) in [(false, &s[..]), (true, &d[..])] {
        let boxv = |v: u64| if double { v } else { v | 0xffff_ffff_0000_0000 };
        let off = u32::from(double);
        for (i, &a) in values.iter().enumerate() {
            let b = values[(i * 5 + 3) % values.len()];
            for (f7, fs, float) in [
                (0x10 + off, 0..=2, true),
                (0x14 + off, 0..=1, true),
                (0x50 + off, 0..=2, false),
            ] {
                for f3 in fs {
                    cases.push(Case {
                        c: 0,
                        w: word(f7, f3, 2),
                        a: boxv(a),
                        b: boxv(b),
                        x: 0,
                        fcsr: 1,
                        float,
                    });
                }
            }
            cases.push(Case {
                c: 0,
                w: word(0x70 + off, 1, 0),
                a: boxv(a),
                b: 0,
                x: 0,
                fcsr: 1,
                float: false,
            });
            for unsigned in 0..=1 {
                for rm in 0..=4 {
                    cases.push(Case {
                        c: 0,
                        w: word(0x60 + off, rm, unsigned),
                        a: boxv(a),
                        b: 0,
                        x: 0,
                        fcsr: 0,
                        float: false,
                    });
                }
            }
        }
        for x in [
            0, 1, 0x00ffffff, 0x01000001, 0x7fffffff, 0x80000000, 0xffffffff,
        ] {
            for unsigned in 0..=1 {
                for rm in 0..=4 {
                    cases.push(Case {
                        c: 0,
                        w: word(0x68 + off, rm, unsigned),
                        a: 0,
                        b: 0,
                        x,
                        fcsr: 0,
                        float: true,
                    });
                }
            }
        }
    }
    for a in [
        0,
        0x8000000000000000,
        1,
        0x36a0000000000000,
        0x380fffffe0000000,
        0x3ff0000010000000,
        0x47efffffe0000000,
        0x47f0000000000000,
        0x7ff0000000000000,
        0x7ff0000000000001,
        0x7ff8000000000001,
    ] {
        for rm in 0..=4 {
            cases.push(Case {
                c: 0,
                w: word(0x20, rm, 1),
                a,
                b: 0,
                x: 0,
                fcsr: 0,
                float: true,
            });
        }
    }
    for a in s {
        cases.push(Case {
            c: 0,
            w: word(0x21, 0, 0),
            a: a | 0xffff_ffff_0000_0000,
            b: 0,
            x: 0,
            fcsr: 0,
            float: true,
        });
    }
    let mut seed = 0x1234_5678_9abc_def0u64;
    for i in 0..192u32 {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let a = seed;
        let x = (seed >> 17) as u32;
        for rm in 0..=4 {
            cases.push(Case {
                c: 0,
                w: word(0x20, rm, 1),
                a,
                b: 0,
                x: 0,
                fcsr: 0,
                float: true,
            });
            cases.push(Case {
                c: 0,
                w: word(0x61, rm, i & 1),
                a,
                b: 0,
                x: 0,
                fcsr: 0,
                float: false,
            });
            cases.push(Case {
                c: 0,
                w: word(0x68, rm, i & 1),
                a: 0,
                b: 0,
                x,
                fcsr: 0,
                float: true,
            });
            let single = (a as u32 as u64) | 0xffffffff00000000;
            cases.push(Case {
                c: 0,
                w: word(0x60, rm, i & 1),
                a: single,
                b: 0,
                x: 0,
                fcsr: 0,
                float: false,
            });
        }
    }
    for frm in 0..=4 {
        for a in [
            0xffff_ffff_3fc0_0000,
            0xffff_ffff_bf40_0000,
            0xffff_ffff_4f00_0000,
        ] {
            cases.push(Case {
                c: 0,
                w: word(0x60, 7, 0),
                a,
                b: 0,
                x: 0,
                fcsr: (frm << 5) | 1,
                float: false,
            });
        }
        cases.push(Case {
            c: 0,
            w: word(0x68, 7, 0),
            a: 0,
            b: 0,
            x: 0x0100_0001,
            fcsr: (frm << 5) | 1,
            float: true,
        });
    }
    cases.push(Case {
        c: 0,
        w: word(0x70, 0, 0),
        a: 0x000000003f800000,
        b: 0,
        x: 0,
        fcsr: 1,
        float: false,
    });
    cases.push(Case {
        c: 0,
        w: word(0x78, 0, 0),
        a: 0,
        b: 0,
        x: 0xdeadbeef,
        fcsr: 1,
        float: true,
    });
    for f3 in 0..=2 {
        cases.push(Case {
            c: 0,
            w: word(0x10, f3, 2),
            a: 0x000000003f800000,
            b: 0xffffffffbf800000,
            x: 0,
            fcsr: 0,
            float: true,
        });
    }
    // Arithmetic operations across all static rounding modes and representative special values.
    for (double, values) in [(false, &s[..]), (true, &d[..])] {
        let boxv = |v: u64| if double { v } else { v | 0xffff_ffff_0000_0000 };
        let fmt = u32::from(double);
        for (i, &a) in values.iter().enumerate() {
            let b = values[(i * 7 + 2) % values.len()];
            let c = values[(i * 3 + 4) % values.len()];
            for rm in 0..=4 {
                for f7 in [0, 4, 8, 12, 0x2c] {
                    let r2 = if f7 == 0x2c { 0 } else { 2 };
                    cases.push(Case {
                        w: word(f7 + fmt, rm, r2),
                        a: boxv(a),
                        b: boxv(b),
                        c: 0,
                        x: 0,
                        fcsr: 1,
                        float: true,
                    });
                }
                for op in [0x43, 0x47, 0x4b, 0x4f] {
                    let w = 4 << 27 | fmt << 25 | 2 << 20 | 1 << 15 | rm << 12 | 3 << 7 | op;
                    cases.push(Case {
                        w,
                        a: boxv(a),
                        b: boxv(b),
                        c: boxv(c),
                        x: 0,
                        fcsr: 1,
                        float: true,
                    });
                }
            }
        }
        let inf = if double {
            0x7ff0000000000000
        } else {
            0x7f800000
        };
        let nan = if double {
            0x7ff8000000000000
        } else {
            0x7fc00000
        };
        for op in [0x43, 0x47, 0x4b, 0x4f] {
            for rm in 0..=4 {
                let w = 4 << 27 | fmt << 25 | 2 << 20 | 1 << 15 | rm << 12 | 3 << 7 | op;
                cases.push(Case {
                    w,
                    a: boxv(inf),
                    b: boxv(0),
                    c: boxv(nan),
                    x: 0,
                    fcsr: 0,
                    float: true,
                });
            }
        }
        for rd in [1u32, 2, 4] {
            let w = 4 << 27 | fmt << 25 | 2 << 20 | 1 << 15 | rd << 7 | 0x43;
            cases.push(Case {
                w,
                a: boxv(values[6]),
                b: boxv(values[7]),
                c: boxv(values[5]),
                x: 0,
                fcsr: 0,
                float: true,
            });
        }
        for frm in 0..=4 {
            for f7 in [0, 4, 8, 12, 0x2c] {
                cases.push(Case {
                    w: word(f7 + fmt, 7, if f7 == 0x2c { 0 } else { 2 }),
                    a: boxv(values[6]),
                    b: boxv(values[7]),
                    c: 0,
                    x: 0,
                    fcsr: (frm << 5) | 1,
                    float: true,
                });
            }
        }
        for frm in 0..=4 {
            for op in [0x43, 0x47, 0x4b, 0x4f] {
                let w = 4 << 27 | fmt << 25 | 2 << 20 | 1 << 15 | 7 << 12 | 3 << 7 | op;
                cases.push(Case {
                    w,
                    a: boxv(values[6]),
                    b: boxv(values[7]),
                    c: boxv(values[5]),
                    x: 0,
                    fcsr: (frm << 5) | 1,
                    float: true,
                });
            }
        }
    }
    // Explicit signed-zero, cancellation, overflow, underflow and divide-by-zero pairs.
    for fmt in 0..=1u32 {
        let (sign, one, half, inf, max, minnormal) = if fmt == 0 {
            (
                0x80000000, 0x3f800000, 0x3f000000, 0x7f800000, 0x7f7fffff, 0x00800000,
            )
        } else {
            (
                0x8000000000000000,
                0x3ff0000000000000,
                0x3fe0000000000000,
                0x7ff0000000000000,
                0x7fefffffffffffff,
                0x0010000000000000,
            )
        };
        let boxv = |v: u64| if fmt == 0 { v | 0xffffffff00000000 } else { v };
        for (a, b) in [
            (0, sign),
            (sign, 0),
            (one, one | sign),
            (one | sign, one),
            (inf, inf | sign),
            (max, one + (one - half)),
            (minnormal, half),
            (one, 0),
        ] {
            for f7 in [0, 4, 8, 12] {
                for rm in 0..=4 {
                    cases.push(Case {
                        w: word(f7 + fmt, rm, 2),
                        a: boxv(a),
                        b: boxv(b),
                        c: 0,
                        x: 0,
                        fcsr: 0,
                        float: true,
                    });
                }
            }
        }
    }
    // Deterministic bit patterns exercise every arithmetic family without host float.
    for fmt in 0..=1u32 {
        let mut seed = 0x93be_718a_d04f_369cu64 ^ fmt as u64;
        for i in 0..256u32 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let a = seed;
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let b = seed;
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let c = seed;
            let boxv = |v: u64| {
                if fmt == 0 {
                    v as u32 as u64 | 0xffffffff00000000
                } else {
                    v
                }
            };
            let rm = i % 5;
            for f7 in [0, 4, 8, 12, 0x2c] {
                cases.push(Case {
                    w: word(f7 + fmt, rm, if f7 == 0x2c { 0 } else { 2 }),
                    a: boxv(a),
                    b: boxv(b),
                    c: 0,
                    x: 0,
                    fcsr: 0,
                    float: true,
                });
            }
            for op in [0x43, 0x47, 0x4b, 0x4f] {
                let w = 4 << 27 | fmt << 25 | 2 << 20 | 1 << 15 | rm << 12 | 3 << 7 | op;
                cases.push(Case {
                    w,
                    a: boxv(a),
                    b: boxv(b),
                    c: boxv(c),
                    x: 0,
                    fcsr: 0,
                    float: true,
                });
            }
        }
    }
    // A fused operation must round once, not as multiply followed by add.
    cases.push(Case {
        w: 4 << 27 | 2 << 20 | 1 << 15 | 3 << 7 | 0x43,
        a: 0xffffffff3f800001,
        b: 0xffffffff3f800001,
        c: 0xffffffffbf800002,
        x: 0,
        fcsr: 0,
        float: true,
    });
    // Non-boxed single inputs become canonical NaNs.
    cases.push(Case {
        c: 0,
        w: word(0x14, 0, 2),
        a: 0x3f800000,
        b: 0xffffffff40000000,
        x: 0,
        fcsr: 0,
        float: true,
    });
    let mut asm = String::from(
        ".option norvc\n.option norelax\n.text\n.globl _start\n_start:\n li t0,0x6000\n csrs mstatus,t0\n",
    );
    let mut expected = Vec::new();
    for (i, c) in cases.iter().enumerate() {
        let mut regs = [0u32; 32];
        regs[1] = c.x;
        let mut fprs = [0u64; 32];
        fprs[1] = c.a;
        fprs[2] = c.b;
        fprs[4] = c.c;
        let effect = plan_exact_fp(c.w, &regs, &fprs, 64, c.fcsr, 0x2000)
            .unwrap()
            .unwrap();
        assert_eq!(matches!(effect.destination, FpOperand::Float(_)), c.float);
        expected.extend([
            effect.value as u32,
            (effect.value >> 32) as u32,
            effect.fcsr & 31,
        ]);
        asm.push_str(&format!(" la t0,v{i}\n fld f1,0(t0)\n fld f2,8(t0)\n fld f4,16(t0)\n li ra,{}\n li t0,{}\n csrw fcsr,t0\n .word 0x{:08x}\n",c.x,c.fcsr,c.w));
        let rd = (c.w >> 7) & 31;
        if c.float {
            asm.push_str(&format!(" la t0,v{i}\n fsd f{rd},24(t0)\n lw a0,24(t0)\n call emit\n la t0,v{i}\n lw a0,28(t0)\n call emit\n"));
        } else {
            asm.push_str(&format!(" mv a0,x{rd}\n call emit\n li a0,0\n call emit\n"));
        }
        asm.push_str(" frflags a0\n call emit\n");
    }
    asm.push_str(" li t0,0x100000\n li t1,0x5555\n sw t1,0(t0)\n1: j 1b\nemit:\n li t0,0x10000000\n li t1,28\n2: srl t2,a0,t1\n andi t2,t2,15\n li t3,10\n bltu t2,t3,3f\n addi t2,t2,39\n3: addi t2,t2,48\n sb t2,0(t0)\n addi t1,t1,-4\n bgez t1,2b\n li t2,10\n sb t2,0(t0)\n ret\n.balign 8\n");
    for (i, c) in cases.iter().enumerate() {
        asm.push_str(&format!(
            "v{i}: .dword 0x{:016x},0x{:016x},0x{:016x},0\n",
            c.a, c.b, c.c
        ));
    }
    let scratch =
        Scratch(std::env::temp_dir().join(format!("rv32-exact-fp-{}", std::process::id())));
    fs::create_dir(&scratch.0).unwrap();
    let src = scratch.0.join("test.s");
    let obj = scratch.0.join("test.o");
    let elf = scratch.0.join("test.elf");
    let ld = scratch.0.join("test.ld");
    fs::write(&src, asm).unwrap();
    fs::write(
        &ld,
        "ENTRY(_start)\nSECTIONS { . = 0x80000000; .text : { *(.text*) } }\n",
    )
    .unwrap();
    let prefix = std::env::var("RISCV_PREFIX").unwrap();
    let qemu = std::env::var("QEMU_RISCV32").unwrap();
    let out = Command::new(format!("{prefix}as"))
        .args(["-march=rv32imafdc_zicsr", "-mabi=ilp32d"])
        .arg(src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = Command::new(format!("{prefix}ld"))
        .args(["--no-relax", "-m", "elf32lriscv", "-T"])
        .arg(ld)
        .arg(obj)
        .arg("-o")
        .arg(&elf)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = Command::new("timeout")
        .arg("20s")
        .arg(qemu)
        .args(["-M", "virt", "-bios", "none", "-kernel"])
        .arg(elf)
        .args(["-nographic", "-monitor", "none", "-nic", "none"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let actual: Vec<u32> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| u32::from_str_radix(s, 16).unwrap())
        .collect();
    assert_eq!(actual.len(), expected.len());
    for (i, (a, e)) in actual
        .chunks_exact(3)
        .zip(expected.chunks_exact(3))
        .enumerate()
    {
        assert_eq!(
            a, e,
            "case {i}: instruction {:08x}, input {:016x}, {:016x}, integer {:08x}",
            cases[i].w, cases[i].a, cases[i].b, cases[i].x
        );
    }
    eprintln!("compared {} cases", cases.len());
}
