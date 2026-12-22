use rv32_breakpoint_step::{emulate, Capabilities};
use std::{fmt::Write as _, fs, path::PathBuf, process::Command};
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
#[ignore = "requires AndeSight QEMU and binutils"]
fn andes_perf_branches_vs_qemu() {
    let root = PathBuf::from("/opt/Andestech/AndeSight_STD_v542");
    let bin = root.join("toolchains/nds32le-elf-newlib-v5/bin");
    let tmp =
        Scratch(std::env::temp_dir().join(format!("rv32-branch-qemu-{}", std::process::id())));
    fs::create_dir_all(&tmp.0).unwrap();
    let mut guest=String::from(".option norvc\n.option norelax\n.section .text\n.globl _start\n_start:\n la t0,trap\n csrw mtvec,t0\n");
    let mut expected = Vec::new();
    for f3 in [5u32, 6, 7] {
        for cmp in [0u32, 1, 7, 31, 63, 64, 77, 127] {
            for value in [0u32, 1, 0x80, 0x80000000, 31, 63, 64, 77, 127, u32::MAX] {
                for bitop in 0..if f3 == 7 { 2 } else { 1 } {
                    if f3 == 7 && cmp > 31 {
                        continue;
                    }
                    let mut w = 0x5b | 11 << 15 | f3 << 12 | (cmp & 31) << 20 | 4 << 8;
                    if f3 == 7 {
                        w |= bitop << 30
                    } else {
                        w |= ((cmp >> 5) & 1) << 7 | ((cmp >> 6) & 1) << 30
                    }
                    let mut regs = [0u32; 32];
                    regs[11] = value;
                    let result = emulate(
                        0x1000,
                        &w.to_le_bytes(),
                        &regs,
                        Capabilities {
                            compressed: true,
                            multiply: true,
                            bitmanip: true,
                            zbc: true,
                        },
                    )
                    .unwrap();
                    let expected_value = u32::from(result.next_pc == 0x1004);
                    writeln!(
                        guest,
                        " li a1,{value}\n li s0,0\n .word {w}\n li s0,1\n mv a0,s0\n call emit"
                    )
                    .unwrap();
                    expected.push((w, value, expected_value));
                }
            }
        }
    }
    for f7 in [5u32, 6, 7] {
        for a in [0u32, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
            for b in [0u32, 1, 0x4000_0000, u32::MAX] {
                let w = f7 << 25 | 12 << 20 | 11 << 15 | 10 << 7 | 0x5b;
                let mut r = [0u32; 32];
                r[11] = a;
                r[12] = b;
                let e = emulate(
                    0x1000,
                    &w.to_le_bytes(),
                    &r,
                    Capabilities {
                        compressed: true,
                        multiply: true,
                        bitmanip: true,
                        zbc: true,
                    },
                )
                .unwrap();
                let result = e.write.map_or(0, |x| x.value);
                writeln!(
                    guest,
                    " li a0,0\n li a1,{a}\n li a2,{b}\n .word {w}\n call emit"
                )
                .unwrap();
                expected.push((w, a, result));
            }
        }
    }
    for f3 in [2u32, 3] {
        for msb in [0u32, 1, 7, 15, 30, 31] {
            for lsb in [0u32, 1, 7, 15, 30, 31] {
                for a in [0u32, 1, 0x8000_0000, 0x8123_4567, u32::MAX] {
                    let w = msb << 26 | lsb << 20 | 11 << 15 | f3 << 12 | 10 << 7 | 0x5b;
                    let mut r = [0u32; 32];
                    r[11] = a;
                    let e = emulate(
                        0x1000,
                        &w.to_le_bytes(),
                        &r,
                        Capabilities {
                            compressed: true,
                            multiply: true,
                            bitmanip: true,
                            zbc: true,
                        },
                    )
                    .unwrap();
                    let result = e.write.map_or(0, |x| x.value);
                    writeln!(guest, " li a0,0\n li a1,{a}\n .word {w}\n call emit").unwrap();
                    expected.push((w, a, result));
                }
            }
        }
    }
    for f7 in 16u32..=19 {
        for a in [
            0u32,
            1,
            0x01020304,
            0x05000000,
            0x80000000,
            0xdeadbeef,
            u32::MAX,
        ] {
            for b in [0u32, 1, 0x01020304, 0x04030201, 0x80, 0xdeadbeef, u32::MAX] {
                let w = f7 << 25 | 12 << 20 | 11 << 15 | 10 << 7 | 0x5b;
                let mut r = [0u32; 32];
                r[11] = a;
                r[12] = b;
                let e = emulate(
                    0x1000,
                    &w.to_le_bytes(),
                    &r,
                    Capabilities {
                        compressed: true,
                        multiply: true,
                        bitmanip: true,
                        zbc: true,
                    },
                )
                .unwrap();
                let result = e.write.map_or(0, |x| x.value);
                writeln!(
                    guest,
                    " li a0,0\n li a1,{a}\n li a2,{b}\n .word {w}\n call emit"
                )
                .unwrap();
                expected.push((w, a, result));
            }
        }
    }
    guest.push_str("j done\ntrap:\n li a0,0xdeadbeef\n call emit\n csrr a0,mcause\n call emit\ndone:\n li t0,0x100000\n li t1,0x5555\n sw t1,0(t0)\n1: j 1b\nemit:\n li t0,0x10000000\n li t1,28\n2: srl t2,a0,t1\n andi t2,t2,15\n li t3,10\n bltu t2,t3,3f\n addi t2,t2,39\n3: addi t2,t2,48\n sb t2,0(t0)\n addi t1,t1,-4\n bgez t1,2b\n li t2,10\n sb t2,0(t0)\n ret\n");
    let s = tmp.0.join("g.s");
    let o = tmp.0.join("g.o");
    let e = tmp.0.join("g.elf");
    fs::write(&s, guest).unwrap();
    let run = |c: &mut Command| {
        let out = c.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };
    run(Command::new(bin.join("riscv32-elf-as"))
        .args(["-march=rv32imacp_zicsr_zifencei_xandes", "-mabi=ilp32"])
        .arg(&s)
        .arg("-o")
        .arg(&o));
    run(Command::new(bin.join("riscv32-elf-ld"))
        .arg("-Ttext=0x80000000")
        .arg(&o)
        .arg("-o")
        .arg(&e));
    let out = run(Command::new("timeout")
        .arg("20")
        .arg(root.join("QEMU/qemu-system-riscv32"))
        .args([
            "-M",
            "virt",
            "-bios",
            "none",
            "-cpu",
            "andes-n25f,p=true,xandesv5ops=true,xandesv5isa=true",
            "-nographic",
            "-monitor",
            "none",
            "-kernel",
        ])
        .arg(e));
    let text = String::from_utf8(out.stdout).unwrap();
    let actual: Vec<_> = text
        .lines()
        .map(|l| u32::from_str_radix(l, 16).unwrap())
        .collect();
    assert_eq!(actual.len(), expected.len(), "{text}");
    for (actual, (word, value, result)) in actual.into_iter().zip(&expected) {
        assert_eq!(actual, *result, "{word:08x} {value:08x}");
    }
    eprintln!(
        "{} Andes branch, LEA, bitfield and byte-search comparisons",
        expected.len()
    );
}
