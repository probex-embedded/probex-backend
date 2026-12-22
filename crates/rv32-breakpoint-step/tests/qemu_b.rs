//! Direct DUT vs local QEMU for ratified RV32 Zba/Zbb/Zbs/Zbc, using assembler-verified words.
use rv32_breakpoint_step::{emulate, Capabilities};
use std::{fmt::Write as _, fs, path::PathBuf, process::Command};
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
#[ignore = "requires local RV32 binutils and QEMU with Zba/Zbb/Zbs"]
fn rv32_b_vs_qemu() {
    let prefix = std::env::var("RISCV_PREFIX").unwrap();
    let qemu = std::env::var("QEMU_RISCV32").unwrap();
    let tmp = Scratch(std::env::temp_dir().join(format!("rv32-b-qemu-{}", std::process::id())));
    fs::create_dir_all(&tmp.0).unwrap();
    // GNU assembler output, rd=a0, rs1=a1, rs2=a2 where applicable.
    let ops: [(&str, u32, bool); 32] = [
        ("sh1add", 0x20c5a533, false),
        ("sh2add", 0x20c5c533, false),
        ("sh3add", 0x20c5e533, false),
        ("andn", 0x40c5f533, false),
        ("orn", 0x40c5e533, false),
        ("xnor", 0x40c5c533, false),
        ("clz", 0x60059513, false),
        ("ctz", 0x60159513, false),
        ("cpop", 0x60259513, false),
        ("max", 0x0ac5e533, false),
        ("maxu", 0x0ac5f533, false),
        ("min", 0x0ac5c533, false),
        ("minu", 0x0ac5d533, false),
        ("orc.b", 0x2875d513, false),
        ("rev8", 0x6985d513, false),
        ("rol", 0x60c59533, false),
        ("ror", 0x60c5d533, false),
        ("rori", 0x61f5d513, true),
        ("sext.b", 0x60459513, false),
        ("sext.h", 0x60559513, false),
        ("zext.h", 0x0805c533, false),
        ("bclr", 0x48c59533, false),
        ("bclri", 0x49f59513, true),
        ("bext", 0x48c5d533, false),
        ("bexti", 0x49f5d513, true),
        ("binv", 0x68c59533, false),
        ("binvi", 0x69f59513, true),
        ("bset", 0x28c59533, false),
        ("bseti", 0x29f59513, true),
        ("clmul", 0x0ac59533, false),
        ("clmulh", 0x0ac5b533, false),
        ("clmulr", 0x0ac5a533, false),
    ];
    let mut guest=String::from(".option norvc\n.option norelax\n.section .text\n.globl _start\n_start:\n la t0,trap\n csrw mtvec,t0\n");
    let mut expected = Vec::new();
    let mut seed = 0x5ca1ab1eu32;
    for (name, base, immediate) in ops {
        for i in 0..96u32 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let a = if i < 12 {
                [
                    0,
                    1,
                    0xffff_ffff,
                    0x8000_0000,
                    0x7fff_ffff,
                    0x8000,
                    0x80,
                    0x12345678,
                    0x010080ff,
                    0x80010000,
                    0xffff0080,
                    0x0000ffff,
                ][i as usize]
            } else {
                seed
            };
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let b = if i < 12 {
                [
                    0,
                    31,
                    32,
                    33,
                    0xffff_ffff,
                    0x8000_0000,
                    0x7fff_ffff,
                    1,
                    7,
                    24,
                    0x00008000,
                    0xffff_0000,
                ][i as usize]
            } else {
                seed
            };
            let rd = [10u32, 11, 12, 0][i as usize % 4];
            let mut w = (base & !(31 << 7)) | rd << 7;
            if immediate {
                w = (w & !(31 << 20)) | [0u32, 1, 31, 16][i as usize % 4] << 20;
            }
            let mut regs = [0u32; 32];
            regs[11] = a;
            regs[12] = b;
            let effect = emulate(
                0x1002,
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
            assert_eq!(effect.next_pc, 0x1006);
            let result = effect.write.map_or(regs[rd as usize], |v| v.value);
            writeln!(
                guest,
                " li a0,0\n li a1,{a}\n li a2,{b}\n .word {w}\n mv a0,x{rd}\n call emit"
            )
            .unwrap();
            expected.push((name, w, a, b, result));
        }
    }
    guest.push_str("j done\ntrap:\n li a0,0xdeadbeef\n call emit\n csrr a0,mcause\n call emit\n csrr a0,mtval\n call emit\ndone:\n li t0,0x100000\n li t1,0x5555\n sw t1,0(t0)\n1:j 1b\nemit:\n li t0,0x10000000\n li t1,28\n2:srl t2,a0,t1\n andi t2,t2,15\n li t3,10\n bltu t2,t3,3f\n addi t2,t2,39\n3:addi t2,t2,48\n sb t2,0(t0)\n addi t1,t1,-4\n bgez t1,2b\n li t2,10\n sb t2,0(t0)\n ret\n");
    let src = tmp.0.join("guest.s");
    let obj = tmp.0.join("guest.o");
    let elf = tmp.0.join("guest.elf");
    fs::write(&src, guest).unwrap();
    let run = |c: &mut Command| {
        let o = c.output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        o
    };
    run(Command::new(format!("{prefix}as"))
        .args(["-march=rv32imac_zicsr_zba_zbb_zbc_zbs", "-mabi=ilp32"])
        .arg(src)
        .arg("-o")
        .arg(&obj));
    run(Command::new(format!("{prefix}ld"))
        .arg("-Ttext=0x80000000")
        .arg(obj)
        .arg("-o")
        .arg(&elf));
    let out = run(Command::new("timeout")
        .arg("20")
        .arg(qemu)
        .args([
            "-M",
            "virt",
            "-bios",
            "none",
            "-cpu",
            "rv32,zba=true,zbb=true,zbc=true,zbs=true",
            "-nographic",
            "-monitor",
            "none",
            "-kernel",
        ])
        .arg(elf));
    let output = String::from_utf8(out.stdout).unwrap();
    let actual: Vec<u32> = output
        .lines()
        .map(|x| u32::from_str_radix(x, 16).unwrap())
        .collect();
    assert_eq!(
        actual.len(),
        expected.len(),
        "guest trap or truncated output: {}",
        output.chars().rev().take(200).collect::<String>()
    );
    for (got, (name, w, a, b, want)) in actual.into_iter().zip(&expected) {
        assert_eq!(got, *want, "{name} {w:08x} a={a:08x} b={b:08x}");
    }
    eprintln!(
        "{} direct DUT comparisons: 32 instructions x 96 cases",
        expected.len()
    );
}
