use rv32_breakpoint_step::{
    plan_privileged, Capabilities, CsrEntry, CsrPolicy, MachineProfile, MachineState, Privilege,
    PrivilegeModes,
};
use std::{fmt::Write as _, fs, path::PathBuf, process::Command};
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
#[ignore = "requires AndeSight QEMU and binutils"]
fn ucode_csr_vs_qemu() {
    let root = PathBuf::from("/opt/Andestech/AndeSight_STD_v542");
    let bin = root.join("toolchains/nds32le-elf-newlib-v5/bin");
    let tmp = Scratch(std::env::temp_dir().join(format!("rv32-csr-qemu-{}", std::process::id())));
    fs::create_dir_all(&tmp.0).unwrap();
    let mut guest=String::from(".option norvc\n.option norelax\n.section .text\n.globl _start\n_start:\n la t0,trap\n csrw mtvec,t0\n");
    let mut expected = Vec::new();
    for f3 in [1u32, 2, 3, 5, 6, 7] {
        for rd in [0u32, 10] {
            for initial in 0..=1u32 {
                for (src, value) in [(0u32, 0u32), (11, 0), (11, 1), (11, 0xffff_fffe)] {
                    let field = if f3 >= 5 {
                        match value {
                            0 => 0,
                            1 => 1,
                            _ => 31,
                        }
                    } else {
                        src
                    };
                    let w = 0x80100073 | field << 15 | f3 << 12 | rd << 7;
                    let mut regs = [0u32; 32];
                    regs[11] = value;
                    let csrs = [CsrEntry {
                        address: 0x801,
                        value: Some(initial),
                        policy: CsrPolicy::PlainReadWrite,
                    }];
                    let state = MachineState {
                        privilege: Some(Privilege::Machine),
                        csrs: &csrs,
                    };
                    let modes = PrivilegeModes {
                        supervisor: false,
                        user: false,
                        sstatus_mask: None,
                        status_writable_mask: None,
                    };
                    let e = plan_privileged(
                        0x1000,
                        &w.to_le_bytes(),
                        &regs,
                        Capabilities {
                            compressed: true,
                            multiply: true,
                            bitmanip: true,
                            zbc: true,
                        },
                        &state,
                        MachineProfile::default(),
                        modes,
                    )
                    .unwrap();
                    let result = e.register.map_or(0, |r| r.value);
                    let finalov = e.csrs.first().map_or(initial, |c| c.value);
                    writeln!(guest," li t0,{initial}\n csrw 0x801,t0\n li a0,0\n li a1,{value}\n .word {w}\n mv s0,a0\n csrr s1,0x801\n mv a0,s0\n call emit\n mv a0,s1\n call emit").unwrap();
                    expected.push((w, value, initial, result, finalov));
                }
            }
        }
    }
    guest.push_str("j done\ntrap:\n li a0,0xdeadbeef\n call emit\n csrr a0,mcause\n call emit\ndone:\n li t0,0x100000\n li t1,0x5555\n sw t1,0(t0)\n1: j 1b\nemit:\n li t0,0x10000000\n li t1,28\n2: srl t2,a0,t1\n andi t2,t2,15\n li t3,10\n bltu t2,t3,3f\n addi t2,t2,39\n3: addi t2,t2,48\n sb t2,0(t0)\n addi t1,t1,-4\n bgez t1,2b\n li t2,10\n sb t2,0(t0)\n ret\n");
    let src = tmp.0.join("g.s");
    let o = tmp.0.join("g.o");
    let e = tmp.0.join("g.elf");
    let cfg = tmp.0.join("c.cfg");
    fs::write(&src, guest).unwrap();
    fs::write(
        &cfg,
        "[andes-config \"cpu\"]\n isa-dsp = \"on\"\n isa-p = \"on\"\n",
    )
    .unwrap();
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
        .arg(&src)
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
            "-readconfig",
        ])
        .arg(cfg)
        .args(["-nographic", "-monitor", "none", "-kernel"])
        .arg(e));
    let text = String::from_utf8(out.stdout).unwrap();
    let actual: Vec<_> = text
        .lines()
        .map(|l| u32::from_str_radix(l, 16).unwrap())
        .collect();
    assert_eq!(actual.len(), expected.len() * 2, "{text}");
    for (actual, (w, value, initial, r, ov)) in actual.chunks_exact(2).zip(&expected) {
        assert_eq!(
            (actual[0], actual[1]),
            (*r, *ov),
            "{w:08x} {value:08x} {initial}"
        );
    }
    eprintln!("{} ucode CSR comparisons", expected.len());
}
