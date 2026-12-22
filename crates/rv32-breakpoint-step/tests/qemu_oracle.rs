//! Optional offline QEMU reference; no target hardware or network access.
use rv32_breakpoint_step::{emulate, Capabilities, Step};
use std::{fs, path::PathBuf, process::Command};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn value(step: Step, regs: &[u32; 32], rd: usize) -> u32 {
    step.write.map_or(regs[rd], |write| {
        assert_eq!(write.register as usize, rd);
        write.value
    })
}
fn run(bytes: &[u8], regs: &[u32; 32]) -> Step {
    emulate(
        0x1000,
        bytes,
        regs,
        Capabilities {
            compressed: true,
            multiply: true,
            bitmanip: true,
            zbc: true,
        },
    )
    .unwrap()
}
fn word(rd: u32, f3: u32, rs1: u32, rs2: u32, f7: u32) -> u32 {
    f7 << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | rd << 7 | 0x33
}
#[test]
#[ignore = "requires locally installed GNU RISC-V binutils and qemu-system-riscv32"]
fn qemu_reference_vectors() {
    let prefix = std::env::var("RISCV_PREFIX").expect("set RISCV_PREFIX to local binutils prefix");
    let qemu = std::env::var("QEMU_RISCV32").expect("set QEMU_RISCV32 to local emulator");
    let scratch =
        Scratch(std::env::temp_dir().join(format!("rv32-breakpoint-qemu-{}", std::process::id())));
    fs::create_dir(&scratch.0).expect("create isolated directory");
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/qemu_reference.S");
    let object = scratch.0.join("reference.o");
    let ld = scratch.0.join("reference.ld");
    let elf = scratch.0.join("reference.elf");
    fs::write(
        &ld,
        "ENTRY(_start)\nSECTIONS { . = 0x80000000; .text : { *(.text*) } }\n",
    )
    .unwrap();
    let assemble = Command::new(format!("{prefix}as"))
        .args(["-march=rv32imac", "-mabi=ilp32"])
        .arg(src)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(
        assemble.status.success(),
        "{}",
        String::from_utf8_lossy(&assemble.stderr)
    );
    let link = Command::new(format!("{prefix}ld"))
        .args(["-m", "elf32lriscv", "-T"])
        .arg(&ld)
        .arg(&object)
        .arg("-o")
        .arg(&elf)
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "{}",
        String::from_utf8_lossy(&link.stderr)
    );
    let actual = Command::new("timeout")
        .arg("10s")
        .arg(qemu)
        .args(["-M", "virt", "-bios", "none", "-kernel"])
        .arg(&elf)
        .args(["-nographic", "-monitor", "none", "-nic", "none"])
        .output()
        .unwrap();
    assert!(
        actual.status.success(),
        "{}",
        String::from_utf8_lossy(&actual.stderr)
    );
    let actual: Vec<u32> = String::from_utf8(actual.stdout)
        .unwrap()
        .lines()
        .map(|line| u32::from_str_radix(line, 16).unwrap())
        .collect();
    let mut regs = [0u32; 32];
    let mut expected = Vec::new();
    expected.push(value(run(&0xfff50513u32.to_le_bytes(), &regs), &regs, 10));
    regs[11] = 3;
    expected.push(value(run(&0x15fdu16.to_le_bytes(), &regs), &regs, 11));
    regs[10] = 0x80000001;
    regs[11] = 63;
    expected.push(value(
        run(&word(12, 5, 10, 11, 0x20).to_le_bytes(), &regs),
        &regs,
        12,
    ));
    expected.push(value(run(&0x817du16.to_le_bytes(), &regs), &regs, 10));
    regs[2] = 0x100;
    expected.push(value(run(&0x713du16.to_le_bytes(), &regs), &regs, 2));
    regs[10] = u32::MAX;
    regs[11] = 1;
    // blt a0,a1,+8: convert the next PC into the guest's taken flag.
    let branch = (11 << 20) | (10 << 15) | (4 << 12) | (4 << 8) | 0x63u32;
    expected.push(u32::from(
        run(&branch.to_le_bytes(), &regs).next_pc == 0x1008,
    ));
    // jal s0,+8: guest reports target - link.
    let jump = (4 << 21) | (8 << 7) | 0x6fu32;
    let step = run(&jump.to_le_bytes(), &regs);
    expected.push(step.next_pc.wrapping_sub(value(step, &regs, 8)));
    let step = run(&0x2011u16.to_le_bytes(), &regs);
    expected.push(step.next_pc.wrapping_sub(value(step, &regs, 1)));
    regs[10] = 0x80000000;
    regs[11] = u32::MAX;
    for f3 in 0..8 {
        expected.push(value(
            run(&word(12, f3, 10, 11, 1).to_le_bytes(), &regs),
            &regs,
            12,
        ));
    }
    regs[11] = 0;
    for f3 in [4, 7] {
        expected.push(value(
            run(&word(12, f3, 10, 11, 1).to_le_bytes(), &regs),
            &regs,
            12,
        ));
    }
    assert_eq!(actual, expected);
}
