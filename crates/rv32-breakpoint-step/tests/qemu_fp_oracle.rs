//! Offline QEMU checks for a subset of independent FP fixture values.
use std::{fs, path::PathBuf, process::Command};
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
#[ignore = "requires local RISC-V binutils and qemu-system-riscv32"]
fn qemu_fp_fixture_reference() {
    let prefix = std::env::var("RISCV_PREFIX").unwrap();
    let qemu = std::env::var("QEMU_RISCV32").unwrap();
    let tmp = Scratch(std::env::temp_dir().join(format!("rv32-fp-fixture-{}", std::process::id())));
    fs::create_dir(&tmp.0).unwrap();
    let obj = tmp.0.join("fp.o");
    let elf = tmp.0.join("fp.elf");
    let ld = tmp.0.join("fp.ld");
    fs::write(
        &ld,
        "ENTRY(_start)\nSECTIONS { . = 0x80000000; .text : { *(.text*) } }\n",
    )
    .unwrap();
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/qemu_fp_reference.S");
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
        .args(["-m", "elf32lriscv", "-T"])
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
        .arg("10s")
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
    let values: Vec<u32> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| u32::from_str_radix(s, 16).unwrap())
        .collect();
    assert_eq!(
        values,
        [
            0x3f800000, 1, 0x3f800001, 1, 0x7f800000, 8, 0x7fc00000, 16, 0, 0x40080000, 0x40000000,
            0, 0x40, 0x40a00000, 0, 2, 1, 0x7fc00000, 0
        ]
    );
}
