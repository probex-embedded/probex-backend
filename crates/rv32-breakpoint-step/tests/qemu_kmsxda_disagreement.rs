//! Records a reference disagreement; it does not enable the blocked instruction.
use std::{fs, path::PathBuf, process::Command};
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
#[ignore = "requires AndeSight QEMU and binutils"]
fn document_kmsxda_overflow_disagreement() {
    let root = PathBuf::from("/opt/Andestech/AndeSight_STD_v542");
    let bin = root.join("toolchains/nds32le-elf-newlib-v5/bin");
    let tmp =
        Scratch(std::env::temp_dir().join(format!("kmsxda-difference-{}", std::process::id())));
    fs::create_dir_all(&tmp.0).unwrap();
    let src = tmp.0.join("case.s");
    let obj = tmp.0.join("case.o");
    let elf = tmp.0.join("case.elf");
    let cfg = tmp.0.join("c.cfg");
    fs::write(&src,".option norvc\n.option norelax\n.section .text\n.globl _start\n_start:\n li a1,0x80008000\n li a2,0x80008000\n csrw 0x801,zero\n .word 0x4ec595ff\n mv a0,a1\n call emit\n csrr a0,0x801\n call emit\n li t0,0x100000\n li t1,0x5555\n sw t1,0(t0)\n1:j 1b\nemit:\n li t0,0x10000000\n li t1,28\n2:srl t2,a0,t1\n andi t2,t2,15\n li t3,10\n bltu t2,t3,3f\n addi t2,t2,39\n3:addi t2,t2,48\n sb t2,0(t0)\n addi t1,t1,-4\n bgez t1,2b\n li t2,10\n sb t2,0(t0)\n ret\n").unwrap();
    fs::write(
        &cfg,
        "[andes-config \"cpu\"]\n isa-dsp = \"on\"\n isa-p = \"on\"\n",
    )
    .unwrap();
    let run = |c: &mut Command| {
        let o = c.output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        o
    };
    run(Command::new(bin.join("riscv32-elf-as"))
        .args(["-march=rv32imacp_zicsr_zifencei_xandes", "-mabi=ilp32"])
        .arg(src)
        .arg("-o")
        .arg(&obj));
    run(Command::new(bin.join("riscv32-elf-ld"))
        .arg("-Ttext=0x80000000")
        .arg(obj)
        .arg("-o")
        .arg(&elf));
    let out = run(Command::new("timeout")
        .arg("5")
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
        .arg(elf));
    let output = String::from_utf8(out.stdout).unwrap();
    match output.as_str() {
        "00008000\n00000000\n" => {
            eprintln!("known disagreement: QEMU 00008000/OV0; UM199 predicts 80000000/OV1")
        }
        "80000000\n00000001\n" => {
            eprintln!("QEMU now agrees with UM199; reassess the blocked opcode")
        }
        _ => panic!("unexpected QEMU result: {output:?}"),
    };
}
