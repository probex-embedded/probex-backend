//! Optional direct comparison against the AndeSight QEMU, no hardware or TCP ports.
use rv32_breakpoint_step::{plan_andes, AndesProfile, Capabilities};
use std::{fmt::Write as _, fs, path::PathBuf, process::Command};
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
#[ignore = "requires installed AndeSight v5.4.2 QEMU and matching binutils"]
fn qemu_andes_dsp_vs_host() {
    let root = PathBuf::from("/opt/Andestech/AndeSight_STD_v542");
    let bin = root.join("toolchains/nds32le-elf-newlib-v5/bin");
    let qemu = root.join("QEMU/qemu-system-riscv32");
    let dir = Scratch(std::env::temp_dir().join(format!("rv32-andes-qemu-{}", std::process::id())));
    fs::create_dir_all(&dir.0).unwrap();
    let mut asm=String::from(".option norvc\n.option norelax\n.section .text\n.globl _start\n_start:\n la t0,trap\n csrw mtvec,t0\n");
    let mut expected = Vec::new();
    let mut seed = 0x6512ac83u32;
    for op in [
        0x4800007f, 0x4a00007f, 0x1800007f, 0x1a00007f, 0x3800007f, 0x3a00007f, 0x4000007f,
        0x4200007f, 0x1000007f, 0x1200007f, 0x3000007f, 0x3200007f, 0x8800007f, 0x8a00007f,
        0x9800007f, 0x9a00007f, 0x8000007f, 0x8200007f, 0x9000007f, 0x9200007f, 0x4e00007f,
        0x0e00007f, 0x1e00007f, 0x2e00007f, 0x3e00007f, 0x4c00007f, 0x0c00007f, 0x1c00007f,
        0x2c00007f, 0x3c00007f, 0x5c00007f, 0x5400007f, 0x6c00007f, 0x6400007f, 0x5800007f,
        0x6800007f, 0x5000007f, 0x6000007f, 0x5a00007f, 0x6a00007f, 0x5200007f, 0x6200007f,
        0x7c00007f, 0x7c80007f, 0x7800007f, 0x7880007f, 0x7a00007f, 0x7a80007f, 0x7400007f,
        0x7500007f, 0x7000007f, 0x7100007f, 0x7200007f, 0x7300007f, 0xc400107f, 0xc600107f,
        0x4000107f, 0x5000107f, 0xf000107f, 0xe000107f, 0xa800007f, 0xaa00007f, 0xa000007f,
        0xa200007f, 0xb800007f, 0xba00007f, 0xb000007f, 0xb200007f, 0xae00007f, 0xae80007f,
        0xaf80007f, 0xae30007f, 0xaeb0007f, 0xafb0007f, 0xae10007f, 0xae90007f, 0xaf90007f,
        0x0800007f, 0x0a00007f, 0x2800007f, 0x2a00007f, 0x0000007f, 0x0200007f, 0x2000007f,
        0x2200007f, 0x4400007f, 0x4600007f, 0x4400307f, 0x4600307f, 0x1400007f, 0x1600007f,
        0x1400307f, 0x1600307f, 0x3400007f, 0x3600007f, 0x3400307f, 0x3600307f, 0x0400007f,
        0x0600007f, 0x0400307f, 0x0600307f, 0x2400007f, 0x2600007f, 0x2400307f, 0x2600307f,
        0x0e00107f, 0x1e00107f, 0x2e00107f, 0x3e00107f, 0xac80007f, 0xac90007f, 0xaca0007f,
        0xacb0007f, 0xad30007f, 0xacc0007f, 0xacd0007f, 0xace0007f, 0xacf0007f, 0xad70007f,
        0xad00007f, 0xad10007f, 0xad40007f, 0x0000107f, 0x0200107f, 0x1000107f, 0x1200107f,
        0x2000107f, 0x2200107f, 0x3000107f, 0x3200107f, 0x0400107f, 0x0600107f, 0xf200007f,
        0xf000007f, 0xe000007f, 0xe600007f, 0xe800007f, 0x8e00007f, 0x9e00007f, 0x8600007f,
        0x9600007f, 0xc000107f, 0xc200107f, 0x9000107f, 0x9200107f, 0xb000107f, 0xb200107f,
        0x8000107f, 0x8200107f, 0xa000107f, 0xa200107f, 0x5e00007f, 0x6e00007f, 0x5600007f,
        0x6600007f, 0x6e00107f, 0x7e00107f, 0x8c00007f, 0x8d00007f, 0x8400007f, 0x8500007f,
        0xe400007f, 0xf400007f, 0xad80007f, 0xad90007f, 0x1400107f, 0x1600107f, 0x2400107f,
        0xd400107f, 0x2600107f, 0x3600107f, 0x0800107f, 0x1800107f, 0x2800107f, 0x5800107f,
        0x6800107f, 0x7800107f, 0x5a00107f, 0x6a00107f, 0x7a00107f, 0x3800107f, 0x3a00107f,
        0x4800107f, 0x4a00107f, 0x5c00107f, 0x6c00107f, 0x7c00107f, 0x4c00107f, 0xda00207f,
        0xac00007f, 0xfc00007f, 0xfe00007f, 0xc800007f, 0xca00007f, 0xcc00007f, 0x8400107f,
        0x8600107f, 0xa400107f, 0xa600107f, 0x9400107f, 0x9600107f, 0xb400107f, 0xb600107f,
        0x0a00107f, 0x1a00107f, 0x2a00107f, 0xd200107f, 0xe200107f, 0xf200107f, 0x0c00107f,
        0x1c00107f, 0x2c00107f, 0x4400107f, 0x5400107f, 0x6400107f, 0x7400107f, 0xce00007f,
        0xde00007f, 0x5e00107f, 0x8800107f, 0x9800107f, 0xa800107f, 0x8c00107f, 0x9c00107f,
        0x8a00107f, 0x9a00107f, 0xaa00107f, 0xac00107f, 0xbc00107f, 0x6000107f, 0x7000107f,
        0x4200107f, 0x5200107f, 0x4600107f, 0x5600107f, 0x6600107f, 0x7600107f, 0xce00107f,
        0xde00107f, 0xee00107f, 0xfe00107f, 0x8e00107f, 0x9e00107f, 0xae00107f, 0xbe00107f,
        0x6200107f, 0x7200107f,
    ] {
        for i in 0..64u32 {
            for initial in 0..=1u32 {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                let a = if i < 8 {
                    [
                        0, 0xffffffff, 0x7f807f80, 0x80808080, 0x7fffffff, 0x80008000, 0x01010101,
                        0x00ff00ff,
                    ][i as usize]
                } else {
                    seed
                };
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                let b = if i < 8 {
                    [
                        1, 0x01010101, 0x01ff01ff, 0x80808080, 0x7fffffff, 0x80008000, 0xffffffff,
                        0xff00ff00,
                    ][i as usize]
                } else {
                    seed
                };
                let long = matches!(
                    op,
                    0xc000107f
                        | 0xc200107f
                        | 0x9000107f
                        | 0x9200107f
                        | 0xb000107f
                        | 0xb200107f
                        | 0x8000107f
                        | 0x8200107f
                        | 0xa000107f
                        | 0xa200107f
                );
                let smal = matches!(
                    op,
                    0x5e00107f
                        | 0x8800107f
                        | 0x9800107f
                        | 0xa800107f
                        | 0x8c00107f
                        | 0x9c00107f
                        | 0x8a00107f
                        | 0x9a00107f
                        | 0xaa00107f
                        | 0xac00107f
                        | 0xbc00107f
                );
                let long = long || op == 0x5e00107f;
                let wext = matches!(op, 0xce00007f | 0xde00007f);
                let multiply = op & 0x7000 == 0x1000
                    || matches!(
                        op,
                        0xfc00007f | 0xfe00007f | 0xc800007f | 0xca00007f | 0xcc00007f
                    );
                let is_pair = matches!(
                    op,
                    0xf000107f
                        | 0xe000107f
                        | 0xa800007f
                        | 0xaa00007f
                        | 0xa000007f
                        | 0xa200007f
                        | 0xb800007f
                        | 0xba00007f
                        | 0xb000007f
                        | 0xb200007f
                );
                let mac64 = matches!(
                    op,
                    0x8400107f
                        | 0x8600107f
                        | 0xa400107f
                        | 0xa600107f
                        | 0x9400107f
                        | 0x9600107f
                        | 0xb400107f
                        | 0xb600107f
                );
                let is_pair = is_pair || long || mac64 || smal;
                let rd = if long {
                    [10, 12, 14, 10][i as usize % 4]
                } else if is_pair {
                    [10, 12, 10, 12][i as usize % 4]
                } else if multiply {
                    [10, 11, 12, 13][i as usize % 4]
                } else {
                    [10, 11, 12, 0][i as usize % 4]
                };
                let rs1 = if long || wext {
                    12
                } else if i % 13 == 0 {
                    0
                } else {
                    11
                };
                let rs2 = if op == 0xde00007f {
                    i & 31
                } else if wext {
                    14
                } else if op == 0xac00007f {
                    i & 3
                } else if matches!(op, 0xd400107f | 0x3600107f) {
                    i & 31
                } else if matches!(op, 0x8c00007f | 0x8d00007f) {
                    i & 7
                } else if matches!(op, 0x8400007f | 0x8500007f) {
                    i & 15
                } else if matches!(op, 0xe400007f | 0xf400007f) {
                    i & 31
                } else if long {
                    14
                } else if op == 0xe800007f {
                    i & 31
                } else if (op & 0xf0007000) == 0x70000000 {
                    i & if op & 0x08000000 != 0 { 7 } else { 15 }
                } else if i % 17 == 0 {
                    0
                } else {
                    12
                };
                let unary = op != 0xac00007f && matches!(op & 0xfe00007f, 0xae00007f | 0xac00007f);
                let w: u32 = op | rd << 7 | rs1 << 15 | if unary { 0 } else { rs2 << 20 };
                let mut regs = [0u32; 32];
                regs[11] = a;
                regs[12] = if long || wext { a } else { b };
                regs[13] = if long || wext {
                    b
                } else if op == 0xda00207f {
                    a.rotate_left(7) ^ b
                } else {
                    0
                };
                regs[14] = if long || wext { a.rotate_left(7) } else { 0 };
                regs[15] = if long || wext { !b } else { 0 };
                let effect = plan_andes(
                    0x80000000,
                    &w.to_le_bytes(),
                    &regs,
                    Capabilities {
                        compressed: true,
                        multiply: true,
                        bitmanip: true,
                        zbc: true,
                    },
                    Some(AndesProfile::DspV5P05),
                    Some(initial),
                )
                .unwrap();
                let pair = long
                    || mac64
                    || smal
                    || matches!(
                        op,
                        0xf000107f
                            | 0xe000107f
                            | 0xa800007f
                            | 0xaa00007f
                            | 0xa000007f
                            | 0xa200007f
                            | 0xb800007f
                            | 0xba00007f
                            | 0xb000007f
                            | 0xb200007f
                    );
                let low = if pair { rd & !1 } else { rd };
                let high = if pair { low + 1 } else { 0 };
                let value = effect
                    .step
                    .write
                    .map(|r| r.value)
                    .unwrap_or(regs[low as usize]);
                let high_value = effect.high.map(|r| r.value).unwrap_or(regs[high as usize]);
                let flag = effect.ucode.unwrap_or(initial);
                let r12 = regs[12];
                let r13 = regs[13];
                let r14 = regs[14];
                let r15 = regs[15];
                writeln!(asm," li a0,0\n li a1,{a}\n li a2,{r12}\n li a3,{r13}\n li a4,{r14}\n li a5,{r15}\n li t0,{initial}\n csrw 0x801,t0\n .word {w}\n mv s0,x{low}\n mv s1,x{high}\n mv a0,s0\n call emit\n mv a0,s1\n call emit\n csrr a0,0x801\n call emit").unwrap();
                expected.push((op, i, initial, value, high_value, flag));
            }
        }
    }
    asm.push_str("j done\ntrap:\n li a0,0xdeadbeef\n call emit\n csrr a0,mcause\n call emit\n csrr a0,mtval\n call emit\ndone:\n li t0,0x100000\n li t1,0x5555\n sw t1,0(t0)\n1: j 1b\nemit:\n li t0,0x10000000\n li t1,28\n2: srl t2,a0,t1\n andi t2,t2,15\n li t3,10\n bltu t2,t3,3f\n addi t2,t2,39\n3: addi t2,t2,48\n sb t2,0(t0)\n addi t1,t1,-4\n bgez t1,2b\n li t2,10\n sb t2,0(t0)\n ret\n");
    let source = dir.0.join("oracle.s");
    let obj = dir.0.join("oracle.o");
    let elf = dir.0.join("oracle.elf");
    let cfg = dir.0.join("dsp.cfg");
    fs::write(&source, asm).unwrap();
    fs::write(
        &cfg,
        "[andes-config \"cpu\"]\n isa-dsp = \"on\"\n isa-p = \"on\"\n",
    )
    .unwrap();
    let run = |cmd: &mut Command| {
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };
    run(Command::new(bin.join("riscv32-elf-as"))
        .args(["-march=rv32imacp_zicsr_zifencei_xandes", "-mabi=ilp32"])
        .arg(&source)
        .arg("-o")
        .arg(&obj));
    run(Command::new(bin.join("riscv32-elf-ld"))
        .arg("-Ttext=0x80000000")
        .arg(&obj)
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
            "andes-n25f,p=true,xandesv5ops=true,xandesv5isa=true",
            "-readconfig",
        ])
        .arg(cfg)
        .args(["-nographic", "-monitor", "none", "-kernel"])
        .arg(elf));
    let output = String::from_utf8(out.stdout).unwrap();
    let values: Vec<u32> = output
        .lines()
        .map(|line| u32::from_str_radix(line, 16).unwrap())
        .collect();
    assert_eq!(
        values.len(),
        expected.len() * 3,
        "guest trap or truncated output: {}",
        output.chars().rev().take(200).collect::<String>()
    );
    for (pair, (op, i, initial, value, high, flag)) in values.chunks_exact(3).zip(&expected) {
        assert_eq!(
            (pair[0], pair[1], pair[2]),
            (*value, *high, *flag),
            "op={op:08x} case={i} initial={initial}"
        );
    }
    eprintln!(
        "AndeSight QEMU: {} direct register+OV comparisons, 247 instructions",
        expected.len()
    );
}
