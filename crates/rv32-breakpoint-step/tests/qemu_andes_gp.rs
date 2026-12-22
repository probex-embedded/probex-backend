//! Offline AndeSight assembler and QEMU comparison for GP-relative memory.
use rv32_breakpoint_step::{plan, Access, AccessKind, Capabilities, Effect, RamBackend, RamRegion};
use std::{fmt::Write as _, fs, path::PathBuf, process::Command};
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Mem {
    bytes: [u8; 4],
    address: u32,
    calls: Vec<Access>,
}
impl RamBackend for Mem {
    type Error = ();
    fn permits_exact(&self, a: Access) -> bool {
        a.address >= self.address && a.address as u64 + a.width as u64 <= self.address as u64 + 4
    }
    fn read(&mut self, addr: u32, out: &mut [u8]) -> Result<(), ()> {
        self.calls.push(Access {
            address: addr,
            width: out.len() as u8,
            kind: AccessKind::Read,
        });
        let off = (addr - self.address) as usize;
        out.copy_from_slice(&self.bytes[off..off + out.len()]);
        Ok(())
    }
    fn write(&mut self, addr: u32, data: &[u8]) -> Result<(), ()> {
        self.calls.push(Access {
            address: addr,
            width: data.len() as u8,
            kind: AccessKind::Write,
        });
        let off = (addr - self.address) as usize;
        self.bytes[off..off + data.len()].copy_from_slice(data);
        Ok(())
    }
}
#[test]
#[ignore = "requires AndeSight QEMU and binutils"]
fn gp_memory_vs_qemu() {
    let root = PathBuf::from("/opt/Andestech/AndeSight_STD_v542");
    let bin = root.join("toolchains/nds32le-elf-newlib-v5/bin");
    let qemu = root.join("QEMU/qemu-system-riscv32");
    let tmp = Scratch(std::env::temp_dir().join(format!("rv32-gp-qemu-{}", std::process::id())));
    fs::create_dir_all(&tmp.0).unwrap();
    let src = tmp.0.join("cases.s");
    let obj = tmp.0.join("cases.o");
    let raw = tmp.0.join("cases.bin");
    let cfg = tmp.0.join("dsp.cfg");
    let mut assembly = String::from(".option norvc\n.section .probe,\"ax\"\n");
    let mut cases = Vec::new();
    for (name, width, read) in [
        ("addigp", 0, true),
        ("lbgp", 1, true),
        ("lbugp", 1, true),
        ("lhgp", 2, true),
        ("lhugp", 2, true),
        ("lwgp", 4, true),
        ("sbgp", 1, false),
        ("shgp", 2, false),
        ("swgp", 4, false),
    ] {
        for i in -8..=8 {
            let offset = i * if width == 0 { 1 } else { width as i32 };
            let reg = if read { "a0" } else { "a1" };
            writeln!(assembly, "nds.{name} {reg},{offset}").unwrap();
            cases.push((name, width, read, offset));
        }
    }
    fs::write(&src, assembly).unwrap();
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
        .arg(&obj));
    run(Command::new(bin.join("riscv32-elf-objcopy"))
        .args(["-O", "binary", "-j", ".probe"])
        .arg(&obj)
        .arg(&raw));
    let bytes = fs::read(raw).unwrap();
    assert_eq!(bytes.len(), cases.len() * 4);
    let mut guest=String::from(".option norvc\n.option norelax\n.section .text\n.globl _start\n_start:\n la t0,trap\n csrw mtvec,t0\n");
    let mut expected = Vec::new();
    for (index, ((name, width, read, offset), chunk)) in
        cases.iter().zip(bytes.chunks_exact(4)).enumerate()
    {
        let w = u32::from_le_bytes(chunk.try_into().unwrap());
        let gp = 0x8001_0040u32;
        let addr = gp.wrapping_add(*offset as u32);
        let aligned = addr & !3;
        let baseline = 0x80ff_7f01u32 ^ index as u32;
        let source = 0x8bcd_efa5u32;
        let mut regs = [0u32; 32];
        regs[3] = gp;
        regs[11] = source;
        let mut mem = Mem {
            bytes: baseline.to_le_bytes(),
            address: aligned,
            calls: Vec::new(),
        };
        let region = RamRegion::new(aligned, 4, true, true).unwrap();
        let effect = plan(
            0x80000000,
            chunk,
            &regs,
            Capabilities {
                compressed: true,
                multiply: true,
                bitmanip: true,
                zbc: true,
            },
        )
        .unwrap();
        let step = match effect {
            Effect::Registers(s) => s,
            Effect::Load(l) => {
                assert_eq!(l.access().address, addr);
                assert_eq!(l.access().width, *width);
                l.resolve(&region, &mut mem).unwrap()
            }
            Effect::Store(s) => {
                assert_eq!(s.access().address, addr);
                assert_eq!(s.access().width, *width);
                s.commit(&region, &mut mem).unwrap()
            }
        };
        assert_eq!(mem.calls.len(), usize::from(*width != 0));
        let result = step.write.map_or(0, |x| x.value);
        let after = u32::from_le_bytes(mem.bytes);
        writeln!(guest," li gp,{gp}\n li t0,{aligned}\n li t1,{baseline}\n sw t1,0(t0)\n li a0,0\n li a1,{source}\n .word {w}\n mv s0,a0\n li t0,{aligned}\n lw s1,0(t0)\n mv a0,s0\n call emit\n mv a0,s1\n call emit").unwrap();
        expected.push((*name, *offset, *read, result, after));
    }
    guest.push_str("j done\ntrap:\n li a0,0xdeadbeef\n call emit\n csrr a0,mcause\n call emit\n csrr a0,mtval\n call emit\ndone:\n li t0,0x100000\n li t1,0x5555\n sw t1,0(t0)\n1: j 1b\nemit:\n li t0,0x10000000\n li t1,28\n2: srl t2,a0,t1\n andi t2,t2,15\n li t3,10\n bltu t2,t3,3f\n addi t2,t2,39\n3: addi t2,t2,48\n sb t2,0(t0)\n addi t1,t1,-4\n bgez t1,2b\n li t2,10\n sb t2,0(t0)\n ret\n");
    let source = tmp.0.join("guest.s");
    let go = tmp.0.join("guest.o");
    let elf = tmp.0.join("guest.elf");
    fs::write(&source, guest).unwrap();
    fs::write(
        &cfg,
        "[andes-config \"cpu\"]\n isa-dsp = \"on\"\n isa-p = \"on\"\n",
    )
    .unwrap();
    run(Command::new(bin.join("riscv32-elf-as"))
        .args(["-march=rv32imacp_zicsr_zifencei_xandes", "-mabi=ilp32"])
        .arg(&source)
        .arg("-o")
        .arg(&go));
    run(Command::new(bin.join("riscv32-elf-ld"))
        .arg("-Ttext=0x80000000")
        .arg(&go)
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
    let text = String::from_utf8(out.stdout).unwrap();
    let actual: Vec<u32> = text
        .lines()
        .map(|x| u32::from_str_radix(x, 16).unwrap())
        .collect();
    assert_eq!(actual.len(), expected.len() * 2, "guest failed {text}");
    for (actual, (name, offset, _, r, m)) in actual.chunks_exact(2).zip(&expected) {
        assert_eq!((actual[0], actual[1]), (*r, *m), "{name} {offset}");
    }
    eprintln!("{} GP instruction comparisons", expected.len());
}
