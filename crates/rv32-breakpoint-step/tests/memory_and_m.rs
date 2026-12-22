use rv32_breakpoint_step::{
    emulate, plan, Access, AccessError, AccessKind, Capabilities, Effect, Error, RamBackend,
    RamRegion,
};
const CAPS: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
fn r(f3: u32, rd: u32, a: u32, b: u32) -> u32 {
    1 << 25 | b << 20 | a << 15 | f3 << 12 | rd << 7 | 0x33
}
fn load(f3: u32, rd: u32, rs1: u32, imm: i32) -> u32 {
    (imm as u32 & 0xfff) << 20 | rs1 << 15 | f3 << 12 | rd << 7 | 3
}
fn store(f3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let x = imm as u32 & 0xfff;
    (x >> 5) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | (x & 31) << 7 | 0x23
}
fn reference_m(f: u32, x: u32, y: u32) -> u32 {
    let a = x as i32 as i128;
    let b = y as i32 as i128;
    match f {
        0 => ((x as u64 * y as u64) & 0xffffffff) as u32,
        1 => ((a * b) >> 32) as u32,
        2 => ((a * y as i128) >> 32) as u32,
        3 => ((x as u64 * y as u64) >> 32) as u32,
        4 => {
            if y == 0 {
                u32::MAX
            } else {
                (a / b) as u32
            }
        }
        5 => {
            if y == 0 {
                u32::MAX
            } else {
                x / y
            }
        }
        6 => {
            if y == 0 {
                x
            } else {
                (a % b) as u32
            }
        }
        _ => {
            if y == 0 {
                x
            } else {
                x % y
            }
        }
    }
}
#[test]
fn rv32m_all_operations_and_boundaries() {
    let values = [0, 1, 2, 0x7fffffff, 0x80000000, 0xffffffff, 0x12345678];
    let mut regs = [0u32; 32];
    regs[5] = 0xa5a5a5a5;
    for &x in &values {
        for &y in &values {
            for op in 0..8 {
                regs[1] = x;
                regs[2] = y;
                let out = emulate(0x1000, &r(op, 5, 1, 2).to_le_bytes(), &regs, CAPS).unwrap();
                let result = out.write.map_or(regs[5], |w| {
                    assert_eq!(w.register, 5);
                    w.value
                });
                assert_eq!(result, reference_m(op, x, y), "op {op} x {x:x} y {y:x}");
                assert_eq!(out.next_pc, 0x1004);
            }
        }
    }
    regs[0] = 999;
    regs[1] = 7;
    assert_eq!(
        emulate(0x1000, &r(0, 0, 1, 0).to_le_bytes(), &regs, CAPS)
            .unwrap()
            .write,
        None
    );
    let zero_source = emulate(0x1000, &r(0, 5, 0, 1).to_le_bytes(), &regs, CAPS).unwrap();
    assert_eq!(zero_source.write.unwrap().value, 0); // x0 snapshot entry is ignored
    let without_m = Capabilities {
        multiply: false,
        ..CAPS
    };
    assert_eq!(
        emulate(0x1000, &r(0, 5, 1, 2).to_le_bytes(), &regs, without_m),
        Err(Error::Unsupported)
    );
}

#[derive(Default)]
struct Mock {
    reads: usize,
    writes: usize,
    allowed: bool,
    only_width: Option<u8>,
    fail: bool,
    last: Option<Access>,
    memory: [u8; 16],
}
impl RamBackend for Mock {
    type Error = &'static str;
    fn permits_exact(&self, access: Access) -> bool {
        self.allowed && self.only_width.is_none_or(|width| access.width == width)
    }
    fn read(&mut self, address: u32, out: &mut [u8]) -> Result<(), Self::Error> {
        self.reads += 1;
        self.last = Some(Access {
            address,
            width: out.len() as u8,
            kind: AccessKind::Read,
        });
        if self.fail {
            return Err("uncertain");
        }
        let i = (address - 0x1000) as usize;
        out.copy_from_slice(&self.memory[i..i + out.len()]);
        Ok(())
    }
    fn write(&mut self, address: u32, data: &[u8]) -> Result<(), Self::Error> {
        self.writes += 1;
        self.last = Some(Access {
            address,
            width: data.len() as u8,
            kind: AccessKind::Write,
        });
        if self.fail {
            self.memory[(address - 0x1000) as usize] = data[0]; // simulate partial write
            return Err("uncertain");
        }
        let i = (address - 0x1000) as usize;
        self.memory[i..i + data.len()].copy_from_slice(data);
        Ok(())
    }
}
fn region() -> RamRegion {
    RamRegion::new(0x1000, 16, true, true).unwrap()
}
fn pl(w: u32, regs: &[u32; 32]) -> Effect {
    plan(0x2000, &w.to_le_bytes(), regs, CAPS).unwrap()
}
fn pc(h: u16, regs: &[u32; 32]) -> Effect {
    plan(0x2000, &h.to_le_bytes(), regs, CAPS).unwrap()
}
fn get_load(effect: Effect) -> rv32_breakpoint_step::Load {
    if let Effect::Load(x) = effect {
        x
    } else {
        panic!("not load")
    }
}
fn get_store(effect: Effect) -> rv32_breakpoint_step::Store {
    if let Effect::Store(x) = effect {
        x
    } else {
        panic!("not store")
    }
}
#[test]
fn ram_loads_sign_zero_and_x0_still_read() {
    let mut regs = [0u32; 32];
    regs[1] = 0x1004;
    regs[5] = 123;
    regs[0] = 0xbad;
    let mut mem = Mock {
        allowed: true,
        ..Default::default()
    };
    mem.memory[0..4].copy_from_slice(&[0x80, 0xff, 0x34, 0x80]);
    for (f, imm, width, expected) in [
        (0, -4, 1, 0xffffff80), // LB, 8 bits
        (4, -4, 1, 0x80),       // LBU, 8 bits
        (1, -4, 2, 0xffffff80), // LH, 16 bits
        (5, -4, 2, 0xff80),     // LHU, 16 bits
        (2, -4, 4, 0x8034ff80), // LW, 32 bits
    ] {
        let planned = get_load(pl(load(f, 5, 1, imm), &regs));
        assert_eq!(mem.reads, 0, "planning must not touch memory");
        assert_eq!(
            planned.access(),
            Access {
                address: 0x1000,
                width,
                kind: AccessKind::Read
            }
        );
        let step = planned.resolve(&region(), &mut mem).unwrap();
        assert_eq!(
            mem.last,
            Some(Access {
                address: 0x1000,
                width,
                kind: AccessKind::Read
            })
        );
        assert_eq!(step.write.unwrap().value, expected);
        assert_eq!(step.next_pc, 0x2004);
        assert_eq!(mem.reads, 1);
        assert_eq!(mem.writes, 0);
        mem.reads = 0;
    }
    let step = get_load(pl(load(2, 0, 1, -4), &regs))
        .resolve(&region(), &mut mem)
        .unwrap();
    assert_eq!(mem.reads, 1);
    assert_eq!(
        mem.last,
        Some(Access {
            address: 0x1000,
            width: 4,
            kind: AccessKind::Read
        })
    );
    assert_eq!(step.write, None);
    assert_eq!(step.next_pc, 0x2004);
    mem.reads = 0;
    let step = get_load(pl(load(0, 0, 1, -4), &regs))
        .resolve(&region(), &mut mem)
        .unwrap();
    assert_eq!(mem.reads, 1);
    assert_eq!(
        mem.last,
        Some(Access {
            address: 0x1000,
            width: 1,
            kind: AccessKind::Read
        })
    );
    assert_eq!(step.write, None);
    mem.reads = 0;
    let step = get_load(pl(load(1, 0, 1, -4), &regs))
        .resolve(&region(), &mut mem)
        .unwrap();
    assert_eq!(mem.reads, 1);
    assert_eq!(
        mem.last,
        Some(Access {
            address: 0x1000,
            width: 2,
            kind: AccessKind::Read
        })
    );
    assert_eq!(step.write, None);
}
#[test]
fn stores_exactly_once_low_bytes_and_failure() {
    let mut regs = [0u32; 32];
    regs[1] = 0x1008;
    regs[2] = 0xa1b2c3d4;
    for (f, width) in [(0, 1usize), (1, 2), (2, 4)] {
        let mut mem = Mock {
            allowed: true,
            ..Default::default()
        };
        let effect = get_store(pl(store(f, 1, 2, -4), &regs));
        assert_eq!(
            effect.access(),
            Access {
                address: 0x1004,
                width: width as u8,
                kind: AccessKind::Write
            }
        );
        assert_eq!(effect.data_le(), [0xd4, 0xc3, 0xb2, 0xa1]);
        assert_eq!(mem.writes, 0);
        let step = effect.commit(&region(), &mut mem).unwrap();
        assert_eq!(step.next_pc, 0x2004);
        assert_eq!(step.write, None);
        assert_eq!(mem.writes, 1);
        assert_eq!(mem.reads, 0);
        assert_eq!(
            mem.last,
            Some(Access {
                address: 0x1004,
                width: width as u8,
                kind: AccessKind::Write
            })
        );
        assert_eq!(
            &mem.memory[4..4 + width],
            &[0xd4, 0xc3, 0xb2, 0xa1][..width]
        );
    }
    let mut mem = Mock {
        allowed: true,
        fail: true,
        ..Default::default()
    };
    assert_eq!(
        get_store(pl(store(2, 1, 2, -4), &regs)).commit(&region(), &mut mem),
        Err(AccessError::Backend("uncertain"))
    );
    assert_eq!(mem.writes, 1); // no automatic retry
    assert_eq!(&mem.memory[4..8], &[0xd4, 0, 0, 0]); // failed write may have changed RAM
}
#[test]
fn deny_unknown_mmio_misaligned_and_out_of_range_before_access() {
    let mut regs = [0u32; 32];
    regs[1] = 0x1001;
    let mut mem = Mock {
        allowed: true,
        ..Default::default()
    };
    let l = get_load(pl(load(2, 5, 1, 0), &regs));
    assert!(matches!(
        l.resolve(&region(), &mut mem),
        Err(AccessError::Misaligned(_))
    ));
    assert_eq!(mem.reads, 0);
    regs[1] = 0x1000;
    mem.allowed = false;
    assert_eq!(
        get_load(pl(load(0, 5, 1, 0), &regs)).resolve(&region(), &mut mem),
        Err(AccessError::Denied)
    );
    assert_eq!(
        get_store(pl(store(0, 1, 0, 0), &regs)).commit(&region(), &mut mem),
        Err(AccessError::Denied)
    );
    assert_eq!((mem.reads, mem.writes), (0, 0));
    mem.allowed = true;
    let readonly = RamRegion::new(0x1000, 16, true, false).unwrap();
    assert_eq!(
        get_store(pl(store(0, 1, 0, 0), &regs)).commit(&readonly, &mut mem),
        Err(AccessError::Denied)
    );
    let writeonly = RamRegion::new(0x1000, 16, false, true).unwrap();
    assert_eq!(
        get_load(pl(load(0, 5, 1, 0), &regs)).resolve(&writeonly, &mut mem),
        Err(AccessError::Denied)
    );
    regs[1] = 0x1010;
    assert_eq!(
        get_load(pl(load(0, 5, 1, 0), &regs)).resolve(&region(), &mut mem),
        Err(AccessError::Denied)
    );
    regs[1] = 0xffff_ffff;
    let wrapped = get_load(pl(load(0, 5, 1, 1), &regs));
    assert_eq!(wrapped.access().address, 0);
    assert_eq!(
        wrapped.resolve(&region(), &mut mem),
        Err(AccessError::Denied)
    );
    regs[1] = 0xf300_0000; // peripheral address is outside the certified region
    assert_eq!(
        get_load(pl(load(2, 0, 1, 0), &regs)).resolve(&region(), &mut mem),
        Err(AccessError::Denied)
    );
    regs[1] = 0x1001;
    assert!(matches!(
        get_store(pl(store(1, 1, 0, 0), &regs)).commit(&region(), &mut mem),
        Err(AccessError::Misaligned(_))
    ));
    assert_eq!((mem.reads, mem.writes), (0, 0));
    assert!(RamRegion::new(0xffff_fff0, 17, true, true).is_none());
    assert!(RamRegion::new(0xffff_fff0, 16, true, true).is_some());
}
#[test]
fn compressed_memory_known_assembler_vectors() {
    let mut regs = [0u32; 32];
    regs[11] = 0xfc0;
    regs[2] = 0xf80;
    regs[10] = 0x44332211;
    let mut mem = Mock {
        allowed: true,
        ..Default::default()
    };
    mem.memory[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    let l = get_load(pc(0x41e8, &regs));
    assert_eq!(l.access().address, 0x1004);
    assert_eq!(
        l.resolve(&region(), &mut mem).unwrap().write.unwrap().value,
        0x78563412
    );
    assert_eq!(
        mem.last,
        Some(Access {
            address: 0x1004,
            width: 4,
            kind: AccessKind::Read
        })
    );
    let st = get_store(pc(0xc1e8, &regs));
    assert_eq!(st.access().address, 0x1004);
    st.commit(&region(), &mut mem).unwrap();
    assert_eq!(
        mem.last,
        Some(Access {
            address: 0x1004,
            width: 4,
            kind: AccessKind::Write
        })
    );
    assert_eq!(&mem.memory[4..8], &[0x11, 0x22, 0x33, 0x44]);
    regs[10] = 0;
    let l = get_load(pc(0x451a, &regs));
    assert_eq!(l.access().address, 0x1004);
    let lwsp = l.resolve(&region(), &mut mem).unwrap();
    assert_eq!(lwsp.next_pc, 0x2002);
    assert_eq!(lwsp.write.unwrap().value, 0x44332211);
    assert_eq!(
        mem.last,
        Some(Access {
            address: 0x1004,
            width: 4,
            kind: AccessKind::Read
        })
    );
    regs[10] = 0x44332211;
    mem.memory[4..8].fill(0);
    let st = get_store(pc(0xc32a, &regs));
    assert_eq!(st.access().address, 0x1004);
    st.commit(&region(), &mut mem).unwrap();
    assert_eq!(
        mem.last,
        Some(Access {
            address: 0x1004,
            width: 4,
            kind: AccessKind::Write
        })
    );
    assert_eq!((mem.reads, mem.writes), (2, 2));
    assert_eq!(&mem.memory[4..8], &[0x11, 0x22, 0x33, 0x44]);
    assert_eq!(
        plan(0x2000, &0x4002u16.to_le_bytes(), &regs, CAPS),
        Err(Error::IllegalInstruction)
    ); // C.LWSP x0
}

#[test]
fn top_of_address_space_and_read_failure_are_bounded() {
    struct Top {
        reads: usize,
    }
    impl RamBackend for Top {
        type Error = &'static str;
        fn permits_exact(&self, _: Access) -> bool {
            true
        }
        fn read(&mut self, address: u32, out: &mut [u8]) -> Result<(), Self::Error> {
            assert_eq!(address, u32::MAX);
            self.reads += 1;
            out[0] = 0x80;
            Ok(())
        }
        fn write(&mut self, _: u32, _: &[u8]) -> Result<(), Self::Error> {
            unreachable!()
        }
    }
    let mut regs = [0u32; 32];
    regs[1] = u32::MAX;
    regs[5] = 123;
    let top = RamRegion::new(0xffff_fff0, 16, true, false).unwrap();
    let mut backend = Top { reads: 0 };
    let step = get_load(pl(load(0, 5, 1, 0), &regs))
        .resolve(&top, &mut backend)
        .unwrap();
    assert_eq!(backend.reads, 1);
    assert_eq!(step.write.unwrap().value, 0xffff_ff80);

    regs[1] = 0x1000;
    let mut backend = Mock {
        allowed: true,
        fail: true,
        ..Default::default()
    };
    assert_eq!(
        get_load(pl(load(0, 0, 1, 0), &regs)).resolve(&region(), &mut backend),
        Err(AccessError::Backend("uncertain"))
    );
    assert_eq!(backend.reads, 1); // x0 load is not skipped, even on a failed read
}

#[test]
fn backend_without_exact_width_blocks_before_access() {
    let mut regs = [0u32; 32];
    regs[1] = 0x1000;
    let mut backend = Mock {
        allowed: true,
        only_width: Some(4),
        ..Default::default()
    };
    assert_eq!(
        get_load(pl(load(0, 0, 1, 0), &regs)).resolve(&region(), &mut backend),
        Err(AccessError::Denied)
    );
    assert_eq!(
        get_store(pl(store(1, 1, 0, 0), &regs)).commit(&region(), &mut backend),
        Err(AccessError::Denied)
    );
    assert_eq!((backend.reads, backend.writes), (0, 0));
    let step = get_load(pl(load(2, 0, 1, 0), &regs))
        .resolve(&region(), &mut backend)
        .unwrap();
    assert_eq!(step.write, None);
    assert_eq!(backend.reads, 1);
    assert_eq!(
        backend.last,
        Some(Access {
            address: 0x1000,
            width: 4,
            kind: AccessKind::Read
        })
    );
    get_store(pl(store(2, 1, 0, 0), &regs))
        .commit(&region(), &mut backend)
        .unwrap();
    assert_eq!((backend.reads, backend.writes), (1, 1));
    assert_eq!(
        backend.last,
        Some(Access {
            address: 0x1000,
            width: 4,
            kind: AccessKind::Write
        })
    );
}

#[test]
fn unsupported_64bit_memory_is_not_silently_widened_or_split() {
    let regs = [0u32; 32];
    // FLD/FSD require 8-byte floating-point accesses and are unsupported here.
    for instruction in [0x00003007u32, 0x00003027u32] {
        assert_eq!(
            plan(0x2000, &instruction.to_le_bytes(), &regs, CAPS),
            Err(Error::Unsupported)
        );
    }
}
