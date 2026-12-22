use rv32_breakpoint_step::{
    emulate, plan, plan_mmode, BreakpointBehavior, Capabilities, CsrAccess, CsrEntry, CsrPolicy,
    CsrWrite, Error, LeastPrivilege, MachineProfile, MachineState, Privilege, RegisterWrite,
    TrapKind,
};
const CAPS: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
const BASE: MachineProfile = MachineProfile {
    baseline_traps: Some(true),
    least_privilege: Some(LeastPrivilege::User),
    breakpoint: Some(BreakpointBehavior::ExceptionWithZeroTval),
};
fn e(addr: u16, value: Option<u32>, policy: CsrPolicy) -> CsrEntry {
    CsrEntry {
        address: addr,
        value,
        policy,
    }
}
fn state(csrs: &[CsrEntry]) -> MachineState<'_> {
    MachineState {
        privilege: Some(Privilege::Machine),
        csrs,
    }
}
fn csr(addr: u16, f3: u32, rd: u32, source: u32) -> [u8; 4] {
    ((addr as u32) << 20 | source << 15 | f3 << 12 | rd << 7 | 0x73).to_le_bytes()
}
fn exec(
    code: &[u8],
    regs: &[u32; 32],
    csrs: &[CsrEntry],
    profile: MachineProfile,
) -> Result<rv32_breakpoint_step::MachineEffect, Error> {
    plan_mmode(0x1002, code, regs, CAPS, &state(csrs), profile)
}
#[test]
fn six_csr_forms_and_aliasing() {
    let mut regs = [0u32; 32];
    regs[1] = 0x0f;
    regs[5] = 0x7777;
    let entries = [e(0x340, Some(0xf0), CsrPolicy::PlainReadWrite)];
    let original_regs = regs;
    let original_entries = entries;
    for (f3, source, expected) in [
        (1, 1, 0x0f),
        (2, 1, 0xff),
        (3, 1, 0xf0),
        (5, 7, 7),
        (6, 7, 0xf7),
        (7, 7, 0xf0),
    ] {
        let out = exec(&csr(0x340, f3, 5, source), &regs, &entries, BASE).unwrap();
        assert_eq!(
            out.register,
            Some(RegisterWrite {
                register: 5,
                value: 0xf0
            })
        );
        assert_eq!(
            out.csrs,
            [CsrWrite {
                address: 0x340,
                value: expected
            }]
        );
        assert_eq!(
            out.csr_access,
            Some(CsrAccess {
                address: 0x340,
                read: true,
                write: true
            })
        );
        assert_eq!(out.next_pc, 0x1006);
        assert_eq!(out.privilege, Privilege::Machine);
    }
    assert_eq!(regs, original_regs);
    assert_eq!(entries, original_entries);
    regs[1] = 0x12;
    let out = exec(&csr(0x340, 1, 1, 1), &regs, &entries, BASE).unwrap();
    assert_eq!(
        out.register,
        Some(RegisterWrite {
            register: 1,
            value: 0xf0
        })
    );
    assert_eq!(out.csrs[0].value, 0x12); // source before destination
    assert_eq!(original_regs[5], 0x7777);
    assert_eq!(entries, original_entries);
}
#[test]
fn csr_read_write_suppression_and_zero_value_not_zero_register() {
    let mut regs = [0u32; 32];
    regs[0] = 0xdeadbeef;
    regs[3] = 0;
    let no_snapshot = [e(0x340, None, CsrPolicy::PlainReadWrite)];
    let out = exec(&csr(0x340, 1, 0, 0), &regs, &no_snapshot, BASE).unwrap();
    assert_eq!(out.register, None);
    assert_eq!(
        out.csrs,
        [CsrWrite {
            address: 0x340,
            value: 0
        }]
    );
    assert_eq!(
        out.csr_access,
        Some(CsrAccess {
            address: 0x340,
            read: false,
            write: true
        })
    );
    let out = exec(&csr(0x340, 5, 0, 7), &regs, &no_snapshot, BASE).unwrap();
    assert_eq!(out.csrs[0].value, 7);
    assert!(!out.csr_access.unwrap().read);
    for f3 in [2, 3, 6, 7] {
        assert_eq!(
            exec(&csr(0x340, f3, 0, 0), &regs, &no_snapshot, BASE),
            Err(Error::NeedsState)
        );
        let snap = [e(0x340, Some(0x1234), CsrPolicy::PlainReadWrite)];
        let out = exec(&csr(0x340, f3, 0, 0), &regs, &snap, BASE).unwrap();
        assert!(out.csrs.is_empty());
        assert_eq!(out.register, None);
        assert_eq!(
            out.csr_access,
            Some(CsrAccess {
                address: 0x340,
                read: true,
                write: false
            })
        );
    }
    let snap = [e(0x340, Some(0x1234), CsrPolicy::PlainReadWrite)];
    let out = exec(&csr(0x340, 2, 0, 3), &regs, &snap, BASE).unwrap();
    assert_eq!(
        out.csrs,
        [CsrWrite {
            address: 0x340,
            value: 0x1234
        }]
    );
    assert!(out.csr_access.unwrap().write); // rs1 != x0, even though its value is zero
}
#[test]
fn whitelist_policy_and_readonly() {
    let regs = [0u32; 32];
    let ro = [e(0xf14, Some(9), CsrPolicy::PlainReadOnly)];
    let out = exec(&csr(0xf14, 2, 5, 0), &regs, &ro, BASE).unwrap();
    assert_eq!(out.register.unwrap().value, 9);
    assert_eq!(
        exec(&csr(0xf14, 1, 0, 0), &regs, &ro, BASE),
        Err(Error::IllegalInstruction)
    );
    // x3 contains zero, but CSRRS still attempts a CSR write because rs1 != x0.
    assert_eq!(
        exec(&csr(0xf14, 2, 0, 3), &regs, &ro, BASE),
        Err(Error::IllegalInstruction)
    );
    let imm_read = exec(&csr(0xf14, 6, 0, 0), &regs, &ro, BASE).unwrap();
    assert_eq!(
        imm_read.csr_access,
        Some(CsrAccess {
            address: 0xf14,
            read: true,
            write: false
        })
    );

    let status = [e(0x300, Some(0x1888), CsrPolicy::SnapshotOnly)];
    assert_eq!(
        exec(&csr(0x300, 2, 5, 0), &regs, &status, BASE)
            .unwrap()
            .register
            .unwrap()
            .value,
        0x1888
    );
    assert_eq!(
        exec(&csr(0x300, 1, 0, 0), &regs, &status, BASE),
        Err(Error::Unsupported)
    );
    assert_eq!(
        exec(&csr(0x7c0, 2, 5, 0), &regs, &[], BASE),
        Err(Error::Unsupported)
    );
    assert_eq!(
        exec(&csr(0x340, 2, 5, 0), &regs, &[], BASE),
        Err(Error::NeedsState)
    );
    let invalid = [e(0x300, Some(0), CsrPolicy::PlainReadWrite)];
    assert_eq!(
        exec(&csr(0x300, 1, 5, 1), &regs, &invalid, BASE),
        Err(Error::Unsupported)
    );
    let duplicate = [ro[0], ro[0]];
    assert_eq!(
        exec(&csr(0xf14, 2, 5, 0), &regs, &duplicate, BASE),
        Err(Error::InvalidInput)
    );
}
#[test]
fn mret_restores_mie_and_resets_mpp_to_actual_lowest_mode() {
    let regs = [0u32; 32];
    let inst = 0x30200073u32.to_le_bytes();
    for mie in [0, 8] {
        for mpie in [0, 0x80] {
            for least in [LeastPrivilege::Machine, LeastPrivilege::User] {
                // FS/XS/VS are not Dirty, so the read-only SD snapshot must be clear.
                let before = 0x25a4_0000 | 0x1800 | mie | mpie;
                let csrs = [
                    e(0x300, Some(before), CsrPolicy::SnapshotOnly),
                    e(0x341, Some(0x2002), CsrPolicy::SnapshotOnly),
                ];
                let profile = MachineProfile {
                    least_privilege: Some(least),
                    ..BASE
                };
                let out = exec(&inst, &regs, &csrs, profile).unwrap();
                let expected = (before & !(8 | 0x80 | 0x1800))
                    | if mpie != 0 { 8 } else { 0 }
                    | 0x80
                    | if least == LeastPrivilege::Machine {
                        0x1800
                    } else {
                        0
                    };
                assert_eq!(
                    out.csrs,
                    [CsrWrite {
                        address: 0x300,
                        value: expected
                    }]
                );
                assert_eq!(out.next_pc, 0x2002);
                assert_eq!(out.trap, None);
            }
        }
    }
}
#[test]
fn mret_blocks_lower_modes_and_unknown_target_state() {
    let regs = [0u32; 32];
    let inst = 0x30200073u32.to_le_bytes();
    for mpp in [0, 1, 2] {
        let csrs = [
            e(0x300, Some(mpp << 11), CsrPolicy::SnapshotOnly),
            e(0x341, Some(0x2000), CsrPolicy::SnapshotOnly),
        ];
        assert_eq!(exec(&inst, &regs, &csrs, BASE), Err(Error::Unsupported));
    }
    let csrs = [
        e(0x300, Some(0x1800), CsrPolicy::SnapshotOnly),
        e(0x341, Some(0x2001), CsrPolicy::SnapshotOnly),
    ];
    assert_eq!(
        exec(&inst, &regs, &csrs, BASE),
        Err(Error::InstructionAddressMisaligned(0x2001))
    );
    let csrs = [
        e(0x300, Some(0x1800), CsrPolicy::SnapshotOnly),
        e(0x341, Some(0x2000), CsrPolicy::SnapshotOnly),
    ];
    assert_eq!(
        exec(
            &inst,
            &regs,
            &csrs,
            MachineProfile {
                least_privilege: None,
                ..BASE
            }
        ),
        Err(Error::NeedsState)
    );
    assert_eq!(
        exec(
            &inst,
            &regs,
            &csrs,
            MachineProfile {
                baseline_traps: None,
                ..BASE
            }
        ),
        Err(Error::NeedsState)
    );
    assert_eq!(
        exec(
            &inst,
            &regs,
            &csrs,
            MachineProfile {
                baseline_traps: Some(false),
                ..BASE
            }
        ),
        Err(Error::Unsupported)
    );
    assert_eq!(exec(&inst, &regs, &csrs[..1], BASE), Err(Error::NeedsState));
}
#[test]
fn sync_traps_enter_base_for_direct_and_vectored_and_preserve_status() {
    let regs = [0u32; 32];
    for mode in [0, 1] {
        for mie in [0, 8] {
            let before = 0x0042_0000 | 0x80 | mie;
            let csrs = [
                e(0x300, Some(before), CsrPolicy::SnapshotOnly),
                e(0x305, Some(0x8000 | mode), CsrPolicy::SnapshotOnly),
            ];
            let out = exec(&0x00000073u32.to_le_bytes(), &regs, &csrs, BASE).unwrap();
            let expected =
                (before & !(8 | 0x80 | 0x1800)) | if mie != 0 { 0x80 } else { 0 } | 0x1800;
            assert_eq!(out.next_pc, 0x8000);
            assert_eq!(out.trap, Some(TrapKind::EcallFromMachine));
            assert_eq!(
                out.csrs,
                [
                    CsrWrite {
                        address: 0x300,
                        value: expected
                    },
                    CsrWrite {
                        address: 0x341,
                        value: 0x1002
                    },
                    CsrWrite {
                        address: 0x342,
                        value: 11
                    },
                    CsrWrite {
                        address: 0x343,
                        value: 0
                    }
                ]
            );
        }
    }
}
#[test]
fn ebreak_requires_real_debug_routing_and_tval_policy() {
    let regs = [0u32; 32];
    let csrs = [
        e(0x300, Some(8), CsrPolicy::SnapshotOnly),
        e(0x305, Some(0x8001), CsrPolicy::SnapshotOnly),
    ];
    for bytes in [&[0x73, 0, 0x10, 0][..], &[0x02, 0x90][..]] {
        for (behavior, tval) in [
            (BreakpointBehavior::ExceptionWithZeroTval, 0),
            (BreakpointBehavior::ExceptionWithPcTval, 0x1002),
        ] {
            let out = exec(
                bytes,
                &regs,
                &csrs,
                MachineProfile {
                    breakpoint: Some(behavior),
                    ..BASE
                },
            )
            .unwrap();
            assert_eq!(out.next_pc, 0x8000);
            assert_eq!(out.trap, Some(TrapKind::Breakpoint));
            assert_eq!(
                out.csrs[2],
                CsrWrite {
                    address: 0x342,
                    value: 3
                }
            );
            assert_eq!(
                out.csrs[3],
                CsrWrite {
                    address: 0x343,
                    value: tval
                }
            );
        }
        assert_eq!(
            exec(
                bytes,
                &regs,
                &csrs,
                MachineProfile {
                    breakpoint: None,
                    ..BASE
                }
            ),
            Err(Error::NeedsState)
        );
        assert_eq!(
            exec(
                bytes,
                &regs,
                &csrs,
                MachineProfile {
                    breakpoint: Some(BreakpointBehavior::DebugEntry),
                    ..BASE
                }
            ),
            Err(Error::Unsupported)
        );
    }
    let invalid = [csrs[0], e(0x305, Some(0x8002), CsrPolicy::SnapshotOnly)];
    assert_eq!(
        exec(&0x00000073u32.to_le_bytes(), &regs, &invalid, BASE),
        Err(Error::Unsupported)
    );
}
#[test]
fn unknown_privilege_and_existing_plan_report_missing_state() {
    let regs = [0u32; 32];
    let code = 0x00000073u32.to_le_bytes();
    assert_eq!(
        plan_mmode(0x1000, &code, &regs, CAPS, &MachineState::default(), BASE),
        Err(Error::NeedsState)
    );
    let user = MachineState {
        privilege: Some(Privilege::User),
        csrs: &[],
    };
    assert_eq!(
        plan_mmode(0x1000, &code, &regs, CAPS, &user, BASE),
        Err(Error::Unsupported)
    );
    assert_eq!(plan(0x1000, &code, &regs, CAPS), Err(Error::NeedsState));
    assert_eq!(
        emulate(0x1000, &0x9002u16.to_le_bytes(), &regs, CAPS),
        Err(Error::NeedsState)
    );
    assert_eq!(
        exec(&0x10500073u32.to_le_bytes(), &regs, &[], BASE),
        Err(Error::Unsupported)
    ); // WFI
}

#[test]
fn explicit_bit_patterns_for_return_and_trap() {
    let regs = [0u32; 32];
    let state0 = [
        e(0x300, Some(0x1800), CsrPolicy::SnapshotOnly),
        e(0x341, Some(0x2000), CsrPolicy::SnapshotOnly),
    ];
    let mret = 0x30200073u32.to_le_bytes();
    assert_eq!(
        exec(&mret, &regs, &state0, BASE).unwrap().csrs[0].value,
        0x80
    );
    let state1 = [e(0x300, Some(0x1880), CsrPolicy::SnapshotOnly), state0[1]];
    assert_eq!(
        exec(&mret, &regs, &state1, BASE).unwrap().csrs[0].value,
        0x88
    );
    assert_eq!(
        exec(
            &mret,
            &regs,
            &state1,
            MachineProfile {
                least_privilege: Some(LeastPrivilege::Machine),
                ..BASE
            }
        )
        .unwrap()
        .csrs[0]
            .value,
        0x1888
    );
    let trap = [
        e(0x300, Some(8), CsrPolicy::SnapshotOnly),
        e(0x305, Some(0x8000), CsrPolicy::SnapshotOnly),
    ];
    assert_eq!(
        exec(&0x00000073u32.to_le_bytes(), &regs, &trap, BASE)
            .unwrap()
            .csrs[0]
            .value,
        0x1880
    );
}
