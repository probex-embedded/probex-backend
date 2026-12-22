use rv32_breakpoint_step::{
    plan_privileged, Capabilities, CsrEntry, CsrPolicy, Error, MachineProfile, MachineState,
    Privilege, PrivilegeModes,
};
const C: Capabilities = Capabilities {
    compressed: true,
    multiply: true,
    bitmanip: true,
    zbc: true,
};
const MODES: PrivilegeModes = PrivilegeModes {
    supervisor: true,
    user: true,
    sstatus_mask: None,
    status_writable_mask: None,
};
fn ins(f3: u32, rd: u32, src: u32) -> [u8; 4] {
    (0x80100073 | src << 15 | f3 << 12 | rd << 7).to_le_bytes()
}
#[test]
fn ucode_all_forms_suppression_reserved_bits_and_user_privilege() {
    let csrs = [CsrEntry {
        address: 0x801,
        value: Some(1),
        policy: CsrPolicy::PlainReadWrite,
    }];
    let mut r = [0u32; 32];
    r[1] = 0xffff_fffe;
    let state = MachineState {
        privilege: Some(Privilege::User),
        csrs: &csrs,
    };
    for f3 in [1, 2, 3, 5, 6, 7] {
        let e = plan_privileged(
            0x1000,
            &ins(f3, 2, 1),
            &r,
            C,
            &state,
            MachineProfile::default(),
            MODES,
        )
        .unwrap();
        assert_eq!(e.register.unwrap().value, 1);
        let expected = match f3 {
            1 => 0,
            2 | 3 => 1,
            5 | 6 => 1,
            7 => 0,
            _ => unreachable!(),
        };
        assert_eq!(e.csrs[0].value, expected);
    }
    let e = plan_privileged(
        0x1000,
        &ins(2, 0, 0),
        &r,
        C,
        &state,
        MachineProfile::default(),
        MODES,
    )
    .unwrap();
    assert!(e.csrs.is_empty());
    assert!(e.csr_access.unwrap().read);
    let unknown = [CsrEntry {
        address: 0x801,
        value: None,
        policy: CsrPolicy::PlainReadWrite,
    }];
    let state = MachineState {
        privilege: Some(Privilege::User),
        csrs: &unknown,
    };
    let e = plan_privileged(
        0x1000,
        &ins(1, 0, 1),
        &r,
        C,
        &state,
        MachineProfile::default(),
        MODES,
    )
    .unwrap();
    assert!(!e.csr_access.unwrap().read);
    assert_eq!(e.csrs[0].value, 0);
    let invalid = [CsrEntry {
        address: 0x801,
        value: Some(2),
        policy: CsrPolicy::PlainReadWrite,
    }];
    let state = MachineState {
        privilege: Some(Privilege::Machine),
        csrs: &invalid,
    };
    assert_eq!(
        plan_privileged(
            0x1000,
            &ins(2, 2, 0),
            &r,
            C,
            &state,
            MachineProfile::default(),
            MODES
        ),
        Err(Error::Unsupported)
    );
}
