// SPDX-License-Identifier: BSD-3-Clause

//! The register table: what registers a target of this XLEN has.
//!
//! ## Why the daemon owns this and gdbserver does not
//!
//! CONTRACTS.md §4: "**它是唯一的寄存器定义处。** gdbserver 只把它**渲染**成
//! `target.xml`,不自己留表". A second table in the frontend drifts, and the way
//! drift shows up is a name in GDB that does not match the one the daemon uses -
//! which looks like a GDB bug and is not.
//!
//! ## What is ported and what is deliberately not
//!
//! The names, numbers, features, groups and writability are the donor's
//! `default_register_descriptions`, which is the table that produced a
//! `target.xml` its GDB accepted. Its `target_regno` field - the *firmware's*
//! register number, `0x1000 + n` for GPRs - is not carried: it is how this host
//! addresses a register on the wire, and CONTRACTS.md §4's
//! `RegisterDescription` has no field for it. Nothing outside probex-core has
//! any business knowing it.
//!
//! The order is by `regnum`, which §4 requires to be strictly increasing.

use probex_proto::{RegisterDescription, TargetDescription};

use super::triggers::TriggerInventory;
use super::DmInfo;

/// The general-purpose registers, in `regnum` order.
const GPR_NAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

/// The CSRs the daemon will describe, and the GDB `regnum` each gets.
///
/// `regnum = 65 + csr`, which leaves a gap at 65 so that the consecutive run
/// from 0 stops at the FPU. That gap is load-bearing: GDB's `g` packet covers
/// `regnum`s from 0 until the first gap, and a CSR inside it would be fetched
/// with every register dump.
///
/// `writable` is false for the read-only identification CSRs and for `misa`,
/// which is WARL.
const CSRS: [(&str, u16, bool); 21] = [
    ("fflags", 0x001, true),
    ("frm", 0x002, true),
    ("fcsr", 0x003, true),
    ("mstatus", 0x300, true),
    ("misa", 0x301, false),
    ("mie", 0x304, true),
    ("mtvec", 0x305, true),
    ("mscratch", 0x340, true),
    ("mepc", 0x341, true),
    ("mcause", 0x342, true),
    ("mtval", 0x343, true),
    ("mip", 0x344, true),
    ("mcycle", 0xB00, true),
    ("minstret", 0xB02, true),
    ("mcycleh", 0xB80, true),
    ("minstreth", 0xB82, true),
    ("dcsr", 0x7B0, true),
    ("mvendorid", 0xF11, false),
    ("marchid", 0xF12, false),
    ("mimpid", 0xF13, false),
    ("mhartid", 0xF14, false),
];

const GENERAL_FEATURE: &str = "org.gnu.gdb.riscv.cpu";
const FPU_FEATURE: &str = "org.gnu.gdb.riscv.fpu";
const CSR_FEATURE: &str = "org.gnu.gdb.riscv.csr";

/// The firmware's `RISCV_DEBUG_CAP_MEMORY_PROGBUF`.
///
/// **The debug layer's mask, which is what `GET_DM_INFO` reports - not the
/// tunnel's `TUNNEL_RISCV_CAP_*` bits that `protocol.rs` carries under similar
/// names**, where bit 7 means something else entirely and `PROGBUF_MEMORY` is at
/// bit 11. Two masks, one word apart in meaning and a whole register apart in
/// bits, is why this constant is written down beside the read rather than in the
/// consumer that needed it.
const CAP_MEMORY_PROGBUF: u32 = 1 << 7;

/// **What the target said about its debug module, in the terms a consumer asks
/// in.**
///
/// A GDB server has two questions of this: *can an instruction be patched into
/// memory* (a software breakpoint) and *can an address trigger be programmed* (a
/// hardware breakpoint or a watchpoint). Both answers are the debug module's own
/// registers - the abstract command's program-buffer size against a capability
/// bit, the trigger slots against their type mask - and working them out here
/// keeps those registers on this side of the boundary.
///
/// **This function exists because the arithmetic used to be in the GDB server.**
/// `GDBSERVER-DESIGN.md` §15 G12 says that component translates RSP into daemon
/// calls and must not speak the layer underneath it; a gate enforces it, and the
/// gate caught the version that had `progbufsize` and a capability bit in the
/// server's own source.
pub fn dm_description(
    info: &DmInfo,
    triggers: Option<TriggerInventory>,
) -> probex_proto::DmDescription {
    probex_proto::DmDescription {
        version: info.version,
        hartsel_bits: info.hartsel_bits,
        datacount: info.datacount,
        progbufsize: info.progbufsize,
        sbasize: info.sbasize,
        trigger_slots: triggers.map_or(0, |inventory| inventory.slots),
        trigger_types: triggers.map_or(0, |inventory| inventory.types),
        // **Two words of program buffer is the floor**, because the patch is
        // `fence.i; ebreak` - and a patch without the fence reads back
        // correctly and runs straight past, which is the failure this whole
        // check exists to prevent. The system bus reaches memory without a
        // program buffer at all.
        can_patch_memory: info.progbufsize >= 2
            && (info.sbasize != 0 || info.capabilities & CAP_MEMORY_PROGBUF != 0),
        can_trigger_address: triggers.is_some_and(TriggerInventory::has_address_trigger),
    }
}

/// Every register this daemon will describe for a target of this width.
///
/// **There is no "the target does not have this" here.** The FPU block is
/// described for every target: a target without an FPU reports those registers
/// as unavailable per-access, which is a fact about the target, not a reason for
/// this table to vary by board. A table that changed shape per board would be
/// target knowledge, and §3.5 is explicit that the daemon does not hold it.
pub fn describe(xlen: u8, dm: Option<probex_proto::DmDescription>) -> TargetDescription {
    let bitsize = u16::from(xlen);
    let mut registers = Vec::with_capacity(GPR_NAMES.len() + 1 + 32 + CSRS.len());

    for (regnum, name) in GPR_NAMES.iter().enumerate() {
        registers.push(RegisterDescription {
            name: (*name).to_string(),
            regnum: regnum as u32,
            bitsize,
            feature: GENERAL_FEATURE.to_string(),
            group: "general".to_string(),
            // x0 is hardwired to zero: a write to it is discarded by the
            // hardware, so describing it as writable would invite a caller to
            // believe a write took effect.
            writable: regnum != 0,
            type_hint: Some("int".to_string()),
        });
    }

    // **`pc` is 32**, and that number is looked up here rather than written at
    // the point of use. CONTRACTS.md §2.2: "停机回复里 pc 的 regnum 必须从目标
    // 描述里查出来,不许写死成 `0x20` —— 写死一处就等于在 `stopmap` 里塞进了第二个
    // 寄存器定义处".
    registers.push(RegisterDescription {
        name: "pc".to_string(),
        regnum: 32,
        bitsize,
        feature: GENERAL_FEATURE.to_string(),
        group: "general".to_string(),
        writable: true,
        type_hint: Some("code_ptr".to_string()),
    });

    // FPU: GDB regnums 33..64, immediately after `pc`, so that they stay inside
    // the `g` packet's consecutive run.
    for index in 0..32u32 {
        registers.push(RegisterDescription {
            name: format!("f{index}"),
            regnum: 33 + index,
            bitsize,
            feature: FPU_FEATURE.to_string(),
            group: "float".to_string(),
            writable: true,
            type_hint: Some("float".to_string()),
        });
    }

    for (name, csr, writable) in CSRS {
        let float = matches!(name, "fflags" | "frm" | "fcsr");
        registers.push(RegisterDescription {
            name: name.to_string(),
            regnum: 65 + u32::from(csr),
            bitsize,
            feature: if float { FPU_FEATURE } else { CSR_FEATURE }.to_string(),
            group: if float { "float" } else { "csr" }.to_string(),
            writable,
            type_hint: Some("int".to_string()),
        });
    }

    registers.sort_by_key(|register| register.regnum);

    // §4's four constraints, checked here rather than left to whoever renders it:
    // a table that violates them produces a `target.xml` GDB rejects, and the
    // rejection message would name GDB.
    debug_assert!(!registers.is_empty());
    debug_assert!(
        registers
            .windows(2)
            .all(|pair| pair[0].regnum < pair[1].regnum),
        "regnums must be strictly increasing"
    );
    debug_assert!(registers.iter().all(|register| {
        !register.name.is_empty() && !register.feature.is_empty() && !register.group.is_empty()
    }));
    debug_assert!(registers
        .iter()
        .all(|register| { register.bitsize == bitsize || register.feature == FPU_FEATURE }));

    TargetDescription {
        xlen,
        registers,
        dm,
    }
}

/// The number this host addresses a described register by, from its name.
///
/// **This is exactly the number CONTRACTS.md §4 leaves out of
/// `RegisterDescription`, on purpose**, and the doc comment at the top of this
/// file says why: it is how this host addresses a register on the wire, and
/// "nothing outside probex-core has any business knowing it".
///
/// It is here rather than in the daemon because the daemon is *outside*
/// probex-core. A frontend used to send this number across the IPC boundary -
/// `IpcRequest::ReadRegister { regno }` went straight into the debug module - so
/// every client had to know it, which is the opposite of what that comment
/// says. Callers outside now name a register the way the description names it.
///
/// The numbering is the RISC-V debug specification's: CSRs are themselves,
/// GPRs are `0x1000 + n`, floating-point registers `0x1020 + n`. `pc` is the
/// exception - the specification has no number for it, and what a hart reports
/// as its pc when halted is `dpc`.
/// **`pub(crate)`, and that is the invariant rather than a style choice.** The
/// module doc above says nothing outside this crate has any business knowing
/// this numbering; an exported function makes that a wish. With this
/// visibility the compiler is what keeps it true - the only way to reach a
/// register from outside is by name.
#[must_use]
pub(crate) fn wire_regno(name: &str) -> Option<u16> {
    /// Where a hart reports the pc it stopped at. See the note above.
    const DPC: u16 = 0x7B1;
    const GPR_BASE: u16 = 0x1000;
    const FPR_BASE: u16 = 0x1020;

    if name == "pc" {
        return Some(DPC);
    }
    if let Some(index) = GPR_NAMES.iter().position(|known| *known == name) {
        return Some(GPR_BASE + index as u16);
    }
    if let Some(index) = name
        .strip_prefix('x')
        .and_then(|digits| digits.parse::<u16>().ok())
        .filter(|index| usize::from(*index) < GPR_NAMES.len())
    {
        return Some(GPR_BASE + index);
    }
    if let Some(index) = name
        .strip_prefix('f')
        .and_then(|digits| digits.parse::<u16>().ok())
        .filter(|index| *index < 32)
    {
        return Some(FPR_BASE + index);
    }
    if let Some(csr) = name
        .strip_prefix("csr0x")
        .and_then(|s| u16::from_str_radix(s, 16).ok())
        .filter(|n| *n < 4096)
    {
        return Some(csr);
    }
    CSRS.iter()
        .find(|(known, _, _)| *known == name)
        .map(|(_, csr, _)| *csr)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A debug module that reported the usual things, for the tests below to
    /// vary one field of.
    fn a_dm() -> DmInfo {
        DmInfo {
            version: 2,
            hartsel_bits: 10,
            dmstatus: 0,
            abstractcs: 0,
            sbcs: 0,
            capabilities: 0,
            datacount: 3,
            progbufsize: 8,
            sbasize: 32,
            sbaccess_mask: 0x0F,
        }
    }

    fn triggers(slots: u16, types: u16) -> Option<TriggerInventory> {
        Some(TriggerInventory { slots, types })
    }

    /// **A register the table calls read-only takes no value**, and the page has
    /// to be told so: `zero` is hardwired, and a write to it is accepted by the
    /// firmware and discarded by the hart, which made "written: true" a true
    /// statement about the request and a false one about the register.
    #[test]
    fn x0_is_the_only_general_register_the_table_calls_read_only() {
        let described = describe(32, None);
        let read_only: Vec<&str> = described
            .registers
            .iter()
            .filter(|register| !register.writable)
            .map(|register| register.name.as_str())
            .filter(|name| matches!(*name, "zero" | "ra" | "sp" | "gp" | "tp" | "pc"))
            .collect();
        assert_eq!(read_only, vec!["zero"]);
    }

    /// **A software breakpoint is a patch and a fence.** Two words of program
    /// buffer is the floor, because the fence is `fence.i` and the patch is
    /// `ebreak` - and a patch without the fence reads back correctly and runs
    /// straight past, which is the failure this check exists to prevent. The
    /// *write* path is separate: either the system bus, or memory reached
    /// through the program buffer itself.
    #[test]
    fn a_software_breakpoint_needs_a_program_buffer_and_a_write_path() {
        // The floor: no room for `fence.i; ebreak`, whatever else is there.
        let mut dm = a_dm();
        dm.progbufsize = 1;
        dm.sbasize = 32;
        assert!(
            !dm_description(&dm, None).can_patch_memory,
            "a system bus does not make room for the fence"
        );

        // Two words is enough, with either write path.
        let mut dm = a_dm();
        dm.sbasize = 0;
        dm.capabilities = CAP_MEMORY_PROGBUF;
        assert!(
            dm_description(&dm, None).can_patch_memory,
            "memory written through the buffer needs no system bus"
        );
        let mut dm = a_dm();
        dm.capabilities = 0;
        assert!(
            dm_description(&dm, None).can_patch_memory,
            "memory written over the system bus needs no buffer capability"
        );

        // Neither write path, and the patch has nowhere to go.
        let mut dm = a_dm();
        dm.sbasize = 0;
        dm.capabilities = 0;
        assert!(!dm_description(&dm, None).can_patch_memory);
    }

    /// **The capability bit is the debug layer's, not the tunnel's.** They are
    /// different masks with overlapping bit numbers - the tunnel puts its own
    /// `PROGBUF_MEMORY` at bit 11 - so a value that satisfies one and not the
    /// other is exactly what a confused constant looks like.
    #[test]
    fn the_program_buffer_capability_is_the_debug_layers_bit() {
        let mut dm = a_dm();
        dm.sbasize = 0;
        dm.capabilities = 1 << 11;
        assert!(
            !dm_description(&dm, None).can_patch_memory,
            "bit 11 is the tunnel's PROGBUF_MEMORY, not the debug layer's"
        );
    }

    /// **A trigger slot of the wrong type is not an address trigger.** Bit 2 is
    /// `mcontrol` and bit 6 is `mcontrol6`; a slot implementing neither cannot
    /// hold a breakpoint or a watchpoint.
    #[test]
    fn an_address_trigger_needs_a_slot_of_the_right_type() {
        let dm = a_dm();
        assert!(dm_description(&dm, triggers(4, (1 << 2) | (1 << 6))).can_trigger_address);
        assert!(
            dm_description(&dm, triggers(4, 1 << 2)).can_trigger_address,
            "mcontrol"
        );
        assert!(
            dm_description(&dm, triggers(4, 1 << 6)).can_trigger_address,
            "mcontrol6"
        );
        assert!(!dm_description(&dm, triggers(4, 1 << 3)).can_trigger_address);
        assert!(!dm_description(&dm, triggers(0, (1 << 2) | (1 << 6))).can_trigger_address);
        assert!(
            !dm_description(&dm, None).can_trigger_address,
            "an inventory that could not be read is not an inventory of triggers"
        );
    }

    /// **The description carries what a consumer asks, not the registers the
    /// answer came from.** The struct has no field for `dmstatus`, `abstractcs`
    /// or the capability mask, which is what keeps a component that only
    /// *translates* from having to name them.
    #[test]
    fn the_published_description_does_not_carry_debug_module_registers() {
        let described = serde_json::to_value(dm_description(&a_dm(), triggers(4, 1 << 2)))
            .expect("the description is serialisable");
        let fields: Vec<&str> = described
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        for register in [
            "dmstatus",
            "abstractcs",
            "sbcs",
            "capabilities",
            "sbaccess_mask",
        ] {
            assert!(
                !fields.contains(&register),
                "`{register}` is a debug-module register and is published as `{fields:?}`"
            );
        }
    }

    /// **The extremes of every field the derivation reads.**
    ///
    /// A debug module answers with whatever its designer put in the register, so
    /// the derivation has to be right at 0 and at 0xFF as well as in the middle -
    /// and the failure it guards against is the quiet one, where a target that
    /// cannot patch memory is promised software breakpoints and every breakpoint
    /// set on it reads back correct and never fires.
    #[test]
    fn the_derivation_holds_at_the_extremes_of_every_field() {
        // Nothing at all: no buffer, no bus, no capability, no triggers.
        let mut bare = a_dm();
        bare.progbufsize = 0;
        bare.sbasize = 0;
        bare.capabilities = 0;
        let described = dm_description(&bare, None);
        assert!(!described.can_patch_memory);
        assert!(!described.can_trigger_address);
        assert_eq!(described.trigger_slots, 0);

        // Everything at its widest: every bit of the capability word, a full
        // buffer, a full bus, and a trigger type mask with all 16 bits set.
        let mut full = a_dm();
        full.progbufsize = u8::MAX;
        full.sbasize = u8::MAX;
        full.capabilities = u32::MAX;
        let described = dm_description(&full, triggers(u16::MAX, u16::MAX));
        assert!(described.can_patch_memory);
        assert!(described.can_trigger_address);
        assert_eq!(described.trigger_slots, u16::MAX);

        // The floor is exactly two words, not three and not one - with a write
        // path present, so what varies is the floor and nothing else.
        let mut at = a_dm();
        at.sbasize = 0;
        at.capabilities = CAP_MEMORY_PROGBUF;
        for (progbufsize, expected) in [(0u8, false), (1, false), (2, true), (3, true)] {
            at.progbufsize = progbufsize;
            assert_eq!(
                dm_description(&at, None).can_patch_memory,
                expected,
                "a {progbufsize}-word program buffer"
            );
        }

        // A slot count with no type, and a type with no slot, are both "no".
        let mut no_types = a_dm();
        no_types.progbufsize = 1;
        assert!(!dm_description(&no_types, triggers(4, 0)).can_trigger_address);
        assert!(!dm_description(&no_types, triggers(0, u16::MAX)).can_trigger_address);
    }

    /// The names the description publishes are exactly the names this host can
    /// address, in both directions. A description that named a register nothing
    /// can read would make `g` fail for the whole run.
    #[test]
    fn every_described_register_has_a_wire_number() {
        for xlen in [32u8, 64] {
            for register in describe(xlen, None).registers {
                assert!(
                    wire_regno(&register.name).is_some(),
                    "{} is described but has no wire number",
                    register.name
                );
            }
        }
    }

    #[test]
    fn the_numbers_are_the_riscv_debug_ones() {
        assert_eq!(wire_regno("zero"), Some(0x1000));
        assert_eq!(wire_regno("a0"), Some(0x100A));
        assert_eq!(wire_regno("x0"), wire_regno("zero"));
        assert_eq!(wire_regno("x10"), wire_regno("a0"));
        assert_eq!(wire_regno("x31"), wire_regno("t6"));
        assert_eq!(wire_regno("x32"), None);
        assert_eq!(wire_regno("pc"), Some(0x7B1));
        assert_eq!(wire_regno("f0"), Some(0x1020));
        assert_eq!(wire_regno("f31"), Some(0x103F));
        assert_eq!(wire_regno("mstatus"), Some(0x300));
        assert_eq!(wire_regno("fcsr"), Some(0x003));
        assert_eq!(wire_regno("no_such_register"), None);
    }

    #[test]
    fn the_gap_at_65_keeps_csrs_out_of_the_g_packet() {
        // GDB's `g` packet covers regnums from 0 until the first gap. If a CSR
        // landed at 65, every register dump would fetch it.
        for xlen in [32u8, 64] {
            let description = describe(xlen, None);

            let consecutive = description
                .registers
                .iter()
                .enumerate()
                .take_while(|(index, register)| register.regnum as usize == *index)
                .count();
            assert_eq!(consecutive, 65, "x0..x31, pc, f0..f31 must be 0..64");
        }
    }

    #[test]
    fn regnums_are_strictly_increasing_and_pc_is_32() {
        let description = describe(32, None);

        assert!(
            description
                .registers
                .windows(2)
                .all(|pair| pair[0].regnum < pair[1].regnum),
            "§4 requires strictly increasing regnums"
        );

        let pc = description
            .registers
            .iter()
            .find(|register| register.name == "pc")
            .expect("pc must be in the table");
        assert_eq!(pc.regnum, 32, "pc is register 32 in this numbering");
    }

    #[test]
    fn x0_is_the_only_general_register_that_is_not_writable() {
        let description = describe(32, None);
        let general: Vec<_> = description
            .registers
            .iter()
            .filter(|register| register.feature == GENERAL_FEATURE)
            .collect();

        assert_eq!(general.len(), 33, "32 GPRs and pc");
        for register in general {
            assert_eq!(
                register.writable,
                register.name != "zero",
                "{} has the wrong writability",
                register.name
            );
        }
    }

    #[test]
    fn the_identification_csrs_are_read_only() {
        let description = describe(32, None);
        for name in ["mvendorid", "marchid", "mimpid", "mhartid", "misa"] {
            let register = description
                .registers
                .iter()
                .find(|register| register.name == name)
                .unwrap_or_else(|| panic!("{name} must be in the table"));
            assert!(!register.writable, "{name} is read-only");
        }
    }

    #[test]
    fn bitsize_follows_xlen_except_where_the_feature_allows_otherwise() {
        for xlen in [32u8, 64] {
            let description = describe(xlen, None);
            for register in &description.registers {
                assert!(
                    register.bitsize == u16::from(xlen) || register.feature == FPU_FEATURE,
                    "{} has bitsize {} on an RV{xlen} target and is not FPU",
                    register.name,
                    register.bitsize
                );
            }
        }
    }
}
