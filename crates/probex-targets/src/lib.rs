// SPDX-License-Identifier: BSD-3-Clause

//! Bundled RISC-V and WCH target/board profiles shared by host and web frontends.
//!
//! Includes HPMicro board reset profiles, XPI Flash bank definitions, and the
//! official WCH series core table (`wch-cores.tsv`, via [`wch_series_core`]).
//!
//! Two things come out of one board entry, and keeping them together is the
//! point: a board's reset profiles and its memory regions are the same kind of
//! fact from the same qualified source, and splitting them into two files would
//! be two places to update when a board is added.
//!
//! The data is copied from the qualified target files rather than retyped -
//! `MIGRATION.md`'s rule - because a reset sequence or a flash geometry typed
//! out by hand is one nobody qualified.
//!
//! ## Two of the seven reset names are refused, on purpose
//!
//! * **`auto`** is `ndm-then-gpcr-soft`: *try NDM, and if that does not take,
//!   try the GPCR soft reset*. That is two mechanisms in sequence, and §3.5 has
//!   no way to say "and then" - `ResetOutcome.mechanism_used` reports the one
//!   that ran, per request. Expanding it to either half would be reporting a
//!   mechanism the caller did not ask for.
//! * **`pin-reset`** is `gpio`, and §3.5's five mechanisms do not include
//!   toggling a pin.
//!
//! ## And flash regions are what make `vFlash*` reachable
//!
//! `GDBSERVER-DESIGN.md` §8 says GDB's `load` works by forwarding `vFlash*` to
//! the daemon's transaction. **It cannot, without this.** GDB only sends
//! `vFlash*` for addresses inside a region the server has described as
//! `type="flash"`; with no memory map every address looks like RAM, and `load`
//! writes straight into flash with `M`/`X` - no erase, no program sequence, and
//! on NOR that is the silent corruption `DAEMON-DESIGN.md` §8 forbids. §4.3
//! listed `qXfer:memory-map` as unsupported, which made §8's decision
//! undeliverable and quietly removed the guard.

use std::collections::HashMap;

use probex_proto::{
    GpcrGeometry, RegisterWrite, ResetDelay, ResetKind, ResetRequest, TransportType,
};
use serde::{Deserialize, Serialize};

pub mod catalog;
mod gd32vw553;
pub mod wch;
pub mod xpi;

pub use wch::wch_series_core;

/// The board values, bundled.
const BUNDLED: &str = include_str!("../boards.json");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoardError {
    UnknownBoard {
        board: String,
        known: Vec<String>,
    },
    AmbiguousPart {
        part: String,
        boards: Vec<String>,
    },
    UnknownId {
        board: String,
        id: String,
        known: Vec<String>,
    },
    NotAMechanism {
        id: String,
        mechanism: String,
        why: &'static str,
    },
    BadRegion {
        board: String,
        reason: String,
    },
}

impl std::fmt::Display for BoardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BoardError::UnknownBoard { board, known } => write!(
                f,
                "no board values for `{board}`. This build carries: {}",
                known.join(", ")
            ),
            BoardError::AmbiguousPart { part, boards } => write!(
                f,
                "part '{part}' matches several boards; select one of {}",
                boards.join(", ")
            ),
            BoardError::UnknownId { board, id, known } => write!(
                f,
                "`{id}` is not a reset profile of {board}. It has: {}",
                known.join(", ")
            ),
            BoardError::NotAMechanism { id, mechanism, why } => {
                write!(f, "`{id}` is `{mechanism}`: {why}")
            }
            BoardError::BadRegion { board, reason } => {
                write!(
                    f,
                    "{board} has a memory region this cannot describe: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for BoardError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegionKind {
    Ram,
    Flash,
    Rom,
}

/// A region as a page shows it: what it is, what it is called, and the two
/// numbers.
///
/// **The public face of [`Region`]**, which keeps its fields private. A page
/// wants the kind, the name and the numbers; it does not want the `blocksize`
/// (a flash-programming detail) and it must not grow a second parser for the
/// hex strings, which is where a copy of this would drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegionView {
    /// `ILM`, `DLM`, `AXI SRAM`, `Peripherals` - or empty when the entry is one
    /// of the GDB memory-map regions, which carry no name.
    pub label: String,
    pub kind: RegionKind,
    pub start: u32,
    pub length: u32,
    /// CPU caching is independent of the debugger's bus access path.
    pub cpu_cache: Option<String>,
    /// Per-hart system-bus aliases for CPU-local memory. Empty means identity.
    pub sba_start: Vec<u32>,
}

/// Which part an EVK carries, and which controller that part's flash hangs
/// from.
///
/// **The join between a board and a part, declared rather than inferred.** A
/// person who has an EVK knows the board's name and not the part number; the
/// workbench needs both, because the board gives the memory map and the reset
/// profiles while the part gives the XPI controller and the clock family.
/// Deriving one from the other by matching digits in the name is what this
/// replaces - it is wrong for `HPM6P00`, which has no four consecutive digits
/// and so matched whichever board came first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BoardIdentity {
    /// `HPM5151xPEx`, or empty on a board whose entry does not declare one.
    pub part_number: String,
    /// `HPM5100` - the family the part belongs to, which is the clock model's
    /// key and the SoC table's grouping.
    pub family: String,
    /// `xpi0` - the controller the board is electrically bound to.
    pub xpi_controller: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Region {
    #[serde(rename = "type")]
    kind: RegionKind,
    start: String,
    length: String,
    #[serde(default)]
    blocksize: Option<String>,
    /// Present on the `workspace` entries, which are named; the GDB
    /// memory-map regions are not.
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    cpu_cache: Option<String>,
    #[serde(default)]
    sba_start: Vec<String>,
}

impl Region {
    fn number(text: &str, board: &str) -> Result<u32, BoardError> {
        let trimmed = text.trim_start_matches("0x");
        u32::from_str_radix(trimmed, 16).map_err(|_| BoardError::BadRegion {
            board: board.to_string(),
            reason: format!("`{text}` is not a hex number"),
        })
    }

    /// The `type=` GDB's memory map uses for this region.
    fn gdb_type(self: &Region) -> &'static str {
        match self.kind {
            RegionKind::Ram => "ram",
            RegionKind::Flash => "flash",
            RegionKind::Rom => "rom",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct Profile {
    id: String,
    #[allow(dead_code)] // Carried for the reply text; not a routing decision.
    class: String,
    mechanism: String,
    #[serde(default)]
    writes: Vec<RegisterWrite>,
    /// The private-TAP geometry, on the profiles that name `gpcr-soft-reset`.
    ///
    /// **Carried in the profile because it is target knowledge**, the same
    /// boundary §3.5 draws for the mechanism names themselves: the daemon
    /// executes a mechanism, and which IR length and GPCR address reach it is a
    /// fact about the part.
    #[serde(default)]
    gpcr: Option<GpcrGeometry>,
    delay: Delay,
}

#[derive(Debug, Clone, Copy, Deserialize)]
struct Delay {
    min_required_ms: u32,
    default_ms: u32,
    max_ms: u32,
}

fn one_core() -> u8 {
    1
}

#[derive(Debug, Clone, Deserialize)]
struct Board {
    /// **Defaulted, because reset and memory are this entry's primary job.** A
    /// board added without an identity still resets and still lists its
    /// regions; it simply cannot be cross-referenced to a part, and the
    /// workbench says so. `every_bundled_board_declares_its_identity` is what
    /// keeps a typo in this file from passing as that.
    #[serde(default)]
    part_number: String,
    #[serde(default)]
    family: String,
    /// A sibling can have a different Flash capacity even with the same DTM ID.
    #[serde(default)]
    require_exact_part: bool,
    #[serde(default)]
    xpi_controller: String,
    /// How many harts this board's part has. Absent means one: the daemon does
    /// not discover harts, and a board that does not say otherwise is driven as
    /// the single hart the caller named.
    #[serde(default = "one_core")]
    cores: u8,
    #[serde(default)]
    debug_transports: Vec<TransportType>,
    reset: Vec<Profile>,
    #[serde(default)]
    memory: Vec<Region>,
    /// **The map a person browses, which is not the map GDB is handed.**
    /// `memory` answers "is this address RAM or flash", so it carries only what
    /// that decision needs; this one names every block the part has, including
    /// the peripheral window - which must never reach `memory`, because GDB
    /// would treat it as RAM and `load` into it.
    ///
    /// Copied from the SDK's own linker script for the part (the `MEMORY`
    /// block) and its SVD (the peripheral bases), which are the two places the
    /// addresses are written down rather than retyped from a datasheet.
    #[serde(default)]
    workspace: Vec<Region>,
}

#[derive(Debug, Deserialize)]
struct BoardFile {
    boards: HashMap<String, Board>,
}

/// Every board this build carries.
pub struct Boards {
    boards: HashMap<String, Board>,
}

impl Boards {
    /// The board values this build carries.
    #[must_use]
    pub fn bundled() -> Self {
        let mut file: BoardFile =
            serde_json::from_str(BUNDLED).expect("the bundled board values are not valid JSON");
        // Same dual-hart SoC map and reset sequence, with XPI0 routed to SiP NOR.
        let mut sip = file.boards["hpm6e00evk"].clone();
        sip.part_number = "HPM6E8YxGNx".into();
        sip.require_exact_part = true;
        for region in sip.memory.iter_mut().chain(&mut sip.workspace) {
            if region.kind == RegionKind::Flash && region.start == "0x80000000" {
                region.length = "0x00400000".into();
            }
        }
        file.boards.insert("hpm6e8y".into(), sip);
        gd32vw553::add_boards(&mut file.boards);
        Boards {
            boards: file.boards,
        }
    }

    /// The board names it carries, sorted so the message is stable.
    #[must_use]
    pub fn known(&self) -> Vec<&str> {
        let mut boards: Vec<&str> = self.boards.keys().map(String::as_str).collect();
        boards.sort_unstable();
        boards
    }

    /// Resolve a catalog board name or an unambiguous part number.
    pub fn resolve_device(&self, device: &str) -> Result<&str, BoardError> {
        if let Some((name, _)) = self
            .boards
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(device))
        {
            return Ok(name);
        }
        if device.eq_ignore_ascii_case("HPM6E8YxVMx") {
            return Ok("hpm6e8y");
        }
        let matches: Vec<_> = self
            .known()
            .into_iter()
            .filter(|name| {
                let part = self.boards[*name].part_number.as_str();
                part.eq_ignore_ascii_case(device)
                    || part
                        .split_once('x')
                        .is_some_and(|(model, _)| model.eq_ignore_ascii_case(device))
            })
            .collect();
        match matches.as_slice() {
            [name] => Ok(name),
            [] => Err(self.unknown_board(device)),
            _ => Err(BoardError::AmbiguousPart {
                part: device.to_owned(),
                boards: matches.into_iter().map(str::to_owned).collect(),
            }),
        }
    }

    pub fn debug_transports(&self, board: &str) -> &[TransportType] {
        self.boards
            .get(board)
            .map_or(&[], |entry| &entry.debug_transports)
    }

    /// Transports offered by the target picker. Boards without a declaration
    /// use the catalog's default of four-wire JTAG.
    pub fn connection_transports(&self, board: &str) -> &[TransportType] {
        match self.debug_transports(board) {
            [] => &[TransportType::Jtag4Wire],
            declared => declared,
        }
    }

    /// Resolve WCH code addresses before opening a loader. Only non-WCH
    /// profiles may fall back to the caller's XPI selection.
    pub fn wch_program(
        &self,
        board: &str,
        transport: TransportType,
        base: u64,
        len: usize,
    ) -> Result<Option<(probex_flash_meta::WchCodeFlash, u64)>, String> {
        let Some(profile) = self
            .resolve_device(board)
            .ok()
            .and_then(|name| self.wch_flash(name))
        else {
            return Ok(None);
        };
        if !profile.transports().contains(&transport) {
            return Err(format!("{board} requires WCH SDI or RVSWD"));
        }
        let addr = profile.flash_address(base, len).ok_or_else(|| {
            format!("range at {base:#x} ({len} bytes) outside {board} code flash")
        })?;
        Ok(Some((profile, u64::from(addr))))
    }

    pub fn wch_flash(&self, board: &str) -> Option<probex_flash_meta::WchCodeFlash> {
        probex_flash_meta::WchCodeFlash::for_part(&self.boards.get(board)?.part_number)
    }

    pub fn riscv_code_flash(&self, board: &str) -> Option<probex_flash_meta::CodeFlash> {
        probex_flash_meta::CodeFlash::for_part(&self.boards.get(board)?.part_number)
    }

    /// Resolve any bundled RV32 Code Flash profile (WCH, GD32VF103, AG32) before
    /// opening a loader, verifying transport compatibility and safe flash bounds.
    pub fn code_flash_program(
        &self,
        board: &str,
        transport: TransportType,
        base: u64,
        len: usize,
    ) -> Result<Option<(probex_flash_meta::CodeFlash, u64)>, String> {
        let Some(profile) = self
            .resolve_device(board)
            .ok()
            .and_then(|name| self.riscv_code_flash(name))
        else {
            return Ok(None);
        };
        if !profile.transports().contains(&transport) {
            return Err(format!(
                "{board} requires one of {:?}, not {transport:?}",
                profile.transports()
            ));
        }
        let addr = profile.flash_address(base, len).ok_or_else(|| {
            format!("range at {base:#x} ({len} bytes) outside {board} safe code flash")
        })?;
        Ok(Some((profile, u64::from(addr))))
    }

    /// Refuse a board this build does not carry.
    ///
    /// **Meant to be called before the probe is touched.** The alternative is
    /// to find out at the first `reset` or the first memory-map read, with the
    /// probe already leased and the target already halted - so the one thing
    /// the caller can act on, that the name is wrong, arrives after the side
    /// effects.
    pub fn require(&self, board: &str) -> Result<(), BoardError> {
        if self.boards.contains_key(board) {
            Ok(())
        } else {
            Err(self.unknown_board(board))
        }
    }

    /// The reset profile names a board has.
    fn ids(&self, board: &str) -> Result<Vec<String>, BoardError> {
        self.boards
            .get(board)
            .map(|entry| entry.reset.iter().map(|p| p.id.clone()).collect())
            .ok_or_else(|| self.unknown_board(board))
    }

    fn unknown_board(&self, board: &str) -> BoardError {
        BoardError::UnknownBoard {
            board: board.to_string(),
            known: self.known().iter().map(|b| (*b).to_string()).collect(),
        }
    }

    /// Expand a reset profile name into the request the daemon takes.
    pub fn expand(&self, board: &str, id: &str, halt: bool) -> Result<ResetRequest, BoardError> {
        // **The board is checked before the name.** Folding the two lookups
        // together reported an unknown board as an unknown *profile* with an
        // empty list of what there is - which is true and useless: the reader
        // is left thinking they misspelled a profile when the board is the
        // problem.
        let known = self.ids(board)?;
        let profile = self
            .boards
            .get(board)
            .and_then(|entry| entry.reset.iter().find(|profile| profile.id == id))
            .ok_or_else(|| BoardError::UnknownId {
                board: board.to_string(),
                id: id.to_string(),
                known,
            })?;

        let (kind, writes) = match profile.mechanism.as_str() {
            "ndmreset-pulse" => (ResetKind::Ndm, Vec::new()),
            "gpcr-soft-reset" => (ResetKind::Soft, Vec::new()),
            "tms-sequence" => (ResetKind::Tap, Vec::new()),
            "writes" => (ResetKind::SocWrite, profile.writes.clone()),
            "ndm-then-gpcr-soft" => {
                return Err(BoardError::NotAMechanism {
                    id: profile.id.clone(),
                    mechanism: profile.mechanism.clone(),
                    why: "it names two mechanisms in sequence, and a reset request \
                          carries one - §3.5 reports which mechanism ran, not which \
                          were tried. Use `ndm-reset` or `hpm-reset` to say which.",
                })
            }
            "gpio" => {
                return Err(BoardError::NotAMechanism {
                    id: profile.id.clone(),
                    mechanism: profile.mechanism.clone(),
                    why: "toggling a pin is not one of §3.5's five mechanisms, so the \
                          daemon has nothing to execute it with.",
                })
            }
            other => {
                return Err(BoardError::NotAMechanism {
                    id: profile.id.clone(),
                    mechanism: other.to_string(),
                    why: "this build does not know that mechanism",
                })
            }
        };

        Ok(ResetRequest {
            kind,
            // **Passed through rather than decided here.** The contract is the
            // authority on whether a mechanism can halt; see the note in the
            // board file about the `halt_after` field this build drops.
            halt,
            delay: ResetDelay {
                min_ms: profile.delay.min_required_ms,
                default_ms: profile.delay.default_ms,
                max_ms: profile.delay.max_ms,
            },
            writes,
            gpcr: profile.gpcr,
        })
    }

    /// The `memory-map` document GDB is handed.
    ///
    /// **This is what makes `vFlash*` reachable.** GDB decides how to write an
    /// address by looking it up here: `flash` means erase-then-program through
    /// the `vFlash*` transaction, `ram` means a plain write. Without it every
    /// address is RAM and `load` into flash programs nothing.
    pub fn memory_map(&self, board: &str) -> Result<String, BoardError> {
        self.memory_map_with_banks(board, &[])
    }
    pub fn memory_map_with_banks(
        &self,
        board: &str,
        banks: &[(u32, u32, u32)],
    ) -> Result<String, BoardError> {
        let entry = self
            .boards
            .get(board)
            .ok_or_else(|| self.unknown_board(board))?;

        let mut xml = String::from(
            "<?xml version=\"1.0\"?>\n\
             <!DOCTYPE memory-map PUBLIC \"+//IDN gnu.org//DTD GDB Memory Map V1.0//EN\" \
             \"http://sourceware.org/gdb/gdb-memory-map.dtd\">\n\
             <memory-map>\n",
        );

        for region in &entry.memory {
            if !banks.is_empty() && region.kind == RegionKind::Flash {
                continue;
            }
            let start = Region::number(&region.start, board)?;
            let length = Region::number(&region.length, board)?;
            xml.push_str(&format!(
                "  <memory type=\"{}\" start=\"{start:#x}\" length=\"{length:#x}\"",
                region.gdb_type()
            ));
            match &region.blocksize {
                Some(size) => {
                    let size = Region::number(size, board)?;
                    // GDB requires a block size on a flash region: it erases in
                    // those units, and without one it will not use `vFlash*` at
                    // all - it treats the region as unusable for loading.
                    xml.push_str(&format!(
                        ">\n    <property name=\"blocksize\">{size:#x}</property>\n  </memory>\n"
                    ));
                }
                None => xml.push_str("/>\n"),
            }
        }

        for (base, size, block) in banks {
            xml.push_str(&format!("  <memory type=\"flash\" start=\"{base:#x}\" length=\"{size:#x}\"><property name=\"blocksize\">{block:#x}</property></memory>\n"));
        }
        xml.push_str("</memory-map>\n");
        Ok(xml)
    }

    /// **Which part a board carries**, and the controller it is bound to.
    ///
    /// The other half of the board/part join: [`Boards::board_for`] walks it in
    /// the other direction, from a part to the board a person is looking at.
    pub fn identity(&self, board: &str) -> Result<BoardIdentity, BoardError> {
        let entry = self
            .boards
            .get(board)
            .ok_or_else(|| self.unknown_board(board))?;
        Ok(BoardIdentity {
            part_number: entry.part_number.clone(),
            family: entry.family.clone(),
            xpi_controller: entry.xpi_controller.clone(),
        })
    }

    /// How many harts this board's part declares.
    ///
    /// One when the entry does not say. `hpm6e00evk` says two: that is the
    /// HPM6E80 on that EVK, not a hart count read off the debug module.
    pub fn core_count(&self, board: &str) -> Result<u8, BoardError> {
        let entry = self
            .boards
            .get(board)
            .ok_or_else(|| self.unknown_board(board))?;
        Ok(entry.cores.max(1))
    }

    /// **The board a part belongs to**, or `None` when this build carries none.
    ///
    /// An exact part number first, then the family where allowed. A user who picked
    /// `HPM6750xANx` still gets the `hpm6750evkmini` that carries its sibling,
    /// and a part from a family no board here carries gets an honest `None`
    /// rather than the first board in the list.
    #[must_use]
    pub fn board_for(&self, part_number: &str, family: &str) -> Option<String> {
        if ["HPM6E8Y", "HPM6E8YxGNx", "HPM6E8YxVMx"]
            .iter()
            .any(|part| part.eq_ignore_ascii_case(part_number))
        {
            return Some("hpm6e8y".into());
        }
        let names = self.known();
        let mut by_family = None;
        for name in &names {
            let board = &self.boards[*name];
            if !part_number.is_empty() && board.part_number == part_number {
                return Some((*name).to_string());
            }
            if by_family.is_none() && !board.require_exact_part && board.family == family {
                by_family = Some((*name).to_string());
            }
        }
        by_family
    }

    /// The board's regions as numbers - **the blocks a person browses**, with
    /// the names the target data gives them.
    ///
    /// The `workspace` list when the board carries one, the GDB memory-map
    /// regions otherwise - so a board added without the fuller map still
    /// answers something rather than nothing.
    ///
    /// **This is not a bound.** It is what this repository knows about the
    /// part, and an address outside every entry stays readable: the list is a
    /// convenience, and a page showing it must not present it as the map's
    /// edge.
    pub fn regions(&self, board: &str) -> Result<Vec<RegionView>, BoardError> {
        let entry = self
            .boards
            .get(board)
            .ok_or_else(|| self.unknown_board(board))?;
        let source = if entry.workspace.is_empty() {
            &entry.memory
        } else {
            &entry.workspace
        };
        source
            .iter()
            .map(|region| {
                Ok(RegionView {
                    label: region.label.clone().unwrap_or_default(),
                    kind: region.kind,
                    start: Region::number(&region.start, board)?,
                    length: Region::number(&region.length, board)?,
                    cpu_cache: region.cpu_cache.clone(),
                    sba_start: region
                        .sba_start
                        .iter()
                        .map(|s| Region::number(s, board))
                        .collect::<Result<_, _>>()?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wch_program_checks_transport_alias_and_end() {
        let boards = Boards::bundled();
        let board = "ch32v407vet6";
        for wire in [TransportType::WchSdi, TransportType::WchRvswd] {
            for base in [0x7f000, 0x0807f000] {
                let (profile, address) = boards
                    .wch_program(board, wire, base, 4096)
                    .unwrap()
                    .unwrap();
                assert_eq!(profile.name(), "CH32V407VET6");
                assert_eq!(address, 0x0807f000);
                assert!(boards.wch_program(board, wire, base, 4097).is_err());
            }
        }
        assert!(boards
            .wch_program(board, TransportType::Jtag4Wire, 0, 4)
            .is_err());
        let h417 = "ch32h417qeu6";
        for wire in [TransportType::WchSdi, TransportType::WchRvswd] {
            for base in [0xee000, 0x080ee000] {
                let (profile, address) =
                    boards.wch_program(h417, wire, base, 8192).unwrap().unwrap();
                assert_eq!(profile.name(), "CH32H417");
                assert_eq!(profile.sector_size(), 8192);
                assert_eq!(address, 0x080ee000);
                assert!(boards.wch_program(h417, wire, base, 8193).is_err());
            }
        }
        assert!(boards
            .wch_program(h417, TransportType::Jtag4Wire, 0, 4)
            .is_err());
        assert!(boards
            .wch_program("hpm5301evklite", TransportType::Jtag4Wire, 0x80000000, 4)
            .unwrap()
            .is_none());
    }

    #[test]
    fn ag32_boards_resolve_enforce_transport_and_protect_fpga_region() {
        let boards = Boards::bundled();
        assert_eq!(boards.resolve_device("ag32vf407").unwrap(), "ag32vf407");
        assert_eq!(boards.resolve_device("AG32VF407").unwrap(), "ag32vf407");
        assert_eq!(boards.resolve_device("ag32vf303").unwrap(), "ag32vf303");
        assert_eq!(boards.resolve_device("AG32VF303").unwrap(), "ag32vf303");
        assert_eq!(
            boards.connection_transports("ag32vf407"),
            &[TransportType::ArmMemapDmi]
        );

        let (p407, addr407) = boards
            .code_flash_program(
                "ag32vf407",
                TransportType::ArmMemapDmi,
                0x8000_0000,
                1024 * 1024,
            )
            .unwrap()
            .unwrap();
        assert_eq!(p407.name(), "AG32VF407");
        assert_eq!(addr407, 0x8000_0000);
        // Reject >= 0x8010_0000 (beyond 1 MiB chip capacity).
        assert!(boards
            .code_flash_program("ag32vf407", TransportType::ArmMemapDmi, 0x8010_0000, 4)
            .is_err());
        assert!(boards
            .code_flash_program(
                "ag32vf407",
                TransportType::ArmMemapDmi,
                0x8000_0000,
                1024 * 1024 + 4
            )
            .is_err());

        // Reject > 256 KiB on AG32VF303.
        let (p303, _) = boards
            .code_flash_program(
                "ag32vf303",
                TransportType::ArmMemapDmi,
                0x8000_0000,
                256 * 1024,
            )
            .unwrap()
            .unwrap();
        assert_eq!(p303.name(), "AG32VF303");
        assert!(boards
            .code_flash_program(
                "ag32vf303",
                TransportType::ArmMemapDmi,
                0x8000_0000,
                256 * 1024 + 4
            )
            .is_err());

        // Reject wrong transport.
        assert!(boards
            .code_flash_program("ag32vf407", TransportType::Jtag4Wire, 0x8000_0000, 4)
            .is_err());
    }

    #[test]
    fn script_banks_replace_static_flash_capacity_in_gdb_map() {
        let xml = Boards::bundled()
            .memory_map_with_banks(
                "hpm5e00evk",
                &[
                    (0x80000000, 0x2000000, 0x1000),
                    (0xb0000000, 0x2000000, 0x1000),
                ],
            )
            .unwrap();
        assert_eq!(xml.matches("type=\"flash\"").count(), 2);
        assert!(xml.contains("start=\"0xb0000000\" length=\"0x2000000\""));
        assert!(!xml.contains("length=\"0x100000\""));
    }

    /// Keep the catalog inventory explicit so a profile cannot disappear unnoticed.
    #[test]
    fn the_boards_this_build_carries_are_the_qualified_ones() {
        assert_eq!(
            Boards::bundled().known(),
            vec![
                "GD32VF103C-START",
                "GD32VF103R-START",
                "GD32VF103T-START",
                "GD32VF103V-EVAL",
                "GD32VW553H-EVAL",
                "GD32VW553HIQ6",
                "GD32VW553HIQ7",
                "GD32VW553HMQ6",
                "GD32VW553HMQ7",
                "GD32VW553K-START",
                "GD32VW553KIQ6",
                "GD32VW553KIQ7",
                "GD32VW553KMQ6",
                "GD32VW553KMQ7",
                "ag32vf303",
                "ag32vf407",
                "ch32h417qeu6",
                "ch32v407vet6",
                "ch32x315",
                "hpm5100evk",
                "hpm5300evk",
                "hpm5301evklite",
                "hpm5e00evk",
                "hpm6200evk",
                "hpm6300evk",
                "hpm6750evk",
                "hpm6750evk2",
                "hpm6750evkmini",
                "hpm6800evk",
                "hpm6e00evk",
                "hpm6e8y",
                "hpm6p00evk",
            ]
        );
    }

    /// **Every bundled board declares which part it carries.**
    ///
    /// The identity fields are `#[serde(default)]`, so a typo in the bundled
    /// file would parse as an empty string and the board would quietly stop
    /// resolving to a part - the same silent degradation the name heuristic it
    /// replaced had. This is what makes the file's own spelling load-bearing.
    #[test]
    fn every_bundled_board_declares_its_identity() {
        let boards = Boards::bundled();
        for board in boards.known() {
            let identity = boards.identity(board).expect("a known board");
            assert!(!identity.part_number.is_empty(), "{board} names no part");
            assert!(!identity.family.is_empty(), "{board} names no family");
            if boards.riscv_code_flash(board).is_none() {
                assert!(
                    !identity.xpi_controller.is_empty(),
                    "{board} names no XPI controller"
                );
            }
        }
        assert_eq!(boards.core_count("ch32h417qeu6").expect("the board"), 2);
        assert_eq!(boards.core_count("hpm6e00evk").expect("the board"), 2);
        assert_eq!(boards.core_count("hpm5100evk").expect("the board"), 1);
    }

    /// **The join runs both ways and refuses rather than guessing.**
    ///
    /// A part the board carries exactly resolves to it; a sibling in the same
    /// family resolves to the same board, because an EVK is what a person has
    /// when they know the family and not the package; and a part from a family
    /// no board here carries resolves to nothing at all - which is the answer
    /// the digits-in-the-name rule could not give.
    ///
    /// **Every family in the part table now has a board**, so the "no board"
    /// case is a family this build has never heard of rather than one it knows
    /// without a board - which is the case a custom carrier still hits.
    #[test]
    fn a_part_finds_its_board_or_finds_none() {
        let boards = Boards::bundled();
        let exact = boards.identity("hpm5100evk").unwrap().part_number;
        assert_eq!(
            boards.board_for(&exact, "HPM5100").as_deref(),
            Some("hpm5100evk")
        );

        assert_eq!(
            boards.board_for("HPM9X99xZZx", "HPM9X99"),
            None,
            "a family this build carries no board for must not answer with another"
        );
        assert_eq!(
            boards.board_for("", "HPM6P00").as_deref(),
            Some("hpm6p00evk"),
            "a family this build does carry resolves even without the part number"
        );
        // A sibling in a family with three EVKs resolves to one of them, and
        // never to a board of another family.
        let sibling = boards.board_for("HPM6750xVMx", "HPM6700").unwrap();
        assert!(sibling.starts_with("hpm6750evk"), "got {sibling}");
    }

    /// **The browsable map names every memory block the part has, and nothing
    /// else.**
    ///
    /// The two lists answer different questions and must not be confused:
    /// `memory` says which addresses are RAM and which are flash, because that
    /// decides how GDB writes them; `workspace` names the blocks a person
    /// browses, which is a superset.
    ///
    /// **Peripherals are deliberately absent from both.** A register is not
    /// memory: it can be read-only, reserved, or have a read action that clears
    /// it, so a hex dump over a register bank issues accesses the hardware does
    /// not promise to accept - and the SVD's own rules exist to prevent exactly
    /// that. They belong to the Peripherals page, which asks the SVD first.
    #[test]
    fn the_browsable_map_names_the_memory_and_nothing_else() {
        let boards = Boards::bundled();
        for board in boards.known() {
            let workspace = boards.regions(board).expect("a known board");
            let map = boards.memory_map(board).expect("a known board");

            for region in &workspace {
                assert!(
                    !region.label.is_empty(),
                    "{board}: a browsable region has no name"
                );
                assert!(
                    matches!(
                        region.kind,
                        RegionKind::Ram | RegionKind::Flash | RegionKind::Rom
                    ),
                    "{board}: `{}` is not memory; a register is not a place to dump bytes",
                    region.label
                );
            }

            // **Every address GDB is told about is one the page offers**, so the
            // two cannot drift apart without this failing.
            for start in map
                .split("start=\"")
                .skip(1)
                .filter_map(|rest| rest.split('"').next())
                .filter_map(|hex| u32::from_str_radix(hex.trim_start_matches("0x"), 16).ok())
            {
                assert!(
                    workspace.iter().any(|region| region.start == start),
                    "{board}: GDB is told about {start:#x} and the page does not offer it"
                );
            }

            // The ranges do not overlap - a copied entry that drifted would
            // show up here rather than as a confusing dump.
            let mut sorted = workspace.clone();
            sorted.sort_by_key(|region| region.start);
            for pair in sorted.windows(2) {
                assert!(
                    u64::from(pair[0].start) + u64::from(pair[0].length)
                        <= u64::from(pair[1].start),
                    "{board}: `{}` and `{}` overlap",
                    pair[0].label,
                    pair[1].label
                );
            }
        }
    }

    /// A board nobody has heard of is refused, not answered with another
    /// board's regions under its name.
    #[test]
    fn an_unknown_board_has_no_regions() {
        assert!(Boards::bundled().regions("nope").is_err());
    }

    #[test]
    fn a_named_profile_becomes_the_mechanism_it_names() {
        let boards = Boards::bundled();
        assert_eq!(
            boards.expand("hpm5100evk", "ndm-reset", true).unwrap().kind,
            ResetKind::Ndm
        );
        assert_eq!(
            boards.expand("hpm5100evk", "trst", false).unwrap().kind,
            ResetKind::Tap
        );
        assert_eq!(
            boards
                .expand("hpm5100evk", "hpm-reset", false)
                .unwrap()
                .kind,
            ResetKind::Soft
        );
    }

    /// The soc profiles carry the writes that *are* the mechanism. Dropping
    /// them would turn a register-write reset into a request to write nothing.
    #[test]
    fn a_register_write_profile_carries_its_writes() {
        let boards = Boards::bundled();
        let cold = boards
            .expand("hpm5100evk", "soc-cold-reset", false)
            .unwrap();
        assert_eq!(cold.kind, ResetKind::SocWrite);
        assert_eq!(cold.writes.len(), 2);
        assert_ne!(cold.writes[0].mask, 0);
    }

    /// The two names this component cannot express, refused with the reason
    /// rather than rounded to the nearest mechanism.
    #[test]
    fn a_sequence_and_a_pin_are_refused_with_their_reason() {
        let boards = Boards::bundled();
        let auto = boards.expand("hpm5100evk", "auto", true).unwrap_err();
        assert!(auto.to_string().contains("sequence"), "{auto}");

        let pin = boards.expand("hpm5100evk", "pin-reset", false).unwrap_err();
        assert!(pin.to_string().contains("pin"), "{pin}");
    }

    #[test]
    fn an_unknown_name_says_what_there_is() {
        let boards = Boards::bundled();
        let error = boards.expand("hpm5100evk", "nonsense", false).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("ndm-reset"), "{text}");
        assert!(text.contains("hpm5100evk"), "{text}");
    }

    #[test]
    fn an_unknown_board_says_which_boards_there_are() {
        let boards = Boards::bundled();
        let error = boards
            .expand("no-such-board", "ndm-reset", false)
            .unwrap_err();
        assert!(error.to_string().contains("hpm5100evk"), "{error}");
    }

    /// The delay triple is the profile's, not this component's, and §3.5
    /// requires `min <= default <= max` or the daemon refuses it.
    #[test]
    fn the_delay_triple_is_the_profiles() {
        let boards = Boards::bundled();
        for board in boards.known() {
            let ids = boards.ids(board).unwrap();
            for id in ids {
                let Ok(request) = boards.expand(board, &id, false) else {
                    continue;
                };
                assert!(
                    request.delay.min_ms <= request.delay.default_ms
                        && request.delay.default_ms <= request.delay.max_ms,
                    "{board}/{id} has a delay triple the daemon would refuse: {:?}",
                    request.delay
                );
            }
        }
    }

    /// **The flash region has to be there, and it has to say `flash`.** Without
    /// it GDB writes into flash with plain writes - no erase - which on NOR is
    /// silent corruption rather than a failed load.
    #[test]
    fn the_memory_map_names_the_flash_region_and_its_block_size() {
        let boards = Boards::bundled();
        let xml = boards.memory_map("hpm5100evk").unwrap();
        assert!(
            xml.contains("<memory type=\"flash\" start=\"0x80000000\" length=\"0x100000\">"),
            "{xml}"
        );
        assert!(
            xml.contains("<property name=\"blocksize\">0x1000</property>"),
            "{xml}"
        );
        // The RAM regions are there too, and as `ram` - a region left out is a
        // region GDB will not read or write at all.
        assert_eq!(xml.matches("type=\"ram\"").count(), 2, "{xml}");
        assert!(
            xml.contains("start=\"0x200000\""),
            "the target's DLM: {xml}"
        );
    }

    #[test]
    fn the_memory_map_is_a_well_formed_document() {
        let boards = Boards::bundled();
        for board in boards.known() {
            let xml = boards.memory_map(board).unwrap();
            assert!(xml.starts_with("<?xml version=\"1.0\"?>"), "{board}");
            assert!(xml.trim_end().ends_with("</memory-map>"), "{board}");
            // Every region either closes with a tag (it has properties) or is
            // self-closing. A count that does not add up is an unclosed
            // element, which GDB reads as a truncated document and ignores -
            // taking every region with it.
            let opened = xml.matches("<memory ").count();
            let closed = xml.matches("</memory>").count();
            let empty = xml.matches("/>").count();
            assert_eq!(opened, closed + empty, "{board}: {xml}");
        }
    }

    #[test]
    fn an_unknown_board_has_no_memory_map_either() {
        assert!(Boards::bundled().memory_map("no-such-board").is_err());
    }
}
