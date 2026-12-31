// SPDX-License-Identifier: BSD-3-Clause
//! Device-independent ProbeX `.hpscript` parser, declarations, and execution VM.

pub mod api;
pub mod lang;

pub use api::{api_signature, dmi_error, uptime_ms, vendor_status, ApiArgument, ApiSignature};
pub use lang::*;

#[derive(Clone, Debug, Default)]
pub struct Script {
    pub program: lang::Program,
    pub target: Option<ScriptTarget>,
    pub source: String,
}

/// Optional CLI launch defaults declared in a target script's header.
#[derive(Clone, Debug)]
pub struct ScriptTarget {
    pub device: String,
    pub transport: Option<String>,
    pub clock_hz: Option<u32>,
}

impl ScriptTarget {
    fn from_header(source: &str) -> Result<Option<Self>, String> {
        let mut declarations = source
            .lines()
            .map(str::trim)
            .take_while(|line| line.is_empty() || line.starts_with("//"))
            .filter_map(|line| {
                line.strip_prefix("//")?
                    .trim_start()
                    .strip_prefix("probex-target:")
            });
        let Some(line) = declarations.next() else {
            return Ok(None);
        };
        if declarations.next().is_some() {
            return Err("duplicate probex-target declaration".into());
        }
        let mut fields = line.split_whitespace();
        let format_error = "expected // probex-target: DEVICE [TRANSPORT [CLOCK_HZ]]";
        let device = fields.next().ok_or(format_error)?.to_owned();
        let transport = fields.next().map(str::to_owned);
        let clock_hz = fields
            .next()
            .map(str::parse)
            .transpose()
            .map_err(|_| format_error)?;
        if fields.next().is_some() {
            return Err(format_error.into());
        }
        Ok(Some(Self {
            device,
            transport,
            clock_hz,
        }))
    }
}

impl Script {
    /// Default initialization for board profiles qualified for automatic use.
    pub fn default_board_source(board: &str) -> Option<&'static str> {
        if !matches!(board, "hpm6e00evk" | "hpm6e8y") {
            return None;
        }
        BUNDLED_TARGET_SCRIPTS
            .iter()
            .find(|(name, _)| *name == board)
            .map(|(_, source)| *source)
    }

    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        use std::io::Read;
        if path.extension().and_then(|s| s.to_str()) != Some("hpscript") {
            return Err(format!(
                "{}: target scripts must use the .hpscript extension",
                path.display()
            ));
        }
        let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut bytes = Vec::new();
        file.take(262145)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if bytes.len() > 262144 {
            return Err("script exceeds 256 KiB".into());
        }
        let source = std::str::from_utf8(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut script = Self::parse(source).map_err(|e| format!("{}: {e}", path.display()))?;
        if script.target.is_none() {
            script.target = BUNDLED_TARGET_SCRIPTS.iter().find_map(|&(board, text)| {
                text.lines().eq(source.lines()).then(|| ScriptTarget {
                    device: board.to_owned(),
                    transport: None,
                    clock_hz: None,
                })
            });
        }
        Ok(script)
    }

    pub fn parse(source: &str) -> Result<Self, String> {
        if source.len() > 262144 {
            return Err("script exceeds 256 KiB".into());
        }
        let program = lang::Program::parse(source)?;
        program.validate_calls(|name, argc| {
            api_signature(name).is_some_and(|s| (s.min_args..=s.parameters.len()).contains(&argc))
        })?;
        for (name, f) in &program.signatures {
            if let Some(api) = api_signature(name) {
                if program.functions.contains_key(name) {
                    return Err(format!("{name}: cannot redefine a public ProbeX API"));
                }
                if f.result != api.result
                    || !(api.min_args..=api.parameters.len()).contains(&f.parameters.len())
                    || f.parameters
                        .iter()
                        .zip(api.parameters)
                        .any(|(actual, expected)| *actual != expected.declared_type())
                {
                    return Err(format!(
                        "{name}: declaration conflicts with the public ProbeX API signature"
                    ));
                }
            }
            if name.starts_with("JLINK_") {
                return Err(format!("{name}: script functions use the PROBEX_ prefix"));
            }
            if [
                "OnTraceStop",
                "OnTraceStart",
                "SWO_EnableTarget",
                "SWO_GetSWOBaseClock",
                "StartETM",
                "StopETM",
                "StartTPIU",
                "StopTPIU",
                "StartTMC",
                "StopTMC",
                "StartPTM",
                "StopPTM",
                "StartTF",
                "StopTF",
                "StartETB",
                "StopETB",
                "StartSTM",
                "StopSTM",
                "StartNTRACETE",
                "StopNTRACETE",
                "StartNTRACETF",
                "StopNTRACETF",
                "StartNTRACEPIB",
                "StopNTRACEPIB",
                "StartNTRACESRAM",
                "StopNTRACESRAM",
                "StartNTRACEATB",
                "StopNTRACEATB",
            ]
            .contains(&name.as_str())
            {
                return Err(format!(
                    "{name}: trace hooks are not available in this RISC-V GDB server"
                ));
            }
            let arity = match name.as_str() {
                "InitEMU"
                | "ConfigTargetSettings"
                | "DfpDebugPortSetup"
                | "DfpConfigureLink"
                | "DfpFlashInit"
                | "DfpFlashUninit"
                | "DfpFlashEraseSector"
                | "DfpFlashProgramPage"
                | "DfpDebugPortStart"
                | "InitTarget"
                | "SetupTarget"
                | "ResetTarget"
                | "BeforeResetTarget"
                | "AfterResetTarget"
                | "AfterHalt"
                | "BeforeGo"
                | "OnDisconnectTarget"
                | "PROBEX_ResetInit"
                | "HandleBeforeFlashProg"
                | "HandleAfterFlashProg" => Some(0),
                "HandleBeforeMemAccessRead"
                | "HandleAfterMemAccessRead"
                | "HandleBeforeMemAccessWrite"
                | "HandleAfterMemAccessWrite" => Some(3),
                _ => None,
            };
            if arity.is_some_and(|n| n != f.parameters.len() || !f.valid_hook_types()) {
                return Err(format!("wrong hook signature: {name}"));
            }
        }
        let target = ScriptTarget::from_header(source)?;
        Ok(Self {
            program,
            target,
            source: source.to_owned(),
        })
    }

    pub fn has(&self, name: &str) -> bool {
        self.program.functions.contains_key(name)
    }

    pub fn run_with_host(
        &self,
        name: &str,
        args: &[i64],
        host: &mut dyn lang::Host,
        globals: &mut Option<std::collections::BTreeMap<String, i64>>,
    ) -> Result<i64, String> {
        if !self.has(name) {
            return Err(format!("script has no {name}"));
        }
        self.program.run_with_state(name, args, host, globals)
    }
}

pub const BUNDLED_TARGET_SCRIPTS: &[(&str, &str)] = &[
    (
        "hpm-d25-ip-validation",
        include_str!("../board/scripts/targets/hpm-d25-ip-validation.hpscript"),
    ),
    (
        "hpm5100-validation",
        include_str!("../board/scripts/targets/hpm5100-validation.hpscript"),
    ),
    (
        "hpm5100evk",
        include_str!("../board/scripts/targets/hpm5100evk.hpscript"),
    ),
    (
        "hpm5300-validation",
        include_str!("../board/scripts/targets/hpm5300-validation.hpscript"),
    ),
    (
        "hpm5300evk",
        include_str!("../board/scripts/targets/hpm5300evk.hpscript"),
    ),
    (
        "hpm5301evklite",
        include_str!("../board/scripts/targets/hpm5301evklite.hpscript"),
    ),
    (
        "hpm536fevk",
        include_str!("../board/scripts/targets/hpm536fevk.hpscript"),
    ),
    (
        "hpm5e00-validation",
        include_str!("../board/scripts/targets/hpm5e00-validation.hpscript"),
    ),
    (
        "hpm5e00evk",
        include_str!("../board/scripts/targets/hpm5e00evk.hpscript"),
    ),
    (
        "hpm6200-validation",
        include_str!("../board/scripts/targets/hpm6200-validation.hpscript"),
    ),
    (
        "hpm6200evk",
        include_str!("../board/scripts/targets/hpm6200evk.hpscript"),
    ),
    (
        "hpm6300evk",
        include_str!("../board/scripts/targets/hpm6300evk.hpscript"),
    ),
    (
        "hpm6360-validation",
        include_str!("../board/scripts/targets/hpm6360-validation.hpscript"),
    ),
    (
        "hpm6750-validation",
        include_str!("../board/scripts/targets/hpm6750-validation.hpscript"),
    ),
    (
        "hpm6750evk",
        include_str!("../board/scripts/targets/hpm6750evk.hpscript"),
    ),
    (
        "hpm6750evk2",
        include_str!("../board/scripts/targets/hpm6750evk2.hpscript"),
    ),
    (
        "hpm6750evkmini",
        include_str!("../board/scripts/targets/hpm6750evkmini.hpscript"),
    ),
    (
        "hpm6750rd",
        include_str!("../board/scripts/targets/hpm6750rd.hpscript"),
    ),
    (
        "hpm6754evk2",
        include_str!("../board/scripts/targets/hpm6754evk2.hpscript"),
    ),
    (
        "hpm6800-validation-ddr2",
        include_str!("../board/scripts/targets/hpm6800-validation-ddr2.hpscript"),
    ),
    (
        "hpm6800-validation",
        include_str!("../board/scripts/targets/hpm6800-validation.hpscript"),
    ),
    (
        "hpm6800evk",
        include_str!("../board/scripts/targets/hpm6800evk.hpscript"),
    ),
    (
        "hpm6e00-validation",
        include_str!("../board/scripts/targets/hpm6e00-validation.hpscript"),
    ),
    (
        "hpm6e8y",
        include_str!("../board/scripts/targets/hpm6e8y.hpscript"),
    ),
    (
        "hpm6e00evk",
        include_str!("../board/scripts/targets/hpm6e00evk.hpscript"),
    ),
    (
        "hpm6p00-validation",
        include_str!("../board/scripts/targets/hpm6p00-validation.hpscript"),
    ),
    (
        "hpm6p00evk",
        include_str!("../board/scripts/targets/hpm6p00evk.hpscript"),
    ),
    (
        "hpm6p00evk2",
        include_str!("../board/scripts/targets/hpm6p00evk2.hpscript"),
    ),
];

#[cfg(test)]
mod tests;

#[cfg(target_arch = "wasm32")]
use probex_clock::Instant;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;
