// SPDX-License-Identifier: BSD-3-Clause

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

use probex_script::lang::lex;
use roxmltree::Node;

use super::number;

// Each function is emitted even when the current Programmer does not use its event.
const HOOKS: &[(&str, &[&str])] = &[
    ("DfpResetProcessor", &["ResetProcessor"]),
    ("DfpDebugPortSetup", &["DebugPortSetup"]),
    ("DfpDebugPortStart", &["DebugPortStart"]),
    ("SetupTarget", &["DebugDeviceUnlock", "DebugCoreStart"]),
    ("DfpFlashEraseSetup", &["FlashEraseSetup"]),
    ("DfpFlashEraseDone", &["FlashEraseDone"]),
    ("DfpFlashProgramSetup", &["FlashProgramSetup"]),
    ("DfpFlashProgramDone", &["FlashProgramDone"]),
    ("DfpFlashInit", &["FlashInit"]),
    ("DfpFlashUninit", &["FlashUninit"]),
    ("DfpFlashEraseSector", &["FlashEraseSector"]),
    ("DfpFlashProgramPage", &["FlashProgramPage"]),
    ("DfpFlashVerify", &["DebugCodeMemRemap"]),
    ("OnDisconnectTarget", &["DebugCoreStop", "DebugPortStop"]),
];

const CONTEXT: &str = "__dp, __ap, __apid, __errorcontrol";

fn enabled(node: Node<'_, '_>) -> bool {
    !matches!(node.attribute("disable"), Some("1" | "true"))
}

fn applies(node: Node<'_, '_>, processor: Option<&str>) -> bool {
    node.attribute("Pname").is_none_or(|p| Some(p) == processor)
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Selector {
    #[default]
    Implicit,
    Legacy,
    AccessPortId,
}

#[derive(Default)]
struct Sequences<'a, 'input> {
    entries: BTreeMap<&'a str, Node<'a, 'input>>,
    vars: Option<Node<'a, 'input>>,
    aps: BTreeMap<u32, (u32, u64, u8)>,
    jtag_ports: BTreeMap<u32, (u32, u32)>,
    dp: u32,
    ap: u32,
    apid: u32,
    uses_apid: bool,
    v2: bool,
    selector: Selector,
    swj: bool,
    reset: Option<&'a str>,
}

pub fn convert(levels: &[Node<'_, '_>], processor: Option<&str>) -> Result<Option<String>, String> {
    describe(levels, processor).script
}

pub(crate) struct Description {
    pub script: Result<Option<String>, String>,
    pub apv2: Option<crate::apv2::Mapping>,
    pub selector: Option<u32>,
}

pub(crate) fn describe(levels: &[Node<'_, '_>], processor: Option<&str>) -> Description {
    use crate::apv2::{Mapping, Route};
    let context = match collect(levels, processor) {
        Ok(c) => c,
        Err(e) => {
            let v2 = levels.iter().any(|l| {
                l.children()
                    .any(|n| n.has_tag_name("accessportV2") && applies(n, processor))
            });
            return Description {
                script: Err(e.clone()),
                apv2: v2.then_some(Mapping::Direct(Err(e))),
                selector: None,
            };
        }
    };
    let selected = context.default_port();
    let mapping = match selected {
        Some(&(dp, base, 6)) => {
            let route = if context.dp != 0 || context.ap > u32::from(u8::MAX) {
                Err("Unsupported DFP debug port or logical AP selector".into())
            } else {
                Route::direct(dp, base)
            };
            Some(Mapping::Direct(route))
        }
        None if context.v2 && context.selector == Selector::AccessPortId => Some(Mapping::Direct(
            Err("Unresolved or nested DFP access port".into()),
        )),
        _ => None,
    };
    let script = if context.entries.is_empty() && !matches!(selected, Some((_, _, 6))) {
        Ok(None)
    } else {
        context.source().map(Some)
    };
    Description {
        script,
        apv2: mapping,
        selector: Some(context.ap),
    }
}

fn collect<'a, 'input>(
    levels: &[Node<'a, 'input>],
    processor: Option<&str>,
) -> Result<Sequences<'a, 'input>, String> {
    let mut context = Sequences::default();
    for level in levels.iter().rev() {
        for specific in [false, true] {
            let mut seen = BTreeSet::new();
            for node in level
                .children()
                .filter(|node| node.is_element() && applies(*node, processor))
            {
                match node.tag_name().name() {
                    "sequences" => {
                        for sequence in node.children().filter(|n| {
                            n.has_tag_name("sequence")
                                && applies(*n, processor)
                                && (n.attribute("Pname").is_some()
                                    || node.attribute("Pname").is_some())
                                    == specific
                        }) {
                            let name = sequence
                                .attribute("name")
                                .ok_or("DFP sequence has no name")?;
                            context.entries.insert(name.trim(), sequence);
                        }
                    }
                    _ if node.attribute("Pname").is_some() != specific => {}
                    "debugvars" => context.vars = Some(node),
                    "debugconfig" => {
                        if let Some(swj) = node.attribute("swj") {
                            context.swj = matches!(swj, "true" | "1");
                        }
                    }
                    "debugport" => {
                        if let Some(jtag) = node.children().find(|child| child.has_tag_name("jtag"))
                        {
                            let dp = number(node.attribute("__dp").unwrap_or("0"))?;
                            let index = number(jtag.attribute("tapindex").unwrap_or("0"))?;
                            let ir = jtag
                                .attribute("irlen")
                                .map(number)
                                .transpose()?
                                .unwrap_or(0);
                            context.jtag_ports.insert(dp, (index, ir));
                        }
                    }
                    "debug" => {
                        if let Some(reset) = node.attribute("defaultResetSequence") {
                            context.reset = Some(reset);
                        }
                        for (name, value) in [
                            ("__ap", &mut context.ap),
                            ("__dp", &mut context.dp),
                            ("__apid", &mut context.apid),
                        ] {
                            if let Some(raw) = node.attribute(name) {
                                *value = number(raw)?;
                            }
                        }
                        if node.has_attribute("__apid") {
                            context.selector = Selector::AccessPortId;
                        } else if node.has_attribute("__ap") {
                            context.selector = Selector::Legacy;
                        }
                        context.uses_apid |= node.attribute("__apid").is_some();
                    }
                    "accessportV1" | "accessportV2" => {
                        context.v2 |= node.has_tag_name("accessportV2");
                        context.uses_apid = true;
                        if let Some(id) = node.attribute("__apid") {
                            if !seen.insert(number(id)?) && context.v2 {
                                return Err("Ambiguous DFP access port ID".into());
                            }
                            let dp = number(node.attribute("__dp").unwrap_or("0"))?;
                            if node.has_tag_name("accessportV1") {
                                let index = number(
                                    node.attribute("index")
                                        .or(node.attribute("__ap"))
                                        .unwrap_or("0"),
                                )?;
                                context.aps.insert(number(id)?, (dp, u64::from(index), 5));
                            } else if node.attribute("parent").is_none() {
                                let address = parse_u64(
                                    node.attribute("address").ok_or("DFP APv2 has no address")?,
                                )?;
                                context.aps.insert(number(id)?, (dp, address, 6));
                            } else {
                                context.aps.remove(&number(id)?);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    // Resolve once after applying processor overrides. APv1 uses the index
    // from the referenced entry. APv2 keeps the logical selector separate
    // from its component address. A legacy selector never implies APID 0.
    if context.selector == Selector::Legacy {
        context.uses_apid = false;
    } else if let Some(&(_, index, 5)) = context.default_port() {
        context.ap = u32::try_from(index).map_err(|_| "Invalid APv1 index")?;
    }
    Ok(context)
}

impl Sequences<'_, '_> {
    // An explicit legacy __ap must not accidentally bind an unrelated APID 0.
    fn default_port(&self) -> Option<&(u32, u64, u8)> {
        if self.selector == Selector::Legacy {
            None
        } else {
            self.aps.get(&self.apid)
        }
    }

    fn source(&self) -> Result<String, String> {
        let mut out = String::from("// Generated from the CMSIS Device Family Pack.\n");
        let protocol = if self.swj { 0x10002 } else { 2 };
        writeln!(
            out,
            "const U64 __protocol = PROBEX_DFP_Protocol({protocol}ULL);"
        )
        .unwrap();
        out.push_str("U64 __connection = 0ULL;\nconst U64 __traceout = 0ULL;\nconst U64 __traceclockin = 0ULL;\nconst U64 __traceclockout = 0ULL;\nU64 __Result = 0;\nU64 __FlashOp = 0;\nU64 __FlashAddr = 0;\nU64 __FlashLen = 0;\nU64 __FlashArg = 0;\nU32 dfp_connected = 0;\n");
        out.push_str("U64 dfp_filler = 0xffffffffffffffffULL;\n");
        if let Some(vars) = self.vars {
            let mut text = vars
                .children()
                .filter(Node::is_text)
                .filter_map(|n| n.text())
                .collect::<String>();
            if vars
                .parent_element()
                .and_then(|node| node.attribute("Dname"))
                == Some("G32R501MY")
            {
                // G32R5xx DFP 1.0.3 omits the first variable name for this variant.
                text = text.replacen("__var      =", "__var DbgMCU_CTRL =", 1);
            }
            out.push_str(
                &self
                    .rewrite(&text, true)
                    .map_err(|e| format!("DFP debugvars: {e}"))?,
            );
            out.push('\n');
        }
        if self.uses_apid {
            for (i, name) in ["DP", "AP", "Arch"].into_iter().enumerate() {
                writeln!(out, "U64 Dfp{name}(U64 id) {{").unwrap();
                for (id, (dp, ap, arch)) in &self.aps {
                    let val = [u64::from(*dp), *ap, u64::from(*arch)][i];
                    writeln!(out, "if (id == {id}ULL) return {val}ULL;").unwrap();
                }
                writeln!(out, "return PROBEX_DFP_Unsupported(\"DFP access port ID has no direct AP mapping\");\n}}").unwrap();
            }
        }
        let chain =
            self.jtag_ports.len() > 1 || self.jtag_ports.values().any(|(index, _)| *index != 0);
        let default_ap = self
            .default_port()
            .copied()
            .filter(|(_, _, arch)| *arch == 6);
        if chain || self.dp != 0 || default_ap.is_some() {
            out.push_str("int DfpConfigureLink(void) {\n");
            if chain {
                for (&dp, &(index, ir)) in &self.jtag_ports {
                    writeln!(out, "PROBEX_DFP_JtagPort({dp}ULL, {index}ULL, {ir}ULL);").unwrap();
                }
            }
            let port = if let Some((dp, address, _)) = default_ap {
                writeln!(out, "PROBEX_DFP_DefaultApV2({address}ULL);").unwrap();
                dp
            } else {
                self.dp
            };
            writeln!(out, "PROBEX_DFP_DefaultPort({port}ULL); return 0;\n}}").unwrap();
        }
        for (&name, &node) in &self.entries {
            if !identifier(name) {
                return Err(format!("Invalid DFP sequence name {name:?}"));
            }
            writeln!(
                out,
                "U64 DFP_{name}(U64 __dp, U64 __ap, U64 __apid, U64 __errorcontrol) {{"
            )
            .unwrap();
            if enabled(node) {
                let mut next_batch = 0;
                self.nodes(node, &mut out, 0, &mut next_batch)
                    .map_err(|e| format!("DFP sequence {name}: {e}"))?;
            }
            out.push_str("return __Result;\n}\n");
        }
        let has = |name: &str| self.entries.get(name).is_some_and(|n| enabled(*n));
        let disabled = |name: &str| self.entries.get(name).is_some_and(|n| !enabled(*n));
        // Keep the DFP APID independent of the logical AP selector and the
        // ADIv6 component address. The SWO host checks each resolved access.
        if self.uses_apid && has("TraceStart") {
            writeln!(
                out,
                "U64 DfpTraceStart(void) {{ return DFP_TraceStart({}ULL, {}ULL, {}ULL, 0ULL); }}",
                self.dp, self.ap, self.apid
            )
            .unwrap();
        }
        // A processor reset may release an inactive peer. Never infer
        // permission to do so from a disabled system reset.
        let reset = self.reset.unwrap_or("ResetSystem");
        let reset_hooks = ["ResetCatchSet", reset, "ResetCatchClear"];
        for &(hook, names) in HOOKS
            .iter()
            .chain(std::iter::once(&("ResetTarget", reset_hooks.as_slice())))
        {
            // Never substitute a system reset for a disabled sequence.
            if hook == "ResetTarget" && disabled(reset) {
                out.push_str("int ResetTarget(void) { return -1; }\n");
                continue;
            }
            let active = names.iter().any(|name| has(name));
            if !active && hook != "SetupTarget" {
                continue;
            }
            writeln!(out, "int {hook}(void) {{").unwrap();
            out.push_str("__connection = PROBEX_DFP_Connection();\n");
            if hook == "OnDisconnectTarget" {
                out.push_str("if (!dfp_connected) return 0;\n");
            }
            if hook == "SetupTarget" {
                out.push_str("dfp_connected = 1;\n");
            }
            if matches!(hook, "ResetTarget" | "DfpResetProcessor") {
                let sequence = if hook == "DfpResetProcessor" {
                    "ResetProcessor"
                } else {
                    reset
                };
                let reset_type = match sequence {
                    "ResetHardware" => 1,
                    "ResetProcessor" => 3,
                    _ => 2,
                };
                writeln!(out, "__connection |= {}ULL;", (1 << 18) | (reset_type << 8)).unwrap();
            }
            for &name in names {
                if !has(name) {
                    if hook == "ResetTarget" && name == reset {
                        match reset {
                            "ResetHardware" => out.push_str("PROBEX_DFP_Pins(0, 0x80, 20000); PROBEX_DFP_Pins(0x80, 0x80, 20000);\n"),
                            "ResetSystem" => out.push_str("PROBEX_MEM_WriteU32(0xE000ED0C, 0x05FA0004); PROBEX_DFP_DelayUs(20000);\n"),
                            "ResetProcessor" => out.push_str("PROBEX_MEM_WriteU32(0xE000ED0C, 0x05FA0001); PROBEX_DFP_DelayUs(20000);\n"),
                            _ => out.push_str("PROBEX_DFP_Unsupported(\"DFP defaultResetSequence is not defined\");\n"),
                        }
                    }
                    continue;
                }
                if hook.starts_with("DfpFlash") {
                    out.push_str("__FlashOp = PROBEX_DFP_HookValue(0); __FlashAddr = PROBEX_DFP_HookValue(1); __FlashLen = PROBEX_DFP_HookValue(2); __FlashArg = PROBEX_DFP_HookValue(3);\n");
                }
                writeln!(out, "__Result = 0; DFP_{name}({}ULL, {}ULL, {}ULL, 0ULL);\nif (__Result != 0) return -1;", self.dp, self.ap, self.apid).unwrap();
            }
            out.push_str("return 0;\n}\n");
        }
        Ok(out)
    }

    fn nodes(
        &self,
        parent: Node<'_, '_>,
        out: &mut String,
        depth: usize,
        next_batch: &mut usize,
    ) -> Result<(), String> {
        if depth >= 64 {
            return Err("DFP control nesting exceeds 64".into());
        }
        for node in parent.children().filter(Node::is_element) {
            if out.len() > 256 * 1024 {
                return Err("Generated DFP script exceeds 256 KiB".into());
            }
            match node.tag_name().name() {
                "block" => {
                    let text = node
                        .children()
                        .filter_map(|n| n.is_text().then(|| n.text()).flatten())
                        .collect::<String>();
                    if matches!(node.attribute("atomic"), Some("1" | "true")) {
                        let id = *next_batch;
                        *next_batch += 1;
                        match self.atomic(&text, id) {
                            Ok(body) => {
                                out.push_str(&body);
                                continue;
                            }
                            Err(error) => {
                                let error =
                                    serde_json::to_string(&format!("DFP atomic block: {error}"))
                                        .map_err(|error| error.to_string())?;
                                writeln!(out, "PROBEX_DFP_Unsupported({error});").unwrap();
                            }
                        }
                    }
                    let body = self.rewrite(&text, false)?;
                    if body.contains("PROBEX_DFP_FlashWriteBuffer(") {
                        let filler = node.attribute("filler").unwrap_or("0xffffffffffffffff");
                        let filler = filler
                            .strip_prefix("0x")
                            .or_else(|| filler.strip_prefix("0X"))
                            .map_or_else(|| filler.parse(), |hex| u64::from_str_radix(hex, 16))
                            .map_err(|_| "Invalid DFP block filler")?;
                        writeln!(out, "dfp_filler = {filler}ULL;").unwrap();
                    }
                    out.push_str(&body);
                    if !body.is_empty() && !body.ends_with(';') {
                        out.push(';');
                    }
                    out.push('\n');
                }
                "control" => {
                    let condition = node
                        .attribute("if")
                        .map(|e| self.rewrite(e, false))
                        .transpose()?;
                    let repeat = node
                        .attribute("while")
                        .map(|e| self.rewrite(e, false))
                        .transpose()?;
                    if let Some(condition) = &condition {
                        writeln!(out, "if ({condition}) {{").unwrap();
                    }
                    if let Some(repeat) = &repeat {
                        if let Some(timeout) = node.attribute("timeout") {
                            let timeout =
                                parse_u64(timeout).map_err(|_| "Invalid DFP loop timeout")?;
                            writeln!(out, "{{ U64 dfp_start = PROBEX_DFP_TimeUs();\nwhile (({repeat}) && (PROBEX_DFP_TimeUs() - dfp_start < {timeout}ULL)) {{").unwrap();
                        } else {
                            writeln!(out, "while ({repeat}) {{").unwrap();
                        }
                    }
                    if condition.is_none() && repeat.is_none() {
                        out.push_str("{\n");
                    }
                    self.nodes(node, out, depth + 1, next_batch)?;
                    out.push_str("}\n");
                    if condition.is_some() && repeat.is_some() {
                        out.push_str("}\n");
                    }
                    if repeat.is_some() && node.attribute("timeout").is_some() {
                        out.push_str("}\n");
                    }
                }
                other => return Err(format!("Unsupported sequence XML element <{other}>")),
            }
        }
        Ok(())
    }

    fn atomic(&self, source: &str, batch_id: usize) -> Result<String, String> {
        if source.len() > 256 * 1024 {
            return Err("script block exceeds 256 KiB".into());
        }
        let tokens = lex(source)?;
        let mut out = String::from("PROBEX_DFP_BatchBegin();\n");
        let mut deferred = BTreeSet::new();
        let mut assignments = Vec::new();
        let statements = tokens
            .split(|token| token == ";")
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        let mut statements = statements.as_slice();
        while let Some((statement, rest)) = statements.split_first() {
            if let Some(targetsel) = raw_targetsel(statements)? {
                // Replace the driven ACK clocks in a legacy bit-banged selection with SWDIO release.
                writeln!(out, "PROBEX_DFP_SwdTargetSelect({targetsel}ULL, 0ULL);").unwrap();
                statements = &statements[4..];
                continue;
            }
            statements = rest;
            let statement = *statement;
            let (declare, destination, rhs) = match statement {
                [decl, name, eq, operands @ ..]
                    if decl == "__var" && identifier(name) && eq == "=" =>
                {
                    (true, Some(name.as_str()), operands)
                }
                [name, eq, operands @ ..] if identifier(name) && eq == "=" => {
                    (false, Some(name.as_str()), operands)
                }
                _ => (false, None, statement),
            };
            if destination.is_some_and(|name| deferred.contains(name))
                || rhs.iter().any(|token| deferred.contains(token.as_str()))
            {
                return Err("an operation depends on a result inside the same block".into());
            }
            let wire = match rhs {
                [name, open, ..] if open == "(" && identifier(name) => {
                    let (length, _) = arguments(&rhs[1..])?;
                    if length + 1 == rhs.len() {
                        Some(name.as_str())
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(name) = wire {
                if !matches!(
                    name,
                    "DAP_SWJ_Sequence"
                        | "DAP_JTAG_Sequence"
                        | "ReadDP"
                        | "WriteDP"
                        | "ReadAP"
                        | "WriteAP"
                        | "Read8"
                        | "Read16"
                        | "Read32"
                        | "Read64"
                        | "Write8"
                        | "Write16"
                        | "Write32"
                        | "Write64"
                        | "ReadAccessAP"
                        | "WriteAccessAP"
                        | "DAP_WriteABORT"
                ) {
                    return Err(format!("{name} cannot execute in a firmware batch"));
                }
                if rhs[2..]
                    .windows(2)
                    .any(|v| identifier(&v[0]) && v[1] == "(")
                {
                    return Err("a wire operation has a nested call in its arguments".into());
                }
                let call = self.rewrite_tokens(rhs, false, 0)?;
                if let Some(destination) = destination {
                    if declare {
                        writeln!(out, "U64 {destination} = 0ULL;").unwrap();
                    }
                    deferred.insert(destination);
                    let result = if matches!(
                        name,
                        "ReadDP"
                            | "ReadAP"
                            | "Read8"
                            | "Read16"
                            | "Read32"
                            | "Read64"
                            | "ReadAccessAP"
                            | "DAP_JTAG_Sequence"
                    ) {
                        let ticket = format!("__probex_dap_{batch_id}_{}", assignments.len());
                        writeln!(out, "U64 {ticket} = {call};").unwrap();
                        format!("PROBEX_DFP_BatchValue({ticket})")
                    } else {
                        writeln!(out, "{call};").unwrap();
                        "0ULL".to_owned()
                    };
                    assignments.push((destination, result));
                } else {
                    writeln!(out, "{call};").unwrap();
                }
            } else if destination.is_some()
                && !rhs.windows(2).any(|v| identifier(&v[0]) && v[1] == "(")
            {
                writeln!(out, "{};", self.rewrite_tokens(statement, false, 0)?).unwrap();
            } else {
                return Err("requires a standalone wire operation or simple assignment".into());
            }
        }
        out.push_str("PROBEX_DFP_BatchEnd();\n");
        for (destination, result) in assignments {
            writeln!(out, "{destination} = {result};").unwrap();
        }
        Ok(out)
    }

    fn rewrite(&self, source: &str, globals: bool) -> Result<String, String> {
        if source.len() > 256 * 1024 {
            return Err("DFP script block exceeds 256 KiB".into());
        }
        self.rewrite_tokens(&lex(source)?, globals, 0)
    }

    fn rewrite_tokens(
        &self,
        tokens: &[String],
        globals: bool,
        depth: usize,
    ) -> Result<String, String> {
        if depth > 64 {
            return Err("DFP sequence expression nesting exceeds 64".into());
        }
        let mut out = Vec::new();
        let mut i = 0;
        while let Some(token) = tokens.get(i) {
            i += 1;
            if token == "__var" {
                out.push(if globals { "const U64" } else { "U64" }.to_owned());
            } else if token == "NVMCTRL_STATUS_ADDR"
                && self.vars.is_some_and(|vars| {
                    vars.text().is_some_and(|text| {
                        text.contains("__var NVMCTRL_STATUS_Addr")
                            && !text.contains("__var NVMCTRL_STATUS_ADDR")
                    })
                })
            {
                // PIC32CM-PL DFP uses a different case in NVMBusy than in debugvars.
                out.push("NVMCTRL_STATUS_Addr".to_owned());
            } else if let Some(value) = token.strip_prefix('"') {
                out.push(serde_json::to_string(value).map_err(|e| e.to_string())?);
            } else if token.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                let bare = token.trim_end_matches(['U', 'u', 'L', 'l']);
                let bare = if bare.bytes().all(|b| b.is_ascii_digit()) && bare.len() > 1 {
                    bare.trim_start_matches('0')
                } else {
                    bare
                };
                out.push(format!("{}ULL", if bare.is_empty() { "0" } else { bare }));
            } else if identifier(token) && tokens.get(i).is_some_and(|t| t == "(") {
                let (end, arguments) = arguments(&tokens[i..])?;
                let args = arguments
                    .into_iter()
                    .map(|a| self.rewrite_tokens(a, globals, depth + 1))
                    .collect::<Result<Vec<_>, _>>()?;
                out.push(self.call(token, &args)?);
                i += end;
            } else {
                out.push(token.clone());
            }
        }
        Ok(out.join(" "))
    }

    fn call(&self, name: &str, args: &[String]) -> Result<String, String> {
        let diagnostic = |reason: &str| {
            format!(
                "PROBEX_DFP_Unsupported({})",
                serde_json::to_string(reason).unwrap()
            )
        };
        if let (true, [sequence]) = (name.eq_ignore_ascii_case("Sequence"), args) {
            let sequence = serde_json::from_str::<String>(sequence)
                .map_err(|_| "Sequence requires a literal name")?;
            let sequence = sequence.trim();
            return Ok(if self.entries.contains_key(sequence) {
                format!("DFP_{sequence}({CONTEXT})")
            } else if sequence == "DebugPortStart" {
                "PROBEX_ARM_PowerUp()".to_owned()
            } else if sequence == "DebugDeviceUnlock" {
                "0ULL".to_owned()
            } else {
                diagnostic(&format!(
                    "DFP sequence {sequence} has no definition in this pack or ProbeX"
                ))
            });
        }
        let access = match name {
            "ReadDP" => Some((0, 1)),
            "WriteDP" => Some((1, 2)),
            "ReadAP" => Some((2, 1)),
            "WriteAP" => Some((3, 2)),
            "Read8" => Some((4, 1)),
            "Write8" => Some((5, 2)),
            "Read16" => Some((6, 1)),
            "Write16" => Some((7, 2)),
            "Read32" => Some((8, 1)),
            "Write32" => Some((9, 2)),
            "Read64" => Some((10, 1)),
            "Write64" => Some((11, 2)),
            "DAP_WriteABORT" => Some((12, 1)),
            "ReadAccessAP" => Some((13, 1)),
            "WriteAccessAP" => Some((14, 2)),
            _ => None,
        };
        if let Some((op, arity)) = access {
            if args.len() != arity {
                return Err(format!("{name} expects {arity} arguments"));
            }
            let (dp, ap) = if self.uses_apid && (2..12).contains(&op) {
                ("DfpDP(__apid)", "DfpAP(__apid)")
            } else {
                ("__dp", "__ap")
            };
            let arch = if self.uses_apid && (2..12).contains(&op) {
                "DfpArch(__apid)"
            } else if op >= 13 {
                "6ULL"
            } else {
                "5ULL"
            };
            if (self.uses_apid
                && self.aps.values().any(|(_, _, arch)| *arch == 6)
                && (2..12).contains(&op))
                || matches!(op, 10 | 11 | 13 | 14)
            {
                return Ok(format!(
                    "PROBEX_DFP_AccessEx({op}, {dp}, {ap}, {arch}, __errorcontrol, {}, {})",
                    args[0],
                    args.get(1).map_or("0ULL", String::as_str)
                ));
            }
            return Ok(format!(
                "PROBEX_DFP_Access({op}, {dp}, {ap}, __errorcontrol, {}, {})",
                args[0],
                args.get(1).map_or("0ULL", String::as_str)
            ));
        }
        if matches!(name, "BufferRead" | "BufferWrite" | "FlashWriteBuffer") {
            let (dp, ap, arch) = if self.uses_apid {
                ("DfpDP(__apid)", "DfpAP(__apid)", "DfpArch(__apid)")
            } else {
                ("__dp", "__ap", "5ULL")
            };
            let filler = if name == "FlashWriteBuffer" {
                ", dfp_filler"
            } else {
                ""
            };
            return Ok(format!(
                "PROBEX_DFP_{name}({dp}, {ap}, {arch}, {}{filler})",
                args.join(", ")
            ));
        }
        let api = match name {
            "DAP_SWJ_Sequence" => "PROBEX_DFP_SwjSequence",
            "DAP_JTAG_Sequence" => "PROBEX_DFP_JtagSequence",
            "DAP_Delay" => "PROBEX_DFP_DelayUs",
            "DAP_SWJ_Pins" => "PROBEX_DFP_Pins",
            "Message" | "message" => "PROBEX_DFP_Message",
            "Query" => "PROBEX_DFP_Query",
            "QueryValue" => "PROBEX_DFP_QueryValue",
            "BufferSet" => "PROBEX_DFP_BufferSet",
            "BufferGet" => "PROBEX_DFP_BufferGet",
            "BufferSize" => "PROBEX_DFP_BufferSize",
            "BufferStreamIn" => "PROBEX_DFP_BufferStreamIn",
            "BufferStreamOut" => "PROBEX_DFP_BufferStreamOut",
            "FilePathExists" => "PROBEX_DFP_FilePathExists",
            "RunApplication" => "PROBEX_DFP_RunApplication",
            "RunPythonScript" => "PROBEX_DFP_RunPythonScript",
            "FlashLoadAlgorithm" => "PROBEX_DFP_FlashLoadAlgorithm",
            _ => {
                return Ok(diagnostic(&format!(
                    "Unsupported CMSIS-Pack debug access function {name}"
                )))
            }
        };
        Ok(format!("{api}({})", args.join(", ")))
    }
}

pub(crate) fn parse_u64(text: &str) -> Result<u64, String> {
    let text = text.trim();
    text.strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .map_or_else(|| text.parse(), |hex| u64::from_str_radix(hex, 16))
        .map_err(|_| format!("Invalid DFP number: {text}"))
}

fn raw_targetsel(statements: &[&[String]]) -> Result<Option<u32>, String> {
    let literal = |statement: &[String]| match statement {
        [name, open, bits, comma, value, close]
            if name == "DAP_SWJ_Sequence" && open == "(" && comma == "," && close == ")" =>
        {
            Some((number(bits).ok()?, number(value).ok()?))
        }
        _ => None,
    };
    let [header, turnaround, data, idle, ..] = statements else {
        return Ok(None);
    };
    match (
        literal(header),
        literal(turnaround),
        literal(data),
        literal(idle),
    ) {
        (Some((8, 0x99)), Some((5, 0x1f)), Some((32, targetsel)), Some((3, parity))) => {
            if targetsel & 1 == 0 || parity != targetsel.count_ones() % 2 {
                return Err("Malformed raw SWD TARGETSEL sequence".into());
            }
            Ok(Some(targetsel))
        }
        _ => Ok(None),
    }
}

fn identifier(text: &str) -> bool {
    text.as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn arguments(tokens: &[String]) -> Result<(usize, Vec<&[String]>), String> {
    let mut args = Vec::new();
    let mut depth = 0;
    let mut from = 1;
    for (i, token) in tokens.iter().enumerate().skip(1) {
        match token.as_str() {
            "(" => depth += 1,
            ")" if depth > 0 => depth -= 1,
            ")" => {
                if from < i {
                    args.push(&tokens[from..i]);
                }
                return Ok((i + 1, args));
            }
            "," if depth == 0 => {
                args.push(&tokens[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    Err("Unclosed call in DFP script".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use probex_script::{lang::Host, Script};
    use roxmltree::Document;

    #[test]
    fn targetsel_does_not_drive_the_ack_phase() {
        let document = Document::parse(
            r#"
            <family><sequences><sequence name="DebugPortSetup"><block atomic="true">
                DAP_SWJ_Sequence(8, 0x99);
                DAP_SWJ_Sequence(5, 0x1f);
                DAP_SWJ_Sequence(32, 0x01002927);
                DAP_SWJ_Sequence(3, 0);
                ReadDP(0);
            </block></sequence></sequences></family>
        "#,
        )
        .unwrap();
        let converted = convert(&[document.root_element()], None).unwrap().unwrap();
        assert!(converted.contains("PROBEX_DFP_SwdTargetSelect(16787751ULL, 0ULL);"));
        assert!(!converted.contains("PROBEX_DFP_SwjSequence("));
        Script::parse(&converted).unwrap();
    }

    struct Target {
        connection: i64,
        writes: Vec<Vec<i64>>,
        messages: Vec<String>,
        clock: i64,
    }

    impl Host for Target {
        fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
            match name {
                "PROBEX_DFP_Connection" => Ok(self.connection),
                "PROBEX_DFP_Protocol" => Ok(args[0]),
                "PROBEX_DFP_Access" | "PROBEX_DFP_AccessEx" => {
                    self.writes.push(args.to_vec());
                    Ok(0)
                }
                "PROBEX_DFP_TimeUs" => {
                    self.clock += 1;
                    Ok(self.clock)
                }
                other => panic!("Unexpected {other}"),
            }
        }

        fn report(&mut self, message: &str, _: Option<u32>) -> Result<(), String> {
            self.messages.push(message.into());
            Ok(())
        }
    }

    #[test]
    fn processor_reset_respects_disabled_system_reset_and_switches_ap() {
        let doc = Document::parse(
            r#"<device>
          <debug Pname="peer" __ap="5"/>
          <sequences>
            <sequence name="ResetSystem" Pname="peer" disable="1"/>
            <sequence name="ResetProcessor" Pname="peer"><block>
              __var saved = __ap; __ap = 3; Write32(0x1000, 1); __ap = saved;
            </block></sequence>
            <sequence name="ResetCatchClear"><block>Write32(0x2000, 0);</block></sequence>
          </sequences></device>"#,
        )
        .unwrap();
        let source = convert(&[doc.root_element()], Some("peer"))
            .unwrap()
            .unwrap();
        assert!(!source.contains("0x05FA0004"));
        let script = Script::parse(&source).unwrap();
        let mut target = Target {
            connection: 1,
            writes: vec![],
            messages: vec![],
            clock: 0,
        };
        script
            .program
            .run("DfpResetProcessor", &mut target)
            .unwrap();
        assert_eq!(target.writes, [vec![9, 0, 3, 0, 0x1000, 1]]);
        target.writes.clear();
        assert_ne!(script.program.run("ResetTarget", &mut target).unwrap(), 0);
        assert!(target.writes.is_empty());
    }

    #[test]
    fn explicitly_disabled_default_never_runs_catch_or_fallback() {
        let doc = Document::parse(
            r#"<device>
        <debug defaultResetSequence="ResetHardware"/>
        <sequences>
          <sequence name="ResetHardware" disable="true"/>
          <sequence name="ResetProcessor" disable="1"/>
          <sequence name="ResetCatchSet"><block>Write32(0x1000,1);</block></sequence>
        </sequences></device>"#,
        )
        .unwrap();
        let source = convert(&[doc.root_element()], None).unwrap().unwrap();
        let script = Script::parse(&source).unwrap();
        assert!(!script.has("DfpResetProcessor"));
        let mut target = Target {
            connection: 1,
            writes: vec![],
            messages: vec![],
            clock: 0,
        };
        assert_ne!(script.program.run("ResetTarget", &mut target).unwrap(), 0);
        assert!(target.writes.is_empty());
    }

    #[test]
    fn mixed_port_scripts_use_the_resolved_address_and_architecture() {
        let doc = Document::parse(r#"<device>
          <accessportV1 __apid="4" index="7"/>
          <accessportV2 __apid="0" address="0x100003000"/>
          <debug __ap="1"/>
          <debug Pname="a" __apid="4"/>
          <debug Pname="b" __apid="0" __ap="3"/>
          <sequences><sequence name="DebugCoreStart"><block>WriteAP(4, 42);</block></sequence></sequences>
        </device>"#).unwrap();
        for (name, expected) in [
            ("a", vec![3, 0, 7, 5, 0, 4, 42]),
            ("b", vec![3, 0, 0x1_0000_3000, 6, 0, 4, 42]),
            ("c", vec![3, 0, 1, 0, 4, 42]),
        ] {
            let source = convert(&[doc.root_element()], Some(name)).unwrap().unwrap();
            let mut target = Target {
                connection: 1,
                writes: Vec::new(),
                messages: Vec::new(),
                clock: 0,
            };
            Script::parse(&source)
                .unwrap()
                .program
                .run("SetupTarget", &mut target)
                .unwrap();
            assert_eq!(target.writes, [expected], "{name}");
        }
    }

    #[test]
    fn resolves_core_overrides_and_runs_attach_with_64_bit_values_for_either_frontend() {
        let doc = Document::parse(
            r#"
        <devices><family>
            <debugvars>__var threshold = 0x8000000000000000;</debugvars>
            <sequences>
                <sequence name="WriteValue"><block>WriteAP(0, 99);</block></sequence>
                <sequence name="DebugDeviceUnlock">
                    <block>__var i = 0; __ap = 2; __errorcontrol = 1;</block>
                    <control while="i &lt; 2" timeout="0x05">
                        <block>i += 1; sequence("WriteValue");</block>
                    </control>
                    <control if="i == 2 &amp;&amp; threshold / 2 == (1 &lt;&lt; 62)">
                        <block>WriteAP(4, i == 2 ? __ap : ReadAP(0xFC)); Message(0, "%08X %s", i, "ready");</block>
                    </control>
                </sequence>
            </sequences>
            <device Dname="Chip"><sequences>
                <sequence Pname="core1" name="WriteValue">
                    <block>__ap = 3; WriteAP(0xFC, __connection);</block>
                </sequence>
                <sequence name="ResetCatchSet"><block>Message(0, "set");</block></sequence>
                <sequence name="BoardReset"><block>Message(0, "reset");</block></sequence>
                <sequence name="ResetCatchClear"><block>Message(0, "clear");</block></sequence>
            </sequences><debug defaultResetSequence="BoardReset"/></device>
        </family></devices>"#,
        )
        .unwrap();
        let device = doc
            .descendants()
            .find(|n| n.has_tag_name("device"))
            .unwrap();
        let levels = [device, device.parent().unwrap()];
        let source = convert(&levels, Some("core1")).unwrap().unwrap();
        let script = Script::parse(&source).unwrap();
        for connection in [1, 2] {
            let mut target = Target {
                connection,
                writes: Vec::new(),
                messages: Vec::new(),
                clock: 0,
            };
            assert_eq!(script.program.run("SetupTarget", &mut target).unwrap(), 0);
            assert_eq!(
                target.writes,
                [
                    vec![3, 0, 3, 1, 0xfc, connection],
                    vec![3, 0, 3, 1, 0xfc, connection],
                    vec![3, 0, 2, 1, 4, 2]
                ]
            );
            assert_eq!(target.messages, ["00000002 ready"]);
            if connection == 1 {
                assert_eq!(script.program.run("ResetTarget", &mut target).unwrap(), 0);
                assert_eq!(target.messages, ["00000002 ready", "set", "reset", "clear"]);
            }
        }
    }
}
