// SPDX-License-Identifier: BSD-3-Clause
//! Older generated packs carry the default APv2 in DfpConfigureLink, and
//! the APID in SetupTarget. Inspect only literal declarations, never attach.
use super::*;
use probex_script::{Expr, Stmt};

fn calls<'a>(
    script: &'a Script,
    name: &str,
) -> Result<impl Iterator<Item = (&'a str, &'a [Expr])>> {
    let f = script
        .program
        .functions
        .get(name)
        .ok_or("Missing generated DFP hook")?;
    let Stmt::Block(body) = &f.body else {
        return Err("Invalid generated DFP hook".into());
    };
    Ok(body.iter().filter_map(|s| match s {
        Stmt::Eval(Expr::Call(n, args)) => Some((n.as_str(), args.as_slice())),
        _ => None,
    }))
}

fn literals(args: &[Expr]) -> Result<Vec<i64>> {
    args.iter()
        .map(|arg| {
            let expr = match arg {
                Expr::Cast(probex_script::IntType::U64, n) => n.as_ref(),
                other => other,
            };
            match expr {
                Expr::N(n) => Ok(*n),
                _ => Err("Nonliteral DFP route".into()),
            }
        })
        .collect()
}

pub(super) fn resolve(
    d: &Device,
    script: &Script,
    route: &mut Option<crate::apv2::Route>,
) -> Result<i64> {
    if script.has("DfpTraceStart") || !script.has("DfpAP") {
        return Ok(0);
    }
    let mut ids = BTreeSet::new();
    for (name, args) in calls(script, "SetupTarget")? {
        if !name.starts_with("DFP_") {
            continue;
        }
        match literals(args)?.as_slice() {
            [0, ap, id, 0] if *ap == i64::from(d.ap) && u32::try_from(*id).is_ok() => {
                ids.insert(*id);
            }
            _ => return Err("Unexpected DFP trace context".into()),
        }
    }
    if ids.len() != 1 {
        return Err("Unresolved DFP trace APID".into());
    }
    if script.has("DfpConfigureLink") {
        let mut declared = None;
        for (name, args) in calls(script, "DfpConfigureLink")? {
            match (name, literals(args)?.as_slice()) {
                ("PROBEX_DFP_DefaultApV2", [base]) if declared.is_none() => {
                    declared = Some(*base as u64)
                }
                ("PROBEX_DFP_DefaultPort", [0]) => (),
                _ => return Err("Unsupported generated DFP link".into()),
            }
        }
        if let Some(base) = declared {
            if route.is_some_and(|r| r.base != base) {
                return Err("Conflicting DFP APv2 base".into());
            }
            if route.is_none() {
                let mut view = d.clone();
                view.apv2 = Some(crate::apv2::Mapping::Direct(crate::apv2::Route::direct(
                    0, base,
                )));
                *route = view.debug_route(d.ap)?;
            }
        }
    }
    Ok(*ids.first().unwrap())
}
