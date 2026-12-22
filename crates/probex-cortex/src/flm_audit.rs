// SPDX-License-Identifier: BSD-3-Clause
//! Offline input for scripts/audit_flm.py. Never export code in the report.
use crate::{
    catalog::Catalog,
    flm::Loader,
    programmer::{debug_fingerprint, default_stack, DebugTarget, Layout},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, io::Write};

#[test]
#[ignore = "offline catalog export for scripts/audit_flm.py"]
fn export_flm_catalog() {
    let dir = std::path::PathBuf::from(std::env::var_os("PROBEX_FLM_EXPORT").unwrap());
    let mut out = std::io::BufWriter::new(fs::File::create(dir.join("banks.jsonl")).unwrap());
    let mut saved = BTreeSet::new();
    let mut image = |l: &Loader, layout: Option<Layout>| {
        let hash = format!("{:x}", Sha256::digest(&l.code));
        if saved.insert(hash.clone()) {
            fs::write(dir.join(&hash), &l.code).unwrap();
        }
        json!({"sha":hash,"fingerprint":debug_fingerprint(l),"page":l.page,
          "entries":{"init":l.init,"uninit":l.uninit,"erase":l.erase_sector,"program":l.program_page,"check":l.check_range},
          "static":l.static_offset,"layout":layout,"regions":l.regions,"flash":l.flash,
          "external":l.external_flash,"fixed":l.fixed.is_some(),"pinned":l.pinned.is_some(),
          "header":l.pinned.map(|p|p.header),"erased":l.erased,"alignment":l.code_align})
    };
    let catalog = Catalog::bundled_shared();
    for (index, d) in catalog.devices.iter().enumerate() {
        for (bank, b) in d.banks.iter().enumerate() {
            let Ok(l) = catalog.loader(b) else { continue };
            let layout = b
                .ram
                .and_then(|ram| Layout::new(&l, ram, default_stack(&l, Some(ram))).ok());
            let normal = image(&l, layout);
            let debug = DebugTarget::resolve(&catalog, d, b).map(|target| {
                let mut data = image(target.loader(), Some(target.layout().unwrap()));
                data["part"] = json!(target.part());
                data
            });
            let row = json!({"index":index,"bank":bank,"vendor":d.vendor,"device":d.name,"core":d.core,
                "ap":d.ap,"processor":d.processor,"script":d.script.is_some(),"setup":b.setup.is_some(),
                "board":b.board_profile.is_some(),"ownership":b.ownership.label(),
                "name":b.name,"base":b.start,"physical":d.physical_start(b.start),"size":b.size,"ram":b.ram,
                "download":normal,"debug":debug});
            writeln!(out, "{row}").unwrap();
        }
    }
    out.flush().unwrap();
}
