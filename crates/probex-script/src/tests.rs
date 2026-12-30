// SPDX-License-Identifier: BSD-3-Clause

use super::*;
#[test]
fn all_converted_sdk_scripts_parse() {
    for e in
        std::fs::read_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("board/scripts"))
            .unwrap()
    {
        let path = e.unwrap().path();
        if path.extension().is_some_and(|e| e == "hpscript") {
            Script::load(&path).unwrap();
        }
    }
}
#[test]
fn sdk_soc_procedures_match_independent_tcl_oracle() {
    struct Bus {
        address: i64,
        revision: i64,
        writes: Vec<(i64, i64)>,
    }
    impl Host for Bus {
        fn call(&mut self, name: &str, args: &[i64]) -> Result<i64, String> {
            match (name, args) {
                ("PROBEX_DMI_Read", [0x38]) => Ok(0),
                ("PROBEX_DMI_Read", [0x3c]) => Ok(self.revision),
                ("PROBEX_DMI_Write", [0x38, 0x40000 | 0x140000]) => Ok(0),
                ("PROBEX_DMI_Write", [0x39, address]) => {
                    self.address = *address;
                    Ok(0)
                }
                ("PROBEX_DMI_Write", [0x3c, value]) => {
                    self.writes.push((self.address, *value));
                    Ok(0)
                }
                _ => Err(format!("unexpected {name} {args:?}")),
            }
        }
    }
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../board/scripts/targets/oracle.json")).unwrap();
    for case in cases.as_array().unwrap() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("board/scripts/targets")
            .join(case["script"].as_str().unwrap());
        let script = Script::load(&path).unwrap();
        let mut bus = Bus {
            address: 0,
            revision: case["chip_rev"].as_i64().unwrap(),
            writes: vec![],
        };
        assert_eq!(
            script
                .program
                .run(case["function"].as_str().unwrap(), &mut bus)
                .unwrap(),
            0
        );
        let expected: Vec<(i64, i64)> = serde_json::from_value(case["writes"].clone()).unwrap();
        assert_eq!(bus.writes, expected, "{case}");
    }
}
#[test]
fn composed_soc_scripts_parse() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("board/scripts/targets");
    let mut count = 0;
    for e in std::fs::read_dir(root).unwrap() {
        let path = e.unwrap().path();
        if path.extension().is_some_and(|e| e == "hpscript") {
            Script::load(&path).unwrap();
            count += 1;
        }
    }
    assert_eq!(count, BUNDLED_TARGET_SCRIPTS.len());
}
#[test]
fn documented_api_declarations_match_and_compose_with_every_target() {
    let declarations = include_str!("../board/hpscript-api.hpscript");
    let api = Script::parse(declarations).unwrap();
    assert_eq!(api.program.signatures.len(), 39);
    assert!(!api.has("PROBEX_MEM_ReadU32"));
    for (name, source) in BUNDLED_TARGET_SCRIPTS {
        Script::parse(&format!("{declarations}\n{source}"))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}
#[test]
fn validates_unexecuted_calls_and_hook_signatures() {
    assert!(Script::parse("int SetupTarget(void) { if (0) unknown(); return 0; }").is_err());
    assert!(Script::parse("int BeforeGo(int n) { return n; }").is_err());
    assert!(Script::parse("int SetupTarget(void) { return 1; }").is_ok());
    for source in [
        "U32 *SetupTarget(void) {return 0;}",
        "U8 SetupTarget(void) {return 0;}",
        "void SetupTarget(void) {}",
        "int HandleBeforeMemAccessRead(U32 *addr,U32 size,U32 flags) {return 0;}",
        "int HandleAfterMemAccessWrite(U8 addr,U32 size,U32 flags) {return 0;}",
        "int PROBEX_MEM_ReadU32(U32 addr) {return 0;}",
    ] {
        assert!(Script::parse(source).is_err(), "{source}");
    }
}
