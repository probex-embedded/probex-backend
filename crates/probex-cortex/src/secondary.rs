// SPDX-License-Identifier: BSD-3-Clause
use super::{descriptions, normalized_part, parse_xml};
use crate::{dfp, Script};
use roxmltree::Document;
use std::path::Path;

/// An explicit, device-bound operation. Never installed as an attach script.
pub struct SecondaryStart {
    pub(crate) script: Script,
    pub(crate) controller: u8,
    pub(crate) memory_ap: Option<u8>,
    peer: u8,
}

struct Profile {
    vendor: &'static str,
    packs: &'static [&'static str],
    subfamily: Option<&'static str>,
    controller_ap: u8,
    memory_ap: Option<u8>,
    family: &'static str,
    controller: &'static str,
    processor: &'static str,
    peer: u8,
    use_reset: bool,
    source: &'static str,
}

const PROFILES: &[Profile] = &[
    Profile {
        vendor: "Infineon",
        packs: &["CAT1A_DFP", "PSoC6_DFP"],
        family: "PSOC 62",
        subfamily: Some("CY8C62xA"),
        controller: "Cortex-M0p",
        controller_ap: 1,
        memory_ap: Some(0),
        processor: "Cortex-M4",
        peer: 2,
        use_reset: false,
        source: include_str!("../../../assets/secondary-start/psoc6-02.hpscript"),
    },
    Profile {
        vendor: "Renesas",
        packs: &["RA_DFP"],
        subfamily: None,
        controller_ap: 0,
        memory_ap: None,
        family: "RA8P1 Series",
        controller: "CPU0",
        processor: "CPU1",
        peer: 2,
        use_reset: false,
        source: include_str!("../../../assets/secondary-start/ra8p1.hpscript"),
    },
    Profile {
        vendor: "NXP",
        packs: &["MCXN947_DFP"],
        subfamily: None,
        controller_ap: 0,
        memory_ap: None,
        family: "MCXN947",
        controller: "cm33_core0",
        processor: "cm33_core1",
        peer: 1,
        use_reset: true,
        source: include_str!("../../../assets/secondary-start/mcxn947.hpscript"),
    },
];

impl SecondaryStart {
    /// Load a trusted PDSC or pack for the exact part and secondary processor.
    pub fn load(path: &Path, device: &str, processor: &str) -> Result<Self, String> {
        for (_, _, xml) in descriptions(path)? {
            if let Some(plan) = Self::resolve(&parse_xml(&xml)?, device, processor)? {
                return Ok(plan);
            }
        }
        Err(format!("No secondary start for {device}/{processor}"))
    }

    /// AP for the dedicated controller attachment.
    pub fn controller_ap(&self) -> u8 {
        self.controller
    }

    /// Separate system memory AP, if required by the profile.
    pub fn memory_ap(&self) -> Option<u8> {
        self.memory_ap
    }

    pub fn peer_ap(&self) -> u8 {
        self.peer
    }

    fn resolve(doc: &Document<'_>, device: &str, processor: &str) -> Result<Option<Self>, String> {
        let field = |tag: &str| {
            doc.root_element()
                .children()
                .find(|n| n.has_tag_name(tag))
                .and_then(|n| n.text())
                .map(str::trim)
        };
        let Some(target) = doc.descendants().find(|n| {
            (n.has_tag_name("device") && n.attribute("Dname").map(normalized_part) == Some(device))
                || (n.has_tag_name("variant")
                    && n.attribute("Dvariant").map(normalized_part) == Some(device))
        }) else {
            return Ok(None);
        };
        let levels: Vec<_> = target
            .ancestors()
            .take_while(|n| !n.has_tag_name("devices"))
            .collect();
        let Some(profile) = PROFILES.iter().find(|p| {
            field("vendor") == Some(p.vendor)
                && field("name").is_some_and(|name| p.packs.contains(&name))
                && p.subfamily.is_none_or(|value| {
                    levels
                        .iter()
                        .any(|n| n.attribute("DsubFamily") == Some(value))
                })
                && p.processor == processor
                && levels.iter().any(|n| {
                    n.has_tag_name("family")
                        && n.attribute("Dfamily")
                            .is_some_and(|f| f.eq_ignore_ascii_case(p.family))
                })
        }) else {
            return Ok(None);
        };
        // The supplied profiles issue direct DP0 APv1 accesses. Reject a
        // changed topology rather than guessing an AP from a processor name.
        for (name, ap) in [
            (profile.controller, profile.controller_ap),
            (processor, profile.peer),
        ] {
            let nodes = || levels.iter().flat_map(|n| n.children());
            if !nodes().any(|n| n.has_tag_name("processor") && n.attribute("Pname") == Some(name)) {
                return Err(format!("Missing processor {name}"));
            }
            // A more specific SVD-only debug element inherits the family AP.
            let mut routes = nodes().filter(|n| {
                n.has_tag_name("debug")
                    && (n.attribute("Pname").is_none() || n.attribute("Pname") == Some(name))
            });
            let explicit = routes
                .clone()
                .any(|n| n.attribute("Pname") == Some(name) && n.has_attribute("__ap"));
            let changed = routes.any(|n| {
                n.has_attribute("__apid")
                    || n.attribute("__dp").is_some_and(|dp| dp != "0")
                    || n.attribute("__ap")
                        .is_some_and(|v| v.parse::<u8>().ok() != Some(ap))
            });
            let route = dfp::describe(&levels, Some(name));
            if !explicit || changed || route.apv2.is_some() || route.selector != Some(ap.into()) {
                return Err(format!("Unsupported start route for {name}"));
            }
        }
        let mut source = String::new();
        if profile.use_reset {
            source =
                dfp::convert(&levels, Some(processor))?.ok_or("Missing DFP reset sequences")?;
            if !Script::parse(&source)?.has("DfpResetProcessor") {
                return Err("No enabled ResetProcessor".into());
            }
        }
        source.push_str(include_str!(
            "../../../assets/secondary-start/vector.hpscript"
        ));
        source.push_str(profile.source);
        Ok(Some(Self {
            script: Script::parse(&source)?,
            controller: profile.controller_ap,
            memory_ap: profile.memory_ap,
            peer: profile.peer,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use probex_script::lang::Host;
    #[derive(Default)]
    struct Target {
        control: u32,
        vector: u32,
        wait: bool,
        timeout: bool,
        invalid: bool,
        wrong_device: bool,
        writes: Vec<(i64, i64)>,
    }
    impl Host for Target {
        fn call(&mut self, n: &str, a: &[i64]) -> Result<i64, String> {
            match n {
                "PROBEX_DFP_Protocol" => Ok(a[0]),
                "PROBEX_DFP_Connection" => Ok(1),
                "PROBEX_DFP_HookValue" => Ok(0x20001000),
                "PROBEX_DFP_DelayUs" => Ok(0),
                "PROBEX_MEM_WriteU32" => {
                    assert_eq!(a, &[0x40201200, 0x05fa0003]);
                    self.writes.push((a[0], a[1]));
                    if !self.timeout {
                        self.control = 0xfa050003;
                    }
                    Ok(0)
                }
                "PROBEX_MEM_ReadU32" => match a[0] {
                    0x16000000 => Ok(if self.wrong_device { 0 } else { 0xe4531200 }),
                    0x40200200 => Ok(self.vector.into()),
                    0x40201200 => Ok(self.control.into()),
                    0x40200004 => Ok(if self.wait { 0 } else { 16 }),
                    0x4000f044 | 0x40000804 => Ok(self.vector.into()),
                    0x40000800 => Ok(self.control.into()),
                    0x20001000 => Ok(0x20002000),
                    0x20001004 => Ok(if self.invalid {
                        0xffff_ffff
                    } else {
                        0x20001101
                    }),
                    _ => panic!("{a:?}"),
                },
                "PROBEX_DFP_Access" => {
                    assert_eq!(&a[1..4], &[0, 0, 0]);
                    match (a[0], a[4]) {
                        (6, 0x4000f060) => Ok(128),
                        (6, 0x4000f064) | (8, 0x40000800) => Ok(self.control.into()),
                        (4, 0x4000f054) => Ok(self.wait.into()),
                        (7, 0x4000f064) | (9, 0x40000800) => {
                            self.writes.push((a[4], a[5]));
                            if !self.timeout {
                                self.control = if a[0] == 7 { 128 } else { a[5] as u32 & 0xffff };
                            }
                            Ok(0)
                        }
                        _ => panic!("{a:?}"),
                    }
                }
                _ => panic!("{n}"),
            }
        }
        fn report(&mut self, _: &str, _: Option<u32>) -> Result<(), String> {
            Ok(())
        }
    }
    fn run(plan: &SecondaryStart, t: &mut Target) -> i64 {
        plan.script.program.run("StartSecondary", t).unwrap()
    }
    const RA: &str = r#"<package><vendor>Renesas</vendor><name>RA_DFP</name><devices>
        <family Dfamily="RA8P1 Series"><processor Pname="CPU0"/><processor Pname="CPU1"/>
        <debug Pname="CPU0" __dp="0" __ap="0"/><debug Pname="CPU1" __dp="0" __ap="2"/>
        <device Dname="dual"/></family></devices></package>"#;

    const PSOC: &str = r#"<package><vendor>Infineon</vendor><name>CAT1A_DFP</name><devices>
      <family Dfamily="PSOC 62"><processor Pname="Cortex-M0p"/><processor Pname="Cortex-M4"/>
        <debug Pname="Cortex-M0p" __ap="1"/><debug Pname="Cortex-M4" __ap="2"/>
        <subFamily DsubFamily="CY8C62xA"><debug Pname="Cortex-M4" svd="SVD/psoc6_02.svd"/>
        <device Dname="dual"/></subFamily></family></devices></package>"#;

    #[test]
    fn psoc6_inherits_ap_routes_and_only_releases_a_prepared_peer() {
        let load = |xml: &str| {
            SecondaryStart::resolve(&Document::parse(xml).unwrap(), "dual", "Cortex-M4")
        };
        let plan = load(PSOC).unwrap().unwrap();
        assert_eq!(
            (plan.controller_ap(), plan.memory_ap(), plan.peer_ap()),
            (1, Some(0), 2)
        );
        assert!(load(&PSOC.replace("CY8C62xA", "CY8C62x8"))
            .unwrap()
            .is_none());
        assert!(load(&PSOC.replace("svd=", r#"__ap="3" svd="#)).is_err());
        assert!(load(&PSOC.replace("CAT1A_DFP", "PSoC6_DFP"))
            .unwrap()
            .is_some());
        for mode in [0xfa050000, 0xfa050001, 0xfa050002, 0xfa050003, 0] {
            let mut t = Target {
                vector: 0x20001000,
                control: mode,
                ..Default::default()
            };
            let eligible = matches!(mode, 0xfa050000 | 0xfa050001);
            assert_eq!(run(&plan, &mut t) == 0, eligible);
            assert_ne!(run(&plan, &mut t), 0);
            assert_eq!(t.writes.len(), usize::from(eligible));
        }
        let mut t = Target {
            vector: 0x20001000,
            control: 0xfa050001,
            wrong_device: true,
            ..Default::default()
        };
        assert_ne!(run(&plan, &mut t), 0);
        t.wrong_device = false;
        t.wait = true;
        assert_ne!(run(&plan, &mut t), 0);
        assert!(t.writes.is_empty());
        t.wait = false;
        t.timeout = true;
        assert_ne!(run(&plan, &mut t), 0);
        assert_eq!(t.writes.len(), 1);
    }

    #[test]
    fn wrong_route_invalid_vector_and_old_probe_do_not_issue_start_writes() {
        use crate::programmer::{Arm, ArmLink};
        let plan = SecondaryStart::resolve(&Document::parse(RA).unwrap(), "dual", "CPU1")
            .unwrap()
            .unwrap();
        let mut wire = probex_core::MockCortexWire::default();
        {
            let mut arm = Arm::from_session(&mut wire, 1_000_000, ArmLink::Swd, 0, None);
            let start = |a: &mut Arm<'_>, v| a.start_secondary(&plan, v, &mut |_| {});
            assert!(start(&mut arm, 0x20001000).is_err());
            arm.attach(None, &mut None, &mut |_| {}).unwrap();
            assert!(start(&mut arm, 0).is_err());
            assert!(start(&mut arm, 0x20001004).is_err());
            arm.select_ap(2).unwrap();
            assert!(start(&mut arm, 0x20001000).is_err());
            arm.select_ap(0).unwrap();
            assert!(start(&mut arm, 0x20001000).is_err());
        }
        assert_eq!(
            wire.calls,
            [
                "arm_swd_probe",
                "arm_dap_power_up",
                "arm_dap_transfer",
                "arm_dap_transfer",
                "arm_dfp_capabilities",
                "release_transport"
            ]
        );
    }

    #[test]
    fn activation_is_explicit_bounded_and_not_replayed() {
        let plan = SecondaryStart::resolve(&Document::parse(RA).unwrap(), "dual", "CPU1")
            .unwrap()
            .unwrap();
        for hook in [
            "SetupTarget",
            "ResetTarget",
            "OnDisconnectTarget",
            "DfpDebugPortStart",
        ] {
            assert!(!plan.script.has(hook));
        }
        let mut t = Target::default();
        assert_ne!(run(&plan, &mut t), 0);
        t.vector = 0x20001000;
        t.wait = true;
        assert_ne!(run(&plan, &mut t), 0);
        assert!(t.writes.is_empty());
        t.wait = false;
        t.invalid = true;
        assert_ne!(run(&plan, &mut t), 0);
        assert!(t.writes.is_empty());
        t.invalid = false;
        assert_eq!(run(&plan, &mut t), 0);
        assert_ne!(run(&plan, &mut t), 0);
        assert_eq!(t.writes, [(0x4000f064, 0xa501)]);
        t.control = 0;
        t.timeout = true;
        assert_ne!(run(&plan, &mut t), 0);
        assert_eq!(t.writes.len(), 2);
    }
    #[test]
    fn reject_unknown_single_core_and_changed_topologies() {
        for xml in [
            RA.replace("CPU1", "other"),
            RA.replace("__ap=\"2\"", "__ap=\"1\""),
            RA.replace("__dp=\"0\"", "__dp=\"1\""),
        ] {
            assert!(
                SecondaryStart::resolve(&Document::parse(&xml).unwrap(), "dual", "CPU1").is_err()
            );
        }
        assert!(
            SecondaryStart::resolve(&Document::parse(RA).unwrap(), "dual", "CPU0")
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn reset_uses_pack_code_only_for_a_held_peer() {
        let mc = RA
            .replace("Renesas", "NXP")
            .replace("RA_DFP", "MCXN947_DFP")
            .replace("RA8P1 Series", "MCXN947")
            .replace("CPU0", "cm33_core0")
            .replace("CPU1", "cm33_core1")
            .replace("__ap=\"2\"", "__ap=\"1\"");
        assert!(
            SecondaryStart::resolve(&Document::parse(&mc).unwrap(), "dual", "cm33_core1").is_err()
        );
        let xml=mc.replace("</family>",r#"<sequences><sequence name="ResetProcessor" Pname="cm33_core1"><block>__ap=0; Write32(0x40000800,8);</block></sequence></sequences></family>"#);
        let plan = SecondaryStart::resolve(&Document::parse(&xml).unwrap(), "dual", "cm33_core1")
            .unwrap()
            .unwrap();
        let mut t = Target {
            control: 40,
            vector: 0x20001000,
            ..Default::default()
        };
        assert_eq!(run(&plan, &mut t), 0);
        assert_ne!(run(&plan, &mut t), 0);
        assert_eq!(t.writes, [(0x40000800, 8)]);
    }
}
