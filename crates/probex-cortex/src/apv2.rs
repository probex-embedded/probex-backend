// SPDX-License-Identifier: BSD-3-Clause
//! Resolve logical debug selectors independently of loader availability.
//! Only bundled descriptions may authorize identity reads and peer control.

use crate::programmer::CortexSecurityState;
#[cfg(feature = "catalog")]
use crate::{dfp::parse_u64, number};
#[cfg(feature = "catalog")]
use std::sync::OnceLock;

#[cfg(feature = "catalog")]
pub(crate) const BOARD_XML: &str = include_str!("../../../tools/rp2350-rom/ProbeX.Pico2.pdsc");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub base: u64,
    guard: Option<Guard>,
    debug_state: Option<CortexSecurityState>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Guard {
    dp: u32,
    checks: [[u32; 3]; 3],
}

impl Route {
    #[cfg(feature = "catalog")]
    pub(crate) fn direct(dp: u32, base: u64) -> Result<Self, String> {
        if dp != 0 || base & 0xfff != 0 || base >> 52 != 0 {
            return Err("Expected a direct 4 KiB-aligned APv2 on DP 0 (52-bit address)".into());
        }
        Ok(Self {
            base,
            guard: None,
            debug_state: None,
        })
    }

    /// Default for a validated debug route, independent of Flash bank ownership.
    pub fn debug_state(self) -> Option<CortexSecurityState> {
        self.debug_state
    }

    pub fn validate(self, swd: bool, secure: bool) -> Result<Self, String> {
        // A board guard compares a SWD DPIDR. A JTAG IDCODE cannot
        // satisfy that identity check. Direct pack routes have no guard.
        if (!swd && self.guard.is_some()) || !secure {
            return Err("Unsupported transport or security view for this APv2 route".into());
        }
        Ok(self)
    }

    pub fn verify_dp(self, dp: Option<u32>) -> Result<(), &'static str> {
        if self.guard.is_some_and(|guard| dp != Some(guard.dp)) {
            return Err("APv2 DPIDR mismatch");
        }
        Ok(())
    }

    pub fn verify<E>(
        self,
        dp: Option<u32>,
        mut read: impl FnMut(u32) -> Result<u32, E>,
        error: impl Fn(&str) -> E,
    ) -> Result<(), E> {
        self.verify_dp(dp).map_err(&error)?;
        if let Some(guard) = self.guard {
            for [address, mask, expected] in guard.checks {
                if read(address)? & mask != expected {
                    return Err(error("Unexpected APv2 device or core"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(feature = "catalog")]
struct Board {
    name: String,
    ports: Vec<(u8, Route)>,
    #[cfg(feature = "bundled-catalog")]
    loader: [u8; 2],
}

#[cfg(feature = "catalog")]
impl Board {
    fn parse(xml: &str) -> Result<Self, String> {
        let doc = roxmltree::Document::parse(xml).map_err(|e| e.to_string())?;
        let device = doc
            .descendants()
            .find(|n| n.has_tag_name("device"))
            .ok_or("Missing device")?;
        let attr = |key| {
            device
                .attribute(key)
                .ok_or_else(|| format!("Missing {key}"))
        };
        let dp = number(attr("probeDpidr")?)?;
        let signature = attr("probeSignature")?
            .split_whitespace()
            .map(number)
            .collect::<Result<Vec<_>, _>>()?
            .try_into()
            .map_err(|_| "Invalid signature")?;
        let cpu = number(attr("probeCpu")?)?;
        let core = number(attr("probeCoreId")?)?;
        let mut ports = Vec::new();
        for node in device
            .children()
            .filter(|n| n.has_tag_name("accessportV2") && n.has_attribute("probeAp"))
        {
            if node.has_attribute("parent") {
                return Err("Nested APv2".into());
            }
            let ap = u8::try_from(number(node.attribute("probeAp").unwrap())?)
                .map_err(|_| "Invalid selector")?;
            let id = number(node.attribute("probeId").ok_or("Missing core ID")?)?;
            let mut route = Route::direct(
                number(node.attribute("__dp").unwrap_or("0"))?,
                parse_u64(node.attribute("address").ok_or("Missing AP address")?)?,
            )?;
            if ports
                .iter()
                .any(|(key, r): &(u8, Route)| *key == ap || r.base == route.base)
            {
                return Err("Ambiguous APv2 route".into());
            }
            // A board-only selector cannot choose between different processors.
            let mut cores = device
                .ancestors()
                .flat_map(|n| n.children())
                .filter(|n| n.has_tag_name("processor"))
                .map(|n| n.attribute("Dcore"));
            if let Some(Some(core)) = cores.next() {
                if cores.all(|other| other == Some(core)) {
                    route.debug_state = CortexSecurityState::debug_default(core, true);
                }
            }
            route.guard = Some(Guard {
                dp,
                checks: [
                    signature,
                    [core, u32::MAX, id],
                    [0xe000_ed00, 0xff00_fff0, cpu],
                ],
            });
            ports.push((ap, route));
        }
        Ok(Self {
            name: attr("Dname")?.into(),
            #[cfg(feature = "bundled-catalog")]
            loader: attr("probeLoader")?
                .split_whitespace()
                .map(|n| n.parse::<u8>())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "Invalid loader selector")?
                .try_into()
                .map_err(|_| "Expected loader and peer")?,
            ports,
        })
    }

    fn select(&self, ap: u8) -> Result<Route, String> {
        self.ports
            .iter()
            .find(|(key, _)| *key == ap)
            .map(|(_, r)| *r)
            .ok_or_else(|| format!("No APv2 route for selector {ap}"))
    }
}

#[cfg(feature = "catalog")]
fn board() -> &'static Board {
    static BOARD: OnceLock<Board> = OnceLock::new();
    BOARD.get_or_init(|| Board::parse(BOARD_XML).expect("bundled debug descriptor"))
}

#[cfg(feature = "bundled-catalog")]
pub(crate) fn loader_bus() -> crate::flm::BusSession {
    let [ap, peer] = board().loader;
    let executor = board().select(ap).expect("loader route");
    let other = board().select(peer).expect("peer route");
    let guard = executor.guard.unwrap();
    let [signature, [core_id, _, id], _] = guard.checks;
    crate::flm::BusSession {
        dp: guard.dp,
        ap,
        peer,
        security_port: executor.base,
        peer_port: other.base,
        signature,
        core_id,
        ids: [id, other.guard.unwrap().checks[1][2]],
    }
}

/// Lookup for clients that only have a board selector. Never infer a board from DPIDR.
#[cfg(feature = "catalog")]
pub fn lookup(name: &str, ap: u8) -> Result<Option<Route>, String> {
    if board().name.eq_ignore_ascii_case(name.trim()) {
        return board().select(ap).map(Some);
    }
    #[cfg(feature = "bundled-catalog")]
    {
        let catalog = crate::Catalog::bundled_shared();
        if catalog
            .devices
            .iter()
            .any(|d| d.apv2.is_some() && d.name.eq_ignore_ascii_case(name))
        {
            return crate::profile::Profile::load_target(name, None, None, None, Some(ap), None)?
                .device()
                .debug_route(ap);
        }
    }
    Ok(None)
}

#[cfg(feature = "catalog")]
#[derive(Clone, Debug)]
pub enum Mapping {
    Board,
    Direct(Result<Route, String>),
}

#[cfg(feature = "catalog")]
impl crate::Device {
    pub fn debug_route(&self, ap: u8) -> Result<Option<Route>, String> {
        let mut route = match &self.apv2 {
            None => return Ok(None),
            Some(Mapping::Board) => board().select(ap)?,
            Some(Mapping::Direct(r)) if ap == self.ap => r.clone()?,
            Some(_) => return Err("AP does not match the selected DFP processor".into()),
        };
        route.debug_state = CortexSecurityState::debug_default(&self.core, true);
        Ok(Some(route))
    }
}

#[cfg(all(test, feature = "catalog"))]
mod tests {
    use super::*;

    fn route(xml: &str, processor: Option<&str>) -> Option<Result<Route, String>> {
        let doc = roxmltree::Document::parse(xml).unwrap();
        let route = crate::dfp::describe(&[doc.root_element()], processor).apv2;
        route.map(|mapping| match mapping {
            Mapping::Direct(r) => r,
            Mapping::Board => panic!("Untrusted guard"),
        })
    }

    #[test]
    fn selected_processor_not_apid_or_table_position() {
        let xml = r#"<family>
        <accessportV2 __apid="99" address="0x100003000"/>
        <accessportV1 __apid="4" index="7"/>
        <debug __apid="4"/>
        <debug Pname="other" __apid="99" __ap="3" />
        </family>"#;
        assert!(route(xml, None).is_none());
        let selected = route(xml, Some("other")).unwrap().unwrap();
        assert_eq!(selected.base, 0x1_0000_3000);
        selected
            .verify(None, |_| panic!("unexpected board read"), str::to_owned)
            .unwrap();
        assert!(selected.validate(false, true).is_ok());
        assert!(selected.validate(true, false).is_err());
        assert!(route("<device><debug __ap='3'/></device>", None).is_none());
        assert!(route(
            "<device><debug __ap='0'/><accessportV2 __apid='0' address='0x4000'/></device>",
            None
        )
        .is_none());
    }

    #[test]
    fn invalid_routes_do_not_downgrade_to_apsel() {
        for attr in [
            "address='0x1234'",
            "address='0x10000000000000'",
            "address='x'",
            "address='0' __dp='2'",
            "parent='1' address='0'",
            "address='0'/><accessportV2 __apid='5' address='0x2000'",
        ] {
            let xml =
                format!("<device><debug __apid='5'/><accessportV2 __apid='5' {attr}/></device>");
            assert!(route(&xml, None).unwrap().is_err(), "{attr}");
        }
        assert_eq!(Route::direct(0, 0).unwrap().base, 0);
        assert!(Route::direct(0, 0xf_ffff_ffff_f000).is_ok());
    }

    #[test]
    fn guarded_routes_verify_before_mutation() {
        let r = lookup("pico2-rp2350", 1).unwrap().unwrap();
        assert!(r.verify(Some(1), |_| panic!(), str::to_owned).is_err());
        for fail in 0..3 {
            let mut reads = 0;
            let result = r.verify(
                Some(0x4c01_3477),
                |_| {
                    let i = reads;
                    reads += 1;
                    Ok(if i == fail {
                        0
                    } else {
                        [0x30004927, 1, 0x411fd210][i]
                    })
                },
                str::to_owned,
            );
            assert!(result.is_err());
            assert_eq!(reads, fail + 1);
        }
        let mut count = 0;
        assert_eq!(
            r.verify(
                Some(0x4c01_3477),
                |_| {
                    count += 1;
                    Err("IO".to_owned())
                },
                str::to_owned
            ),
            Err("IO".into())
        );
        assert_eq!(count, 1);
    }
}
