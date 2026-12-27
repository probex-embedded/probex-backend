// SPDX-License-Identifier: BSD-3-Clause
//! Journal and whole-sector planning shared by RSP, Desktop and WebAssembly.
//! Only NVMC emits raw writes. FLM sectors are bound to a catalog loader at execution.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) use crate::debug_mcu as mcu;
#[cfg(test)]
pub use mcu::FLASH_BASE as STM_BASE;
// Generic profiles are resolved from the bundled bank again at execution.
#[derive(Serialize, Deserialize, Clone)]
pub struct Generic {
    #[serde(default)]
    pub secure: bool,
    #[serde(default)]
    pub ram: Vec<[u32; 2]>,
    #[serde(default)]
    pub scratch: Option<u32>,
    pub part: u32,
    pub device: String,
    pub core: String,
    pub ap: u8,
    pub erased: u8,
    pub base: u32,
    pub size: u32,
    pub regions: Vec<(u32, u32)>,
}
impl Generic {
    pub fn valid(&self) -> bool {
        self.part >> 30 == 1
            && matches!(self.erased, 0 | 255)
            && self.size > 0
            && self.base.checked_add(self.size).is_some()
            && self.regions.first().is_some_and(|r| {
                r.0 == 0 && r.1 != 0 && r.1 < self.size && self.size.is_multiple_of(r.1)
            })
            && self.regions.iter().enumerate().all(|(i, &(off, n))| {
                let end = self.regions.get(i + 1).map_or(self.size, |r| r.0);
                off < end
                    && end <= self.size
                    && (2..=0x100000).contains(&n)
                    && n.is_multiple_of(2)
                    && self.base.is_multiple_of(2)
                    && (end - off).is_multiple_of(n)
            })
    }
    pub fn pages(&self) -> u32 {
        self.size / self.regions[0].1
    }
    pub fn start(&self) -> u32 {
        // Preserve the vector/configuration area on zero-based devices.
        if self.base == 0 {
            self.regions[0].1.max(2048)
        } else {
            self.base
        }
    }
}
pub fn generic(part: u32) -> Option<Generic> {
    if part >> 30 != 1 {
        return None;
    }
    crate::cortex_patch::generic(part).filter(|p| p.part == part && p.valid())
}

fn controller(part: u32) -> Option<&'static mcu::Controller> {
    Some(mcu::policy(part.try_into().ok()?)?.controller)
}
pub fn flash_base(part: u32) -> u32 {
    if let Some(p) = generic(part) {
        return p.base;
    }
    controller(part).map_or(0, mcu::Controller::flash_base)
}
pub fn code_start(part: u32) -> u32 {
    if let Some(p) = generic(part) {
        return p.start();
    }
    controller(part).map_or(0, |c| c.flash_base() + c.reserved_prefix())
}

pub fn flm_probe([code, density]: [u32; 2]) -> Option<[u32; 2]> {
    let id = mcu::identify(code, density)?;
    flm_sector(id.into())?;
    Some([id.into(), mcu::policy(id)?.uid_base()])
}
#[derive(Deserialize)]
pub struct ProbeInput {
    pub part: u32,
    pub pages: u32,
    pub values: Vec<u32>,
    pub device: Option<String>,
    pub regions: Option<Vec<(u32, u32)>>,
    #[serde(rename = "codeStart")]
    pub code_start: Option<u32>,
}
impl ProbeInput {
    pub fn step(&self) -> Option<ProbeStep> {
        // Check cached descriptors before the frontend uses them to read a sector.
        match (&self.device, &self.regions) {
            (Some(_), Some(regions)) => {
                if let Some(p) = generic(self.part) {
                    if p.regions != *regions || self.code_start != Some(p.start()) {
                        return None;
                    }
                    return probe_step(self.part, self.pages, self.device.as_deref(), &self.values);
                }
                let algorithm = mcu::policy(u16::try_from(self.part).ok()?)?.algorithm;
                let size = self.pages.checked_mul(algorithm.regions[0].1)?;
                if self.code_start.unwrap_or(mcu::FLASH_BASE) != code_start(self.part)
                    || regions != algorithm.regions_for(size)
                {
                    return None;
                }
            }
            (None, None) => {}
            _ => return None,
        }
        probe_step(self.part, self.pages, self.device.as_deref(), &self.values)
    }
}

#[derive(Serialize)]
pub struct ProbeStep {
    pub reads: Vec<u32>,
    pub identity: Option<[u32; 5]>,
}

pub use mcu::nvmc_profile;
pub const MAX_PROBE_WORDS: usize = 11 + 7;

// Authorise each batch from the previous observations. Never touch vendor
// registers before confirming the core and halt, or UID before capacity.
pub(crate) fn expected_halt(secure: bool) -> u32 {
    // Secure debug requires DHCSR.S_SDE as well as S_HALT and S_REGRDY.
    if secure {
        0x130001
    } else {
        0x30001
    }
}

pub fn probe_step(
    part: u32,
    pages: u32,
    device: Option<&str>,
    values: &[u32],
) -> Option<ProbeStep> {
    let n = values.len();
    if n > MAX_PROBE_WORDS {
        return None;
    }
    let halted = expected_halt(generic(part).is_some_and(|g| g.secure));
    if n >= 2 && values[1] & 0x027f0005 != halted {
        return None;
    }
    if let Some(p) = generic(part) {
        if device != Some(p.device.as_str()) || pages != p.pages() {
            return None;
        }
        let reads = match n {
            0 => vec![0xe000ed00],
            1 if generic_core(&p, values[0]) => vec![0xe000edf0],
            // No vendor-specific register reads. Sample the halt state again after SCB reads.
            2 => vec![
                0xe000ed14, 0xe000ed04, 0xe000ed0c, 0xe000ed10, 0xe000edfc, 0xe000ed0c, 0xe000ed00,
                0xe000edf0, 0xe000ed14,
            ],
            11 => {
                return Some(ProbeStep {
                    reads: vec![],
                    identity: Some(identity_for(part, values.try_into().ok()?).ok()?),
                })
            }
            _ => return None,
        };
        return Some(ProbeStep {
            reads,
            identity: None,
        });
    }
    let (addresses, uid_index) = if nvmc_profile(part, pages) {
        if device.is_some()
            || n >= 1 && require_m4(values[0]).is_err()
            || n >= 9 && (values[6] != part || values[7] != PAGE || values[8] != pages)
        {
            return None;
        }
        (CHECKS, 9)
    } else {
        let id = u16::try_from(part).ok()?;
        let policy = mcu::policy(id)?;
        let kib = pages.checked_mul(policy.algorithm.regions[0].1)? / 1024;
        let ram = policy.variant_ram(device?, kib)?;
        if n >= 1 && !policy.algorithm.core.matches(values[0]) {
            return None;
        }
        // Chips with the same CPUID may expose density at unrelated addresses.
        if n == 7 {
            return (policy.matches_code(values[6]) && policy.ready_for_density(values)).then(
                || ProbeStep {
                    reads: vec![policy.signature()[1]],
                    identity: None,
                },
            );
        }
        if policy.algorithm.core == mcu::Core::M33 {
            if n == 2 {
                return Some(ProbeStep {
                    reads: policy.probe_addresses()[2..4].to_vec(),
                    identity: None,
                });
            }
            if n >= 4 && (values[3] != 0x200 || values[2] & 0xb0000 != 0) {
                return None;
            }
            if n == 4 {
                return Some(ProbeStep {
                    reads: policy.probe_addresses()[4..7].to_vec(),
                    identity: None,
                });
            }
        } else if n == 2 {
            return Some(ProbeStep {
                reads: policy.probe_addresses()[2..7].to_vec(),
                identity: None,
            });
        }
        if n >= 8
            && (flm_probe([values[6], values[7]])?[0] != part
                || policy.capacity(values[7]) != kib
                || ram != 0 && values[7] >> 16 != ram
                || !policy.valid_probe(values))
        {
            return None;
        }
        // Additional evidence is ephemeral. Only the canonical mode for
        // this identity may reach a client, including a no-op restore.
        if let mcu::Controller::Sector(s) = policy.controller {
            if s.variant.managed() && n >= 11 {
                let identity = identity(values[..11].try_into().ok()?).ok()?;
                let reads = s
                    .variant
                    .bank_probe(kib.checked_mul(1024)?, &values[11..])?;
                return Some(ProbeStep {
                    identity: reads.is_empty().then_some(identity),
                    reads: reads.to_vec(),
                });
            }
        }
        (policy.probe_addresses(), 8)
    };
    let end = match n {
        0 => 1,
        1 => 2,
        2 => uid_index,
        n if n == uid_index => addresses.len(),
        11 => {
            return Some(ProbeStep {
                reads: vec![],
                identity: Some(identity(values.try_into().ok()?).ok()?),
            })
        }
        _ => return None,
    };
    Some(ProbeStep {
        reads: addresses[n..end].to_vec(),
        identity: None,
    })
}
pub fn flm_sector(id: u32) -> Option<u32> {
    Some(mcu::policy(u16::try_from(id).ok()?)?.algorithm.regions[0].1)
}
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
pub fn sector(id: u32) -> u32 {
    if let Some(p) = generic(id) {
        return p.regions[0].1;
    }
    flm_sector(id).unwrap_or(PAGE)
}
// Profile.pages counts units of the first region for wire compatibility.
// Actual journal entries always cover a complete physical erase sector.
pub fn sector_base(id: u32, address: u32) -> u32 {
    if let Some(p) = generic(id) {
        let offset = address.saturating_sub(p.base);
        let i = p.regions.partition_point(|r| r.0 <= offset);
        let (start, unit) = p.regions[i - 1];
        return p.base + start + (offset - start) / unit * unit;
    }
    let unit = sector_at(id, address);
    address / unit * unit
}
pub fn sector_at(id: u32, address: u32) -> u32 {
    if let Some(p) = generic(id) {
        let i = p
            .regions
            .partition_point(|r| r.0 <= address.saturating_sub(p.base));
        return p.regions[i - 1].1;
    }
    let Some(policy) = u16::try_from(id).ok().and_then(mcu::policy) else {
        return PAGE;
    };
    let offset = address.saturating_sub(policy.controller.flash_base());
    let idx = policy
        .algorithm
        .regions
        .partition_point(|&(start, _)| start <= offset);
    policy.algorithm.regions[idx - 1].1
}
pub fn bounds(id: [u32; 5]) -> (u32, u32) {
    if let Some(p) = generic(id[0]) {
        return (p.start(), p.base + p.size);
    }
    if controller(id[0]).is_some() {
        (code_start(id[0]), flash_base(id[0]) + id[1] * 1024)
    } else {
        (0, id[2] * PAGE)
    }
}
pub const PAGE: u32 = 4096;
pub const CONFIG: u32 = 0x4001e504;
pub const READY: u32 = 0x4001e400;
const CHECKS: [u32; 11] = [
    0xe000ed00, 0xe000edf0, 0xe000ed14, 0x4001e540, READY, CONFIG, 0x10000100, 0x10000010,
    0x10000014, 0x10000060, 0x10000064,
];
pub type Pages = BTreeMap<u32, Vec<u8>>;
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub identity: [u32; 5],
    pub addresses: Vec<u32>,
    pub original: Pages,
}
#[derive(Serialize)]
pub struct Plan {
    pub flm: Vec<u32>,
    pub patched: Pages,
    pub actions: BTreeMap<u32, Vec<(u32, u32)>>,
}
pub fn require_m4(cpuid: u32) -> Result<(), String> {
    if cpuid & 0xff0f_fff0 != 0x410f_c240 {
        return Err("nRF52 Flash requires a Cortex-M4".into());
    }
    Ok(())
}
fn generic_core(p: &Generic, cpuid: u32) -> bool {
    use mcu::Core::*;
    [M0, M0Plus, M3, M4, M7, M23, M33, M35P, M52, M55, M85]
        .iter()
        .any(|c| c.name() == p.core && c.matches(cpuid))
}
pub fn identity_for(part: u32, c: [u32; 11]) -> Result<[u32; 5], String> {
    if part >> 30 != 1 {
        return identity(c);
    }
    let p = generic(part).ok_or("Missing bundled Flashloader layout")?;
    if !generic_core(&p, c[0])
        || c[0] != c[8]
        || c[4] != c[7]
        || c[2] != c[10]
        || c[2] & 0xb0000 != 0
        || c[3] & 0x1ff != 0
        || [c[1], c[9]]
            .iter()
            .any(|v| v & 0x027f0005 != expected_halt(p.secure))
    {
        return Err(
            "Flashloader requires a matching halted core in thread mode with caches off".into(),
        );
    }
    Ok([part, p.size, c[0], c[2], c[4]])
}

pub fn identity(checks: [u32; 11]) -> Result<[u32; 5], String> {
    let [cpuid, dhcsr, ccr, icache, ready, config, part, size, count, lo, hi] = checks;
    if !nvmc_profile(part, count) {
        let [_, _, _, _, _, _, code, kib, a, b, c] = checks;
        let id = u32::from(mcu::identify(code, kib).ok_or("Unverified MCU revision or density")?);
        let policy = mcu::policy(id as u16).ok_or("Missing debug policy")?;
        let kib = policy.capacity(kib);
        if !policy.accepts(kib)
            || !policy.accepts_uid(c)
            || !policy.valid_probe(&checks)
            || dhcsr & 0x027f0005 != 0x30001
            || [a, b, c] == [0; 3]
            || [a, b, c] == [u32::MAX; 3]
        {
            return Err("Require halted core with idle locked Flash and valid UID".into());
        }
        return Ok([id, kib, a, b, c]);
    }
    require_m4(cpuid)?;
    if dhcsr & 0x027f0005 != 0x30001
        || ccr & 0xb0000 != 0
        || icache & 1 != 0
        || ready != 1
        || config != 0
    {
        return Err("Require halted nRF52 with caches disabled and idle NVMC".into());
    }
    if size != PAGE || [lo, hi] == [0; 2] || [lo, hi] == [u32::MAX; 2] {
        return Err("Unsupported nRF52 identity or page geometry".into());
    }
    Ok([part, size, count, lo, hi])
}
impl Journal {
    pub fn plan(&self, checks: [u32; 11], live: &Pages, restore: bool) -> Result<Plan, String> {
        if identity_for(self.identity[0], checks)? != self.identity
            || self.addresses.is_empty()
            || live.len() != self.original.len()
        {
            return Err("Wrong device or incomplete Flash backup".into());
        }
        let (start, limit) = bounds(self.identity);
        let erased =
            generic(self.identity[0]).map_or(0xffff, |g| u16::from_le_bytes([g.erased; 2]));
        let mut patched = Pages::new();
        let mut end = 0;
        for &addr in &self.addresses {
            let page = sector_at(self.identity[0], addr);
            let base = sector_base(self.identity[0], addr);
            let off = addr.checked_sub(base).ok_or("Address below Flash")? as usize;
            let bytes = self.original.get(&base).ok_or("Missing original page")?;
            if addr < start
                || addr >= limit
                || addr & 1 != 0
                || addr < end
                || bytes.len() != page as usize
            {
                return Err("Invalid or overlapping Thumb breakpoint".into());
            }
            let h = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
            end = addr
                .checked_add(if h >= 0xe800 { 4 } else { 2 })
                .ok_or("Thumb address overflow")?;
            if h & 0xff00 == 0xbe00 || h == erased || end > base + page {
                return Err("Existing BKPT, erased or page-straddling instruction".into());
            }
            patched.entry(base).or_insert_with(|| bytes.clone())[off..off + 2]
                .copy_from_slice(&0xbe00u16.to_le_bytes());
        }
        if patched.len() != self.original.len() {
            return Err("Unreferenced Flash page".into());
        }
        let mut actions = BTreeMap::new();
        let mut flm = Vec::new();
        for (&base, after) in &patched {
            let before = &self.original[&base];
            let current = live.get(&base).ok_or("Missing live page")?;
            if restore && current == before {
                continue;
            }
            if current != if restore { after } else { before } {
                return Err(format!(
                    "Flash changed at {base:#x}. Retain backup for manual inspection"
                ));
            }
            let image = if restore { before } else { after };
            if generic(self.identity[0]).is_some() || controller(self.identity[0]).is_some() {
                // FLM consumes complete sector images, never an MMIO write list.
                flm.push(base);
                continue;
            }
            let mut ops = vec![(CONFIG, 2), (0x4001e508, base), (CONFIG, 0), (CONFIG, 1)];
            for (i, word) in image.chunks(4).enumerate() {
                let value =
                    u32::from_le_bytes(word.try_into().map_err(|_| "Incomplete Flash word")?);
                if value != u32::MAX {
                    ops.push((base + 4 * i as u32, value))
                }
            }
            ops.push((CONFIG, 0));
            actions.insert(base, ops);
        }
        Ok(Plan {
            patched,
            actions,
            flm,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manifest_can_extend_a_reviewed_family_without_rust_changes() {
        let mut data: serde_json::Value = serde_json::from_str(mcu::MANIFEST).unwrap();
        let select = |registry: &mcu::Registry| {
            registry.select(mcu::Source::Gd32E23, "GigaDevice", "TEST239xx", 16)
        };
        assert_eq!(select(&mcu::Registry::parse(mcu::MANIFEST).unwrap()), None);
        let device = data["devices"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|d| d["part"] == "0x3410")
            .unwrap();
        device["variants"][0]["prefixes"]
            .as_array_mut()
            .unwrap()
            .push("TEST239".into());
        let registry = mcu::Registry::parse(&data.to_string()).unwrap();
        assert_eq!(select(&registry), Some((0x3410, Some(4))));
        assert!(registry
            .select(mcu::Source::Gd32Main, "GigaDevice", "TEST239xx", 16)
            .is_none());
        assert!(registry
            .select(mcu::Source::Gd32E23, "GigaDevice", "TEST239xx", 128)
            .is_none());
        assert_eq!(registry.identify(0x19090410, 0x40010), Some(0x3410));
    }
    #[test]
    fn ambiguous_live_signature_is_never_resolved_by_declaration_order() {
        let mut data: serde_json::Value = serde_json::from_str(mcu::MANIFEST).unwrap();
        let mut other = data["devices"][0].clone();
        other["part"] = "0x7777".into();
        other["variants"] = serde_json::json!([{"prefixes":["TEST"],"kib":[[16,0]]}]);
        assert_eq!(mcu::identify(0x444, 16), Some(0x444));
        data["devices"].as_array_mut().unwrap().push(other);
        assert_eq!(
            mcu::Registry::parse(&data.to_string())
                .unwrap()
                .identify(0x444, 16),
            None
        );
    }
    #[test]
    fn uniform_sectors_can_span_controller_banks_and_reuse_code() {
        let mut data: serde_json::Value = serde_json::from_str(mcu::MANIFEST).unwrap();
        let algorithms = data["algorithms"].as_array_mut().unwrap();
        let mut uniform = algorithms
            .iter()
            .find(|a| a["name"] == "gd-high")
            .unwrap()
            .clone();
        uniform["regions"] = serde_json::json!([[0, 2048]]);
        uniform["name"] = "uniform".into();
        algorithms.push(uniform);
        let device = data["devices"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|d| d["part"] == "0x1430")
            .unwrap();
        device["algorithm"] = "uniform".into();
        let registry = mcu::Registry::parse(&data.to_string()).unwrap();
        assert_eq!(
            registry.select(mcu::Source::Gd32Main, "GigaDevice", "GD32F103ZG", 1024),
            Some((0x1430, Some(96)))
        );
        let controller = data["controllers"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c["name"] == "gd-banked")
            .unwrap();
        controller["secondBank"] = serde_json::json!(524289);
        assert!(mcu::Registry::parse(&data.to_string()).is_err());
    }
    #[test]
    fn bank_translation_is_bijective_and_bounded() {
        use mcu::SectorVariant::{F4Dual, F7Selectable};
        for (variant, bytes, options, count) in [
            (F4Dual, 0x80000, 0, 1),
            (F4Dual, 0x100000, 0, 1),
            (F4Dual, 0x200000, 0, 2),
            (F7Selectable, 0x200000, 1 << 29, 1),
        ] {
            let map = variant.mapping(bytes, options, 0).unwrap();
            let size = bytes / count;
            for bank in 0..count {
                for local in [0, 1, size / 2, size - 2, size - 1] {
                    let offset = bank * size + local;
                    assert_eq!(map.physical(offset), Some((bank, local)));
                    assert_eq!(map.logical(bank, local), Some(offset));
                }
                assert_eq!(map.logical(bank, size), None);
            }
            assert_eq!(map.physical(bytes), None);
            assert_eq!(map.logical(count, 0), None);
            assert!(variant.mapping(bytes, options, 256).is_none());
            assert!(variant.mapping(bytes, 1 << 30, 0).is_none());
        }
    }
    #[test]
    fn protection_covers_every_group_and_partial_tail() {
        let mcu::Controller::Page(controller) = mcu::policy(0x444).unwrap().controller else {
            panic!()
        };
        assert_eq!(controller.protection_mask(5 * 1024), 3);
        assert_eq!(mcu::PageRules::range_mask(0, 8192), 3);
        assert_eq!(mcu::PageRules::range_mask(30 * 4096, 16384), 0xc0000000);
        assert_eq!(mcu::PageRules::range_mask(512 * 1024, 4096), 0x80000000);
    }
    #[test]
    fn probe_binds_cached_regions_and_specific_variant_before_uid() {
        let mut request = ProbeInput {
            code_start: None,
            part: 0x1410,
            pages: 64,
            device: Some("GD32F103C8".into()),
            regions: Some(vec![(0, 1024)]),
            values: vec![0x410fc230, 0x30001, 0, 0, 128, 0, 0x13030410, 0x140040],
        };
        assert!(request.step().is_some());
        request.device = Some("GD32F101C8".into());
        assert!(request.step().is_none());
        request.values[7] = 0xa0040;
        assert!(request.step().is_some());
        request.values.clear();
        request.regions = Some(vec![(0, 1024), (32768, 2048)]);
        assert!(request.step().is_none());
        request.regions = None;
        request.device = None;
        assert!(request.step().is_none());
    }
    #[test]
    fn reject_invalid_capability_manifests() {
        use serde_json::json;
        let baseline: serde_json::Value = serde_json::from_str(mcu::MANIFEST).unwrap();
        for (path, value) in [
            ("/version", json!(2)),
            ("/devices/1/part", baseline["devices"][0]["part"].clone()),
            ("/devices/0/variants/0/prefixes", json!(["TEST", "TEST123"])),
            ("/devices/0/algorithm", json!("unknown")),
            ("/algorithms/0/controller", json!("unknown")),
            ("/algorithms/0/workspace", json!([256, 128, 512])),
            ("/algorithms/0/regions", json!([[0, 1024], [1536, 2048]])),
            ("/devices/0/identity", json!("unknown")),
            ("/identities/0/uidAddress", json!("0x40022010")),
            ("/controllers/0/driver", json!("unknown")),
            ("/controllers/1/clockRequired", json!(0)),
            ("/controllers/0/checkWindowWatchdog", json!(false)),
            ("/controllers/1/optionsRequired", json!(0)),
            ("/algorithms/2/controller", json!("gd-main")),
            ("/algorithms/0/controller", json!("gd-word")),
            ("/algorithms/0/controller", json!("f7")),
            ("/controllers/1/recovery", json!("wordProgram")),
            ("/controllers/0/optionsForbidden", json!(0)),
            ("/nvmc/0/part", json!(1)),
        ] {
            let mut data = baseline.clone();
            *data.pointer_mut(path).unwrap() = value;
            assert!(mcu::Registry::parse(&data.to_string()).is_err(), "{path}");
        }
        let mut changed = baseline.clone();
        let devices = changed["devices"].as_array_mut().unwrap();
        let row = devices
            .iter_mut()
            .find(|row| row["part"] == "0x8e06")
            .unwrap();
        row["variants"][0]["prefixes"][0] = json!("AT32F421PF8P7");
        assert!(mcu::Registry::parse(&changed.to_string()).is_err());

        for (section, name, key, value) in [
            ("controllers", "slib-page", "checkSlib", json!(false)),
            ("controllers", "slib-lpm", "preserveLpm", json!(false)),
            ("algorithms", "at421-1", "regions", json!([[0, 2048]])),
            ("algorithms", "kl46", "workspace", json!([4096, 4096, 1024])),
            ("algorithms", "kl25", "ramBase", json!("0x20000000")),
            ("algorithms", "kl25", "core", json!("M0")),
            ("algorithms", "kl25", "loaderPrefix", json!("target_")),
            ("algorithms", "at415-1", "loaderPrefix", json!("df")),
            ("algorithms", "at415-2", "workspace", json!([0, 4096, 128])),
            ("controllers", "f4", "unitKiB", json!(32)),
            ("controllers", "f72", "unitKiB", json!(32)),
            ("algorithms", "f2-sector", "core", json!("M7")),
            ("algorithms", "f2-sector", "core", json!("M4")),
            (
                "algorithms",
                "f4-sector",
                "workspace",
                json!([1024, 3072, 512]),
            ),
            ("algorithms", "f4-sector", "loaderPrefix", json!("STM32")),
            ("algorithms", "f4-sector", "controller", json!("f2")),
            ("algorithms", "f72-sector", "regions", json!([[0, 32768]])),
            ("identities", "f72", "uidAddress", json!("0x1ff0f420")),
        ] {
            let mut data = baseline.clone();
            let row = data[section]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|row| row["name"] == name)
                .unwrap();
            row[key] = value;
            assert!(
                mcu::Registry::parse(&data.to_string()).is_err(),
                "{name} {key}"
            );
        }
        let mut odd = baseline.clone();
        odd["algorithms"][0]["regions"] = json!([[0, 4096], [8192, 1024]]);
        odd["devices"][0]["variants"][0]["kib"] = json!([[17, 0]]);
        assert!(mcu::Registry::parse(&odd.to_string()).is_err());
        let mut unknown = baseline;
        unknown["controllers"][0]["write"] = json!(123);
        assert!(mcu::Registry::parse(&unknown.to_string()).is_err());
    }
    #[test]
    fn extended_probe_rejects_accelerators_and_unknown_security_state() {
        for (part, cpu) in [(0x423, 0x410fc241), (0x449, 0x410fc271)] {
            let policy = mcu::policy(part).unwrap();
            let mut sample = [cpu, 0x30001, 0, 0, 1 << 31, 0, 0, 0];
            assert!(policy.valid_probe(&sample));
            sample[5] = 0x200;
            assert!(!policy.valid_probe(&sample));
        }
        // Exercise M33 evidence without registering an unverified device.
        let mut policy = mcu::policy(0x410).unwrap();
        let data: serde_json::Value = serde_json::from_str(mcu::MANIFEST).unwrap();
        let mut algorithm: mcu::Algorithm =
            serde_json::from_value(data["algorithms"][0].clone()).unwrap();
        algorithm.core = mcu::Core::M33;
        policy.algorithm = &algorithm;
        assert_eq!(
            policy.probe_addresses()[2..6],
            [0xe000ed14, 0xe000ed44, 0x40022010, 0x4002200c]
        );
        let sample = [0x410fd211, 0x30001, 0, 0x200, 128, 0, 0, 0];
        assert!(policy.valid_probe(&sample));
        for (index, value) in [
            (1, 0x130001),
            (3, 0),
            (3, 0x210),
            (3, 0x230),
            (4, 0),
            (5, 1),
        ] {
            let mut bad = sample;
            bad[index] = value;
            assert!(!policy.valid_probe(&bad));
        }
    }

    #[test]
    fn probe_rejects_incomplete_or_unsafe_prefixes_before_vendor_reads() {
        let part = 0x3410u32;
        let mut data = [
            0x410cd200, 0x30001, 0, 0, 128, 0, 0x19090410, 0x80040, 1, 2, 3,
        ];
        for n in 0..=11 {
            assert_eq!(
                probe_step(part, 64, Some("GD32E230C8"), &data[..n]).is_some(),
                matches!(n, 0 | 1 | 2 | 7 | 8 | 11)
            );
        }
        for (i, bits) in [
            (0, 0x100),
            (1, 1 << 20),
            (1, 1 << 25),
            (2, 1 << 16),
            (3, 1),
            (4, 128),
            (6, 1 << 16),
            (7, 1 << 16),
        ] {
            data[i] ^= bits;
            assert!(probe_step(part, 64, Some("GD32E230C8"), &data[..8]).is_none());
            data[i] ^= bits;
        }
        assert!(probe_step(part + 65536, 64, Some("GD32E230C8"), &[]).is_none());
    }
    #[test]
    fn both_backends_check_selected_capacity_before_uid() {
        let nrf = [0x410fc241, 0x30001, 0, 0, 1, 0, 0x52832, PAGE, 128, 1, 2];
        let flm = [
            0x410cd200, 0x30001, 0, 0, 128, 0, 0x19090410, 0x80040, 1, 2, 3,
        ];
        for (part, pages, uid, values) in [(0x52832, 128, 9, nrf), (0x3410u32, 64, 8, flm)] {
            let device = (part == 0x3410).then_some("GD32E230C8");
            assert!(probe_step(part, pages / 2, device, &values[..uid]).is_none());
            assert!(probe_step(part, pages / 2, device, &values).is_none());
            let mut n = 0;
            loop {
                let step = probe_step(part, pages, device, &values[..n]).unwrap();
                if let Some(id) = step.identity {
                    assert_eq!(id, identity(values).unwrap());
                    break;
                }
                assert!(!step.reads.is_empty());
                n += step.reads.len();
            }
            assert_eq!(n, 11);
        }
    }
    #[test]
    fn shared_debug_ids_require_matching_density_before_reading_uid() {
        let code = 0x13030410;
        assert_eq!(flm_probe([code, 0x80040]), Some([0x2410, 0x1ffff7ac]));
        assert_eq!(flm_probe([code, 0x140040]), Some([0x1410, 0x1ffff7e8]));
        assert_eq!(
            flm_probe([0x13090414, 0x400200]),
            Some([0x1414, 0x1ffff7e8])
        );
        assert_eq!(
            flm_probe([0x10010410, 0xffff0040]),
            Some([0x410, 0x1ffff7e8])
        );
        assert_eq!(
            flm_probe([0x10010418, 0xffff0080]),
            Some([0x418, 0x1ffff7e8])
        );
        assert_eq!(
            flm_probe([0x10010418, 0x600080]),
            Some([0x1418, 0x1ffff7e8])
        );
        for input in [
            [code, 0x40010],
            [0x13090430, 0x400400],
            [0x13090414, 0x600400],
            [0x10010418, 0x100080],
            [code, 64],
            [code, 0xffff0040],
            [code, 0x60020],
            [code, 0x80080],
            [0x13090414, 0x600200],
            [0x13090414, 0x500300],
            [0x10010410, 0x80040],
        ] {
            assert_eq!(flm_probe(input), None);
        }
    }

    #[test]
    fn gd_mixed_erase_sizes_and_partial_restore() {
        let boundary = STM_BASE + 0x80000;
        let checks = [
            0x411fc231, 0x30001, 0, 0, 128, 0, 0x13090430, 0x600400, 123, 0, 0,
        ];
        let original = Pages::from([(boundary - 2048, vec![1; 2048]), (boundary, vec![1; 4096])]);
        let mut journal = Journal {
            identity: identity(checks).unwrap(),
            addresses: vec![boundary - 2, boundary, boundary + 4094],
            original: original.clone(),
        };
        let patch = journal.plan(checks, &original, false).unwrap();
        assert_eq!(patch.flm, [boundary - 2048, boundary]);
        let mut mixed = patch.patched;
        mixed.insert(boundary - 2048, vec![1; 2048]);
        assert_eq!(journal.plan(checks, &mixed, true).unwrap().flm, [boundary]);
        mixed.get_mut(&boundary).unwrap()[3000] ^= 1;
        assert!(journal.plan(checks, &mixed, true).is_err());
        journal.original.get_mut(&(boundary - 2048)).unwrap()[2047] = 0xf0;
        assert!(journal.plan(checks, &journal.original, false).is_err());
        journal.original = Pages::from([(boundary + 2048, vec![1; 2048])]);
        journal.addresses = vec![boundary + 2050];
        assert!(journal.plan(checks, &journal.original, false).is_err());
    }

    #[test]
    fn cortex_flash_groups_validates_and_recovers_only_known_pages() {
        let checks = [0x410fc241, 0x30001, 0, 0, 1, 0, 0x52840, PAGE, 256, 1, 2];
        let original = Pages::from([(0, vec![1; 4096]), (PAGE, vec![2; 4096])]);
        let mut j = Journal {
            identity: identity(checks).unwrap(),
            addresses: vec![2, 4, PAGE],
            original: original.clone(),
        };
        let p = j.plan(checks, &original, false).unwrap();
        assert_eq!(p.actions.len(), 2);
        assert_eq!(p.actions[&0][4], (0, 0xbe000101));
        assert_eq!(p.actions[&0][5], (4, 0x0101be00));
        let mut mixed = p.patched;
        mixed.insert(0, original[&0].clone());
        let r = j.plan(checks, &mixed, true).unwrap();
        assert_eq!(r.actions.len(), 1);
        assert_eq!(r.actions[&PAGE][4], (PAGE, 0x02020202));
        mixed.get_mut(&PAGE).unwrap()[200] ^= 1;
        assert!(j.plan(checks, &mixed, true).is_err());
        for (i, v) in [
            (0, 1),
            (1, 0x10000),
            (2, 1),
            (3, 0),
            (4, 1),
            (5, 0),
            (6, 1024),
            (7, 128),
            (8, 3),
        ] {
            let mut bad = checks;
            bad[i + 1] = v;
            assert!(j.plan(bad, &original, false).is_err());
        }
        for (index, value) in [
            (0, 0x410fd210),
            (0, 0x410fd220),
            (0, 0x630fd250),
            (1, 0x130001),
            (2, 1 << 19),
        ] {
            let mut bad = checks;
            bad[index] = value;
            assert!(j.plan(bad, &original, false).is_err());
            assert!(j.plan(bad, &original, true).is_err());
        }
        j.original.get_mut(&0).unwrap()[3] = 0xf2;
        assert!(j.plan(checks, &j.original, false).is_err());
        j.addresses = vec![4094, PAGE];
        j.original.get_mut(&0).unwrap()[4095] = 0xf2;
        assert!(j.plan(checks, &j.original, false).is_err());
    }
}
