// SPDX-License-Identifier: BSD-3-Clause
//! Official WCH 32-bit MCU/SoC core labels (RISC-V QingKe and Cortex-M0).

// WCH 32-bit MCU/SoC overview, 2026-10-09.
// https://img.wch.cn/20261009/d10efcbd-d9de-439f-aded-5df8683f9091.png
const WCH_CORES: &str = include_str!("../wch-cores.tsv");

/// Returns the official core label for an exact WCH series name (without a
/// package suffix).
///
/// This metadata does not grant debug, trigger, or flash capabilities.
pub fn wch_series_core(series: &str) -> Option<&'static str> {
    WCH_CORES.lines().skip(1).find_map(|row| {
        let (core, names) = row.split_once('\t')?;
        names
            .split_ascii_whitespace()
            .any(|name| name.eq_ignore_ascii_case(series.trim()))
            .then_some(core)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wch_series_are_unique_and_exact() {
        let mut seen = std::collections::BTreeSet::new();
        for row in WCH_CORES.lines().skip(1) {
            let (core, names) = row.split_once('\t').unwrap();
            for series in names.split_ascii_whitespace() {
                assert!(seen.insert(series));
                assert_eq!(wch_series_core(series), Some(core));
            }
        }
        assert_eq!(seen.len(), 53);
        assert_eq!(wch_series_core(" ch579 "), Some("Cortex-M0"));
        assert_eq!(wch_series_core("CH32V40"), None);
        assert_eq!(wch_series_core("CH32V004"), None);
    }
}
