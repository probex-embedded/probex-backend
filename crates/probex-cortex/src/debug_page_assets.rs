// SPDX-License-Identifier: BSD-3-Clause
fn page_asset(name: &str) -> Option<&'static [u8]> {
    Some(match name {
        "kl25" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-KL25-128.FLM"),
        "kl46" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-KL46-256.FLM"),
        "at415-1" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-AT32F415-1K.FLM"),
        "at415-2" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-AT32F415-2K.FLM"),
        "at421-1" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-AT32F421-1K.FLM"),
        "at425-1" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-AT32F425-1K.FLM"),
        "kl26" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-KL26-256.FLM"),
        "at423-1" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-AT32F423-1K.FLM"),
        "at423-2" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-AT32F423-2K.FLM"),
        "k32l2b11" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-K32L2B11-64.FLM"),
        "k32l2b21" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-K32L2B21-128.FLM"),
        "k32l2b31" => include_bytes!("../../../desktop/assets/page-debug/ProbeX-K32L2B31-256.FLM"),
        _ => return None,
    })
}
