// SPDX-License-Identifier: BSD-3-Clause
fn sector_asset(name: &str) -> Option<&'static [u8]> {
    Some(match name {
        "f2-sector" => {
            include_bytes!("../../../desktop/assets/stm32-sector-debug/ProbeX-STM32F2.FLM")
        }
        "f4-sector" => {
            include_bytes!("../../../desktop/assets/stm32-sector-debug/ProbeX-STM32F4.FLM")
        }
        "f7-sector" => {
            include_bytes!("../../../desktop/assets/stm32-sector-debug/ProbeX-STM32F7.FLM")
        }
        "f72-sector" => {
            include_bytes!("../../../desktop/assets/stm32-sector-debug/ProbeX-STM32F72.FLM")
        }
        "f42-sector" => {
            include_bytes!("../../../desktop/assets/stm32-sector-debug/ProbeX-STM32F42.FLM")
        }
        "f76-sector" => {
            include_bytes!("../../../desktop/assets/stm32-sector-debug/ProbeX-STM32F76.FLM")
        }
        _ => return None,
    })
}
