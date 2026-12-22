// SPDX-License-Identifier: BSD-3-Clause
fn uid_series(name: &str) -> Option<u32> {
    match name {
        "at415-1" => Some(5),
        "at415-2" => Some(5),
        "at421-1" => Some(9),
        "at425-1" => Some(15),
        "at423-1" => Some(18),
        "at423-2" => Some(18),
        _ => None,
    }
}
fn page_identity(
    name: &str,
    controller: &str,
    device: (&str, u16, u32, u32),
    kib: u16,
    unit: u32,
    lpm: bool,
) -> bool {
    matches!(
        (name, controller, device, kib, unit, lpm),
        (
            "kl25",
            "ftfa",
            ("MKL25Z", 0x2515, 0x25150000, 0xffff0070),
            128,
            1024,
            false
        ) | (
            "kl46",
            "ftfa",
            ("MKL46Z", 0x4616, 0x46160000, 0xffff0070),
            256,
            1024,
            false
        ) | (
            "at415-1",
            "slib-page",
            ("AT32F415", 0x7e07, 0x70030000, 0xfffff000),
            64,
            1024,
            false
        ) | (
            "at415-1",
            "slib-page",
            ("AT32F415", 0x7e07, 0x70030000, 0xfffff000),
            128,
            1024,
            false
        ) | (
            "at415-2",
            "slib-page",
            ("AT32F415", 0x7e09, 0x70030000, 0xfffff000),
            256,
            2048,
            false
        ) | (
            "at421-1",
            "slib-lpm",
            ("AT32F421", 0x8e05, 0x50010000, 0xfffff000),
            16,
            1024,
            true
        ) | (
            "at421-1",
            "slib-lpm",
            ("AT32F421", 0x8e06, 0x50020000, 0xfffff000),
            32,
            1024,
            true
        ) | (
            "at421-1",
            "slib-lpm",
            ("AT32F421", 0x8e06, 0x50020000, 0xfffff000),
            64,
            1024,
            true
        ) | (
            "at425-1",
            "slib-lpm",
            ("AT32F425", 0x9e06, 0x50092000, 0xfffff000),
            32,
            1024,
            true
        ) | (
            "at425-1",
            "slib-lpm",
            ("AT32F425", 0x9e06, 0x50092000, 0xfffff000),
            64,
            1024,
            true
        ) | (
            "kl26",
            "ftfa",
            ("MKL26Z", 0x2616, 0x26160000, 0xffff0070),
            256,
            1024,
            false
        ) | (
            "at423-1",
            "slib-page",
            ("AT32F423", 0xae07, 0x70032000, 0xfffff000),
            64,
            1024,
            false
        ) | (
            "at423-1",
            "slib-page",
            ("AT32F423", 0xae08, 0x700a2000, 0xfffff000),
            128,
            1024,
            false
        ) | (
            "at423-2",
            "slib-page",
            ("AT32F423", 0xae09, 0x700a3000, 0xfffff000),
            256,
            2048,
            false
        ) | (
            "k32l2b11",
            "ftfa",
            ("K32L2B11", 0x4116, 0x41160d80, 0xffff0ff0),
            64,
            1024,
            false
        ) | (
            "k32l2b21",
            "ftfa",
            ("K32L2B21", 0x4117, 0x41160d80, 0xffff0ff0),
            128,
            1024,
            false
        ) | (
            "k32l2b31",
            "ftfa",
            ("K32L2B31", 0x4118, 0x41160d80, 0xffff0ff0),
            256,
            1024,
            false
        )
    )
}
