#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX STM32WB0, STM32WL3 and STM32WL43 Main Flashloaders."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for name, device_id, kib, size_mask, segment_mask, extra_errors in (
        ("STM32WB05", 0x02028041, 192, 0xffff, 0x7f, 0x20),
        ("STM32WB06-07", 0x0201e041, 256, 0xffff, 0x7f, 0),
        ("STM32WB09", 0x02028041, 512, 0x1ffff, 0xff, 0x20),
        ("STM32WL3", 0x02027041, 256, 0xffff, 0x7f, 0),
    ):
        loader = build_native_loader(args.compiler, "cortex-m0plus", "stm32-radio-flash", {
            "FLASH_NAME": f'"ProbeX {name} Main Flash"',
            "DEVICE_ID": hex(device_id),
            "MAX_SIZE": kib * 1024,
            "SIZE_MASK": hex(size_mask),
            "SEG_MASK": hex(segment_mask),
            "EXTRA_ERRORS": hex(extra_errors),
        })
        (args.output / f"ProbeX-{name}.FLM").write_bytes(loader)
    for kib in (256, 512):
        name = f"STM32WL43-{kib}K"
        loader = build_native_loader(args.compiler, "cortex-m33", "stm32wl4-flash", {
            "FLASH_NAME": f'"ProbeX {name} Main Flash"',
            "FLASH_SIZE": kib * 1024,
        })
        (args.output / f"ProbeX-{name}.FLM").write_bytes(loader)


if __name__ == "__main__":
    main()
