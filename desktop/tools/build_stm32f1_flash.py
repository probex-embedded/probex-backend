#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX STM32F1 Main Flashloaders."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for name, sector, kib, dual in (
        ("STM32F1-1K", 1024, 128, 0),
        ("STM32F1-2K", 2048, 512, 0),
        ("STM32F1-XL", 2048, 1024, 1),
    ):
        loader = build_native_loader(args.compiler, "cortex-m3", "stm32f1-flash", {
            "FLASH_NAME": f'"ProbeX {name} Main Flash"',
            "SECTOR": sector,
            "FLASH_SIZE": kib * 1024,
            "SECOND_BANK": dual,
        })
        (args.output / f"ProbeX-{name}.FLM").write_bytes(loader)


if __name__ == "__main__":
    main()
