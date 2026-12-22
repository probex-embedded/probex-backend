#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX N32G003, N32G03x and N32G05x Flashloaders."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for family, size, density, first, last in [
        ("N32G003", 16 << 10, 8, 0x003, 0x003),
        ("N32G003", 59 * 512, 15, 0x003, 0x003),
        ("N32G03x", 32 << 10, 2, 0x030, 0x032),
        ("N32G03x", 64 << 10, 4, 0x030, 0x032),
        ("N32G033", 64 << 10, 0, 0x033, 0x033),
        ("N32G05x", 128 << 10, 7, 0x052, 0x056),
    ]:
        flm = build_native_loader(args.compiler, "cortex-m0", "nsing-g0", {
            "FLASH_LABEL": f'"ProbeX {family} Main Flash"',
            "FLASH_SIZE": size,
            "FLASH_ID": density,
            "MODEL_MIN": first,
            "MODEL_MAX": last,
        })
        (args.output / f"ProbeX-{family}-{size // 1024 if size % 1024 == 0 else '29.5'}.FLM").write_bytes(flm)


if __name__ == "__main__":
    main()
