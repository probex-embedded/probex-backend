#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX N32A455, N32G45x, N32G401 and N32G430 Flashloaders."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for family, profile, densities in [
        ("N32A455-G45x", "PROFILE_A455_G45X", (128, 256, 512)),
        ("N32G401-G430", "PROFILE_G401_G430", (32, 64)),
    ]:
        for kib in densities:
            binary = build_native_loader(args.compiler, "cortex-m4", "nsing-fmc32",
                                         {"FLASH_SIZE": kib << 10, "FLASH_PROFILE": profile})
            (args.output / f"ProbeX-{family}-{kib}.FLM").write_bytes(binary)


if __name__ == "__main__":
    main()
