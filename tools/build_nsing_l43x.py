#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX N32L43x Flashloaders with an Arm GNU toolchain."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for kib in (64, 128):
        binary = build_native_loader(args.compiler, "cortex-m4", "nsing-fmc32",
                                     {"FLASH_SIZE": kib << 10, "FLASH_PROFILE": "PROFILE_L43X"})
        (args.output / f"ProbeX-N32L43x-{kib}.FLM").write_bytes(binary)


if __name__ == "__main__":
    main()
