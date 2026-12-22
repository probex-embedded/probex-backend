#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX N32H47x and N32H48x Flashloaders."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for kib in (256, 512):
        loader = build_native_loader(args.compiler, "cortex-m4", "nsing-h4x",
                                     {"FLASH_SIZE": kib << 10, "NSING_H49X": 0})
        (args.output / f"ProbeX-N32H47x-H48x-{kib}.FLM").write_bytes(loader)


if __name__ == "__main__":
    main()
