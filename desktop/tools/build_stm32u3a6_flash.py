#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build the ProbeX STM32U396/U3A6 1.5 MiB Flashloader."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    loader = build_native_loader(
        args.compiler,
        "cortex-m33",
        "stm32u3a6-flash",
        {},
        compiler_flags=("-ffixed-r9",),
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(loader)


if __name__ == "__main__":
    main()
