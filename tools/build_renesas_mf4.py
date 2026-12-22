#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX Renesas low-power MF3 and MF4 Code Flashloaders."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for name, target in (("RA0", 0), ("RA0E3", 1), ("RA2", 2), ("RA2L2", 3), ("RA2A2", 4), ("RA2A1", 5), ("RA4-M4", 6)):
        flash = "MF3" if target >= 5 else "MF4"
        cpu = "cortex-m4" if target == 6 else "cortex-m23"
        binary = build_native_loader(args.compiler, cpu, "renesas-mf4", {
            "RA_TARGET": target, "FLASH_NAME": f'"ProbeX Renesas {name} {flash} Code Flash"',
        })
        (args.output / f"ProbeX-{name}-{flash}.FLM").write_bytes(binary)


if __name__ == "__main__":
    main()
