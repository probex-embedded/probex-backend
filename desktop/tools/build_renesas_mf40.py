#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX Renesas FACI MF4 and MF40 Code Flashloaders."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    # The M85 executes the base Armv8-M instructions used by the model and loader.
    for kind, family, cpu in ((0, "RA6-M4", "cortex-m4"), (1, "RA4-RA6", "cortex-m33"),
                             (2, "RA8", "cortex-m33"), (3, "RA4", "cortex-m33")):
        flash = "MF4" if kind == 3 else "MF40"
        modes = ((0, "Linear"),) if kind == 0 else ((0, "Linear"), (1, "Dual-Lower"), (2, "Dual-Upper"))
        for bank, label in modes:
            binary = build_native_loader(args.compiler, cpu, "renesas-mf40", {
                "HP_KIND": kind, "HP_BANK": bank, "FLASH_NAME": f'"ProbeX Renesas {family} {flash} {label}"',
            })
            (args.output / f"ProbeX-{family}-{flash}-{label}.FLM").write_bytes(binary)


if __name__ == "__main__":
    main()
