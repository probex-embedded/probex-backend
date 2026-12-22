#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build the ProbeX FlexSPI1 NOR loaders for the three i.MX RT11xx EVKs."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for board, mib, jedec in [
        ("RT1160-EVK", 16, 0x18709D),
        ("RT1170-EVK", 16, 0x18709D),
        ("RT1170-EVKB", 64, 0x2060EF),
    ]:
        loader = build_native_loader(args.compiler, "cortex-m7", "rt11xx-flexspi", {
            "RT1166": int(board == "RT1160-EVK"),
            "FLASH_SIZE": mib << 20,
            "FLASH_ID": hex(jedec),
            "FLASH_NAME": f'"ProbeX {board} FlexSPI1 NOR"',
        }, ("-ffixed-r9",))
        (args.output / f"ProbeX-{board}-FlexSPI1.FLM").write_bytes(loader)


if __name__ == "__main__":
    main()
