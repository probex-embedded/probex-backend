#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX HC32F467, HC32F4A2 and HC32F4A8 Code Flashloaders."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for part, size, page, unit, identity in [
        ("HC32F467", 1 << 20, 1024, 4, 0),
        ("HC32F4A2", 2 << 20, 2048, 4, 0x484404A0),
        ("HC32F4A8", 2 << 20, 2048, 16, 0x584804A8),
    ]:
        data = build_native_loader(args.compiler, "cortex-m4", "xhsc-efm", {
            "FLASH_LABEL": f'"ProbeX {part} Code Flash"',
            "FLASH_SIZE": size,
            "PAGE_SIZE": page,
            "WRITE_UNIT": unit,
            "EXPECTED_ID": identity,
        }, ("-fno-delete-null-pointer-checks",))
        (args.output / f"ProbeX-{part}-Code.FLM").write_bytes(data)


if __name__ == "__main__":
    main()
