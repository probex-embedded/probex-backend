#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX STM32H7 Main Flash, H7RS Boot Flash and board XSPI loaders."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for name, identity, kib in (
        ("STM32H72-73", 0x483, 1024),
        ("STM32H750", 0x450, 128),
        ("STM32H7A3-B3", 0x480, 2048),
        ("STM32H7B0", 0x480, 128),
    ):
        loader = build_native_loader(args.compiler, "cortex-m7", "stm32h7-flash", {
            "FLASH_NAME": f'"ProbeX {name} Main Flash"',
            "DEVICE_ID": hex(identity),
            "FLASH_SIZE": kib * 1024,
        })
        (args.output / f"ProbeX-{name}.FLM").write_bytes(loader)
    loader = build_native_loader(args.compiler, "cortex-m7", "stm32h7rs-boot-flash", {})
    (args.output / "ProbeX-STM32H7RS-Boot.FLM").write_bytes(loader)
    for board, chip, density, identity in (
        ("NUCLEO-H7S3L8", "MX25UW25645G", 32, 0xc28139),
        ("STM32H7S78-DK", "MX66UW1G45G", 128, 0xc2813b),
    ):
        name = f"{board}-{chip}"
        loader = build_native_loader(args.compiler, "cortex-m7", "stm32h7rs-xspi", {
            "FLASH_NAME": f'"ProbeX {board} {chip}"',
            "FLASH_SIZE": density << 20,
            "JEDEC_ID": hex(identity),
        }, compiler_flags=("-ffixed-r9",))
        (args.output / f"{name}.FLM").write_bytes(loader)


if __name__ == "__main__":
    main()
