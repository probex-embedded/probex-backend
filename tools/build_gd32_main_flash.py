#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX internal GD32 Flashloaders."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for name, profile, cpu in (
        ("GD32F10x-MD", "F10_MD", "cortex-m3"),
        ("GD32F10x", "F10_HD", "cortex-m3"),
        ("GD32F30x", "F30", "cortex-m4"),
        ("GD32E10x", "E10", "cortex-m4"),
        ("GD32F1x0", "F1X0", "cortex-m3"),
        ("GD32F3x0", "F3X0", "cortex-m4"),
        ("GD32F403", "F403", "cortex-m4"),
        ("GD32E50x", "E50", "cortex-m33"),
        ("GD32F20x", "F20", "cortex-m3"),
        ("GD32F503", "F503", "cortex-m33"),
    ):
        binary = build_native_loader(args.compiler, cpu, "gd32-main-flash", {"FLASH_HW": profile})
        (args.output / f"ProbeX-{name}.FLM").write_bytes(binary)
    for suffix, trustzone, secure, label in (
        ("", 0, 0, "TrustZone off"),
        ("-TZ-NS", 1, 0, "TrustZone Non-secure"),
        ("-TZ-S", 1, 1, "TrustZone Secure"),
    ):
        binary = build_native_loader(args.compiler, "cortex-m33", "gd32w515-flash", {
            "TRUSTZONE": trustzone, "SECURE_FLASH": secure,
            "FLASH_NAME": f'"ProbeX GD32W515 SiP Flash ({label})"',
        })
        (args.output / f"ProbeX-GD32W515{suffix}.FLM").write_bytes(binary)
    for name, mode, label in (
        ("GD32F4xx", 0, "GD32F4xx"),
        ("GD32F4xx-1M", 1, "GD32F4xx 1 MiB single bank"),
        ("GD32F4xx-1M-DBS", 2, "GD32F4xx 1 MiB dual bank"),
    ):
        binary = build_native_loader(args.compiler, "cortex-m4", "gd32-sector-flash", {
            "DBS_MODE": mode, "FLASH_NAME": f'"ProbeX {label} Main Flash"',
        })
        (args.output / f"ProbeX-{name}.FLM").write_bytes(binary)


if __name__ == "__main__":
    main()
