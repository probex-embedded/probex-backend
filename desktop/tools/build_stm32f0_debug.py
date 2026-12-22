#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build the two debug-only STM32F0 FLMs."""
from pathlib import Path
from build_vendor_dfp_catalog import build_native_loader

if __name__ == "__main__":
    assets = Path(__file__).resolve().parents[1] / "assets" / "stm32f0-debug"
    assets.mkdir(exist_ok=True)
    for unit, kib in [(1, 64), (2, 256)]:
        name = f"ProbeX-STM32F0-{unit}K"
        loader = build_native_loader("arm-none-eabi-gcc", "cortex-m0", "stm32f0-debug", {
            "FLASH_NAME": f'"{name}"', "SECTOR": unit * 1024, "FLASH_SIZE": kib * 1024,
        }, ["-Wall", "-Wextra", "-Werror"])
        (assets / f"{name}.FLM").write_bytes(loader)
