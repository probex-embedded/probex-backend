#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the two STM32N6 board FLMs using the ST CMSIS device and Arm core headers."""

import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device_headers", type=Path)
    parser.add_argument("core_headers", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--linker", default="ld.lld")
    args = parser.parse_args()
    tools = Path(__file__).resolve().parent
    args.output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="probex-n6-xspi-") as temporary:
        obj = Path(temporary) / "flash.o"
        for board, chip, jedec, mib in [
            ("NUCLEO-N657X0-Q", "MX25UM51245G", 0xC2803A, 64),
            ("STM32N6570-DK", "MX66UW1G45G", 0xC2813B, 128),
        ]:
            subprocess.run([
                args.clang, "--target=arm-none-eabi", "-march=armv8-m.main",
                "-mthumb", "-mcmse", "-mfloat-abi=soft", "-Os", "-ffreestanding",
                "-fno-pic", "-fno-builtin", "-ffunction-sections", "-fdata-sections",
                "-Wall", "-Wextra", "-Werror",
                "-isystem", args.device_headers, "-isystem", args.core_headers,
                f"-DFLASH_SIZE={mib << 20}u", f"-DJEDEC_ID={jedec:#x}u",
                f'-DFLASH_LABEL="ProbeX {board} {chip}"',
                "-c", tools / "stm32n6-xspi/flash.c", "-o", obj,
            ], check=True)
            subprocess.run([
                args.linker, "-m", "armelf", "--gc-sections", "--build-id=none",
                "-z", "max-page-size=4",
                "-T", tools / "gd32e23x/linker.ld", obj,
                "-o", args.output / f"{board}-{chip}.FLM",
            ], check=True)


if __name__ == "__main__":
    main()
