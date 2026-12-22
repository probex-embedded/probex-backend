#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the ProbeX N32H76x on-package Flashloader."""

import argparse
from pathlib import Path

from build_vendor_dfp_catalog import build_native_loader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = parser.parse_args()
    image = build_native_loader(args.compiler, "cortex-m7", "nsing-h76", {}, ("-ffixed-r9",))
    args.output.write_bytes(image)


if __name__ == "__main__":
    main()
