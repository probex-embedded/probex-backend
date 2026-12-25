#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu
out=$1
mkdir -p "$out"
dir=$(dirname "$0")
arm-none-eabi-gcc -mcpu=cortex-m33 -mthumb -Os -fpic -ffreestanding -nostdlib \
    -Wall -Wextra -Werror -DBLOCK="${2:-4096}" -Wl,--build-id=none -T "$dir/flash.ld" \
    "$dir/flash.c" -o "$out/Pico2.FLM"
cp "$dir/ProbeX.Pico2.pdsc" "$out/"
