#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
set -euo pipefail

prefix=$1
source_dir=$2
layout_dir=$(cd -- "$(dirname -- "$0")" && pwd)
image=${3:-$source_dir/code_flash.bin}
scratch_dir=$(mktemp -d)
trap 'rm -f -- "$scratch_dir/loader.elf"; rmdir -- "$scratch_dir"' EXIT

"$prefix-gcc" -march=rv32imac_zicsr_zifencei -mabi=ilp32 -Os -ffreestanding \
    -Wall -Wextra -Werror -fno-builtin -fno-pic -msmall-data-limit=0 -mno-relax -nostdlib \
    -Wl,--build-id=none,--no-warn-rwx-segments -T "$layout_dir/linker.ld" \
    "$layout_dir/entry.S" "$source_dir/code_flash.c" -o "$scratch_dir/loader.elf"
"$prefix-objcopy" -j .loader -O binary "$scratch_dir/loader.elf" "$image"
sha256sum "$image"
