#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
set -euo pipefail

dir=$(cd -- "$(dirname -- "$0")" && pwd)
prefix=${1:-riscv64-unknown-elf}
image=${2:-$dir/code_flash.bin}
scratch_dir=$(mktemp -d)
trap 'rm -f -- "$scratch_dir/loader.elf"; rmdir -- "$scratch_dir"' EXIT

"$prefix-gcc" -march=rv32i -mabi=ilp32 -fPIC -Os -ffreestanding \
    -Wall -Wextra -Werror -fno-builtin -msmall-data-limit=0 -mno-relax -nostdlib \
    -Wl,--build-id=none,--no-warn-rwx-segments -T "$dir/linker.ld" \
    "$dir/entry.S" "$dir/code_flash.c" -o "$scratch_dir/loader.elf"
"$prefix-objcopy" -j .loader -O binary "$scratch_dir/loader.elf" "$image"
sha256sum "$image"
