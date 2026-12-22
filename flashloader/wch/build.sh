#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
set -euo pipefail

prefix=${1:-riscv32-unknown-elf}
source_dir=$(cd -- "$(dirname -- "$0")" && pwd)
exec bash "$source_dir/../rv32-code-flash/build.sh" "$prefix" "$source_dir"
