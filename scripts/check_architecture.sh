#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
set -euo pipefail

for tool in grep cargo; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "architecture: required tool '$tool' is unavailable" >&2
    exit 1
  fi
done

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

fail() {
  echo "architecture: $*" >&2
  exit 1
}

matches_file() {
  local pattern="$1"
  local file="$2"
  [[ -f "$file" ]] || fail "required manifest '$file' is missing"
  grep -qE -- "$pattern" "$file"
}

if grep -rnE --include='*.rs' -- '#\[path[[:space:]]*=[[:space:]]*"\.\./' crates/; then
  fail "cross-parent #[path] modules are forbidden"
fi

# Keep probex-backend free of frontend, CLI, async runtime, and GUI deps.
for manifest in Cargo.toml crates/*/Cargo.toml; do
  if matches_file '^[[:space:]]*(eframe|tauri|clap|tokio|wayland|x11|glow)[[:space:]]*=' "$manifest"; then
    fail "forbidden frontend/runtime dependency in $manifest"
  fi
done

if matches_file 'probex-(core|runtime)|nusb' crates/probex-symbols/Cargo.toml; then
  fail "probex-symbols must stay free of USB/runtime dependencies"
fi

if matches_file 'probex-runtime|probex-script' crates/probex-targets/Cargo.toml; then
  fail "probex-targets must stay device-description-only"
fi

if matches_file 'probex-(core|cortex|script|targets)|nusb' crates/probex-step/Cargo.toml; then
  fail "probex-step must stay pure (no USB/catalog/script deps)"
fi

if matches_file 'probex-(core|cortex|script|targets)|nusb' crates/rsp/Cargo.toml; then
  fail "rsp must stay a pure wire codec"
fi

tree_out="$(cargo tree --workspace --no-default-features)"
if printf '%s\n' "$tree_out" | grep -qE 'eframe|tauri|clap|tokio|wayland|x11|glow'; then
  fail "no-default-features workspace still pulls forbidden frontend/GUI/runtime deps"
fi

echo "architecture: ok"
