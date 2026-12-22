#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Enforces the crate layering documented in README.md and CONTRIBUTING.md.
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

# Only probex-transport-native may depend on nusb or host USB/socket transports.
for manifest in crates/*/Cargo.toml; do
  [[ "$manifest" == crates/probex-transport-native/Cargo.toml ]] && continue
  if matches_file '^[[:space:]]*nusb[[:space:]]*=' "$manifest"; then
    fail "native USB dependency 'nusb' is only allowed in crates/probex-transport-native/Cargo.toml (found in $manifest)"
  fi
done

# Pure leaf crates must stay free of upper-layer dependencies.
for leaf in probex-proto probex-clock rsp hpm-rtt rv32-breakpoint-step probex-symbols; do
  if matches_file 'probex-(core|cortex|script|targets|flash-meta|transport-native)' "crates/${leaf}/Cargo.toml"; then
    fail "$leaf must stay a pure leaf crate"
  fi
done

# probex-flash-meta may only depend on probex-proto.
if matches_file 'probex-(core|cortex|script|targets|transport-native)' crates/probex-flash-meta/Cargo.toml; then
  fail "probex-flash-meta must not depend on upper layers"
fi

# probex-targets must stay pure device descriptions (no probex-core/runtime/script/cortex).
if matches_file 'probex-(core|runtime|script|cortex|transport-native)' crates/probex-targets/Cargo.toml; then
  fail "probex-targets must stay pure device descriptions (no probex-core/runtime/script/cortex)"
fi

# probex-step must stay pure (optional rv32-breakpoint-step only).
if matches_file 'probex-(core|cortex|script|targets|flash-meta|transport-native)' crates/probex-step/Cargo.toml; then
  fail "probex-step must stay pure"
fi

# No frontend-named asset directories inside probex-backend.
if [[ -d desktop ]]; then
  fail "legacy 'desktop/' directory must not exist in probex-backend"
fi

tree_out="$(cargo tree --workspace --no-default-features)"
if printf '%s\n' "$tree_out" | grep -qE 'eframe|tauri|clap|tokio|wayland|x11|glow'; then
  fail "no-default-features workspace still pulls forbidden frontend/GUI/runtime deps"
fi

echo "architecture: ok"
