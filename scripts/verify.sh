#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Run the full local verification suite matching CI.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

echo "==> Check formatting"
cargo fmt --all -- --check

echo "==> Check architecture boundaries"
./scripts/check_architecture.sh

echo "==> Check native workspace & lints"
cargo clippy --workspace --all-features --all-targets -- -D warnings

echo "==> Check probex-cortex feature isolation"
cargo check -p probex-cortex --no-default-features --all-targets
cargo check -p probex-cortex --features catalog --all-targets

echo "==> Check probex-step feature isolation"
cargo check -p probex-step --no-default-features --features thumb
cargo check -p probex-step --no-default-features --features rv32

echo "==> Check rustdoc"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

if rustup target list --installed | grep -qx 'wasm32-unknown-unknown'; then
  echo "==> Check wasm32-unknown-unknown targets"
  cargo check --target wasm32-unknown-unknown \
    -p probex-proto -p probex-clock -p probex-flash-meta -p probex-targets \
    -p probex-core -p probex-script -p probex-step -p rsp -p hpm-rtt
  cargo check --target wasm32-unknown-unknown -p probex-step --no-default-features --features thumb
  cargo check --target wasm32-unknown-unknown -p rv32-breakpoint-step --no-default-features
  cargo check --target wasm32-unknown-unknown -p probex-cortex --features bundled-catalog
else
  echo "==> Skipping wasm32-unknown-unknown check (target not installed for active toolchain)"
fi

echo "==> Validate unified device catalog"
cargo run -p probex-cortex --features bundled-catalog --bin probex-catalog -- validate --strict

echo "==> Run workspace tests including integration tests"
cargo test --workspace --all-features --no-fail-fast

echo "verify: ok"
