# Contributing to `probex-backend`

`probex-backend` is the shared, frontend-agnostic backend consumed via git submodule by
`probex-host-tools` and `probex-insight`. Changes here must stay portable, minimal, and free of
UI/CLI/async-runtime dependencies.

## Architecture & Dependency Rules

Keep dependencies strictly layered (enforced by `./scripts/check_architecture.sh`):

- **Layer 0 (pure leaves):** `probex-proto`, `probex-clock`, `probex-flash-meta` (may only depend
  on `probex-proto`), `rsp`, `hpm-rtt`, `rv32-breakpoint-step`, `probex-step` (`rv32` feature
  pulls optional `rv32-breakpoint-step` only), `probex-symbols`.
- **Layer 1 (device descriptions):** `probex-targets` — pure HPM/RISC-V/WCH metadata; must not
  depend on `probex-core`, `probex-script`, or `probex-cortex`.
- **Layer 2 (core logic):** `probex-script` and `probex-core` — completely free of `nusb` and OS
  sockets.
- **Layer 3 (Cortex-M engine):** `probex-cortex`.
- **Layer 4 (native host I/O):** `probex-transport-native` — the only crate allowed to depend on
  `nusb` or open TCP/Unix proxy sockets, and where live USB HIL tests live.
- Forbidden dependencies across all workspace crates: `eframe`, `tauri`, `clap`, `tokio`,
  `wayland`, `x11`, and `glow`.
- Do not add cross-parent `#[path = "../..."]` module inclusions or frontend-named directories
  such as `desktop/`.

## Coding Standards

Follow standard Rust conventions and Google Rust style practices:

- **Formatting:** `cargo fmt --all` (enforced via `rustfmt.toml`, 100-column soft limit).
- **Lints:** Zero warnings under `cargo clippy --workspace --all-features --lib -- -D warnings`.
- **Naming:**
  - Prefer clear, domain-accurate names over abbreviations except well-known hardware acronyms
    (`SWD`, `JTAG`, `DMI`, `CSR`, `FLM`, `XPI`, `WCH`, `DFP`).
  - Use named constants for register addresses, bitmasks, and protocol opcodes instead of bare
    hex literals inside logic.
- **Documentation (`//!` and `///`):**
  - Every crate and public module starts with a concise `//!` summary describing its scope and
    invariants.
  - Public types, functions, and methods carry `///` doc comments explaining the contract,
    caller preconditions, and non-obvious hardware constraints.
  - Document `unsafe` blocks with a `// SAFETY:` comment explaining why the invariants hold.
  - Keep `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features` clean.
- **WASM Portability:**
  - Keep host I/O isolated inside `probex-transport-native`.
  - Use `probex_clock::{Instant, sleep}` (re-exported as `probex_core::clock`) instead of
    `std::time::Instant` or `std::thread::sleep` in crates compiled for `wasm32-unknown-unknown`.
- **Versioning:** All workspace crates inherit `version.workspace = true` from root `Cargo.toml`.
- **Testing:**
  - Add focused unit tests alongside pure planners and protocol codecs.
  - Live hardware-in-the-loop (HIL) tests belong in `probex-transport-native/tests/` and must stay
    marked `#[ignore]`.

## Verification

Before committing or bumping consumer submodules, run:

```sh
./scripts/verify.sh
```
