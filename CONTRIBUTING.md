# Contributing to `probex-backend`

`probex-backend` is the shared, frontend-agnostic backend consumed via git submodule by
`probex-host-tools` and `probex-insight`. Changes here must stay portable, minimal, and free of
UI/CLI/async-runtime dependencies.

## Architecture & Dependency Rules

- Keep dependencies strictly layered:
  - Leaf pure crates: `probex-proto`, `rsp`, `hpm-rtt`, `rv32-breakpoint-step`, `probex-step`,
    `probex-symbols`
  - Core protocol & transport: `probex-core` (`nusb` and native sockets gated under
    `cfg(not(target_arch = "wasm32"))`)
  - Device descriptions & scripting: `probex-targets` (data only), `probex-script`
  - Cortex-M catalog, FLM & patch engine: `probex-cortex`
- Forbidden dependencies across all workspace crates: `eframe`, `tauri`, `clap`, `tokio`,
  `wayland`, `x11`, and `glow`.
- Do not add cross-parent `#[path = "../..."]` module inclusions.
- Run `./scripts/check_architecture.sh` to enforce these boundaries.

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
  - Use valid intra-doc links (escape literal brackets like `\[*\]` or `dcsr\[8:6\]`).
  - Keep `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features` clean.
- **WASM Portability:**
  - Gate host-only I/O (`nusb`, sockets, blocking waits) with `#[cfg(not(target_arch = "wasm32"))]`.
  - Use `probex_proto::clock::{Instant, sleep}` (re-exported as `probex_core::clock`) instead of
    `std::time::Instant` or `std::thread::sleep` in crates compiled for `wasm32-unknown-unknown`.
- **Testing:**
  - Add focused unit tests alongside pure planners and protocol codecs.
  - Hardware-in-the-loop (HIL) tests must stay marked `#[ignore]`.

## Verification

Before committing or bumping consumer submodules, run:

```sh
./scripts/verify.sh
```
