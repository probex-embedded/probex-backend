# probex-backend

Shared, frontend-agnostic backend workspace for `probex-host-tools` and `probex-insight`.

## Scope

- `crates/probex-proto`: wire vocabulary, WCH definitions, and `clock` (`wasm32` monotonic time shim)
- `crates/probex-core`: session logic, flash map, soft flash breakpoint engine, native USB/proxy transport (`cfg(not(target_arch = "wasm32"))`)
- `crates/probex-script`: `.hpscript` VM
- `crates/probex-targets`: RISC-V / HPM board & XPI device descriptions (pure data)
- `crates/probex-cortex`: Cortex-M catalog, DFP/FLM engine, `cortex_flash`, `cortex_patch`
- `crates/probex-step`: pure instruction-stepping planners (`thumb_step`, `hpm_step`)
- `crates/rv32-breakpoint-step`: RV32 / XAndesPerf instruction stepping
- `crates/probex-symbols`: pure ELF/DWARF/SVD parser
- `crates/rsp`: pure GDB Remote Serial Protocol wire codec
- `crates/hpm-rtt`: pure software RTT support for HPMicro RISC-V MCUs
- `flashloader/`: shared WCH and RV32 flashloader sources
- `desktop/assets/`: embedded FLM & catalog assets consumed by `probex-cortex` (paths preserved for minimal diff)
- `docs/flm-audit/page-debug-review.tsv`: FLM page-debug audit table consumed by `cortex_patch`

## Rules

- No `tauri`, `eframe`, `clap`, `tokio`, `wayland`, `x11`, or `glow` dependencies.
- Both `probex-host-tools` and `probex-insight` consume this repo as a git submodule over HTTPS.
- Run `./scripts/check_architecture.sh` and `cargo test --workspace` before bumping consumer submodules.
