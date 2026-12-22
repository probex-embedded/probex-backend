# probex-backend

Shared, frontend-agnostic backend workspace for `probex-host-tools` and `probex-insight`.

## Architecture

```text
  probex-host-tools (CLI / egui / gdbserver / MCP)     probex-insight (Tauri / WebUSB / WASM)
                         \                                /
                          \--- git submodule (HTTPS) ----/
                                         |
                                   probex-backend
```

### Workspace Crates

| Crate | Purpose | `wasm32` |
| :--- | :--- | :---: |
| `probex-proto` | Wire vocabulary, WCH definitions, and `clock` monotonic time shim | Yes |
| `probex-core` | Session logic, flash map, soft flash breakpoints, native USB/proxy transport (`not(wasm32)`) | Yes |
| `probex-script` | `.hpscript` virtual machine | Yes |
| `probex-targets` | RISC-V / HPM board & XPI device descriptions (pure data) | — |
| `probex-cortex` | Cortex-M catalog, DFP/FLM engine, `cortex_flash`, `cortex_patch` | Yes (`bundled-catalog`) |
| `probex-step` | Pure instruction-stepping planners (`thumb_step`, `hpm_step`) | Yes |
| `rv32-breakpoint-step` | RV32 / XAndesPerf instruction stepping | Yes (`--no-default-features`) |
| `probex-symbols` | Pure ELF/DWARF/SVD parser | — |
| `rsp` | Pure GDB Remote Serial Protocol wire codec | Yes |
| `hpm-rtt` | Software RTT implementation for HPMicro RISC-V MCUs | Yes |

### Shared Assets

- `flashloader/`: WCH (`code_flash.c`, guarded by `#ifdef PROBEX_WCH_PACKAGE_ID`) and RV32 flashloaders.
- `desktop/assets/`: embedded FLM & catalog assets consumed by `probex-cortex` (paths preserved from `probex-host-tools` to minimize diff churn during submodule adoption).
- `desktop/tools/` & `desktop/examples/cortex-m-attach.hpscript`: embedded scripts and test fixtures referenced by `probex-cortex`.
- `docs/flm-audit/page-debug-review.tsv` & `docs/stm32-sector-admission.tsv`: audit tables verified by `probex-cortex`.

## Consuming via Git Submodule

```sh
git submodule add https://github.com/probex-embedded/probex-backend.git <path>
```

Keep CI checkouts configured with `submodules: recursive`. All backend edits belong in this
repository rather than inside consumer-local copies.

## Verification

```sh
./scripts/verify.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for layering rules, coding conventions, documentation
standards, and `wasm32` guidelines.
