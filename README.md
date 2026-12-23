# probex-backend

English | [简体中文](README.zh-CN.md) · [Architecture](docs/ARCHITECTURE.md) · [Integration Guide](docs/INTEGRATION.md) · [Contributing](CONTRIBUTING.md)

Shared, frontend-agnostic backend workspace for `probex-host-tools` and `probex-insight`.

## Architecture

```text
  probex-host-tools (CLI / egui / gdbserver / MCP)     probex-insight (Tauri / WebUSB / WASM)
                         \                                /
                          \--- git submodule (HTTPS) ----/
                                         |
                                   probex-backend

Layer 4 (native host I/O):  probex-transport-native  (nusb, TCP/Unix proxy, Linux URB)
Layer 3 (Cortex-M engine):  probex-cortex
Layer 2 (session & script): probex-core, probex-script
Layer 1 (device catalog):   probex-targets           (HPM/RISC-V/WCH pure descriptions)
Layer 0 (pure leaf crates): probex-proto, probex-clock, probex-flash-meta,
                            probex-step, rv32-breakpoint-step, probex-symbols, rsp, hpm-rtt
```

### Workspace Crates (all version `0.2.1`)

| Layer | Crate | Purpose | `wasm32` |
| :---: | :--- | :--- | :---: |
| 0 | `probex-proto` | Pure wire vocabulary and WCH types (no FFI imports) | Yes |
| 0 | `probex-clock` | Monotonic `Instant` / `sleep` (`std` on native, worker imports on `wasm32`) | Yes |
| 0 | `probex-flash-meta` | `flash_map`, `Manifest`, and WCH / GD32VF103 code-flash metadata | Yes |
| 0 | `probex-step` | Instruction-stepping planners (`thumb` and `rv32` Cargo features) | Yes |
| 0 | `rv32-breakpoint-step` | RV32 / XAndesPerf instruction stepping | Yes (`--no-default-features`) |
| 0 | `probex-symbols` | Pure ELF/DWARF/SVD parser | — |
| 0 | `rsp` | Pure GDB Remote Serial Protocol wire codec | Yes |
| 0 | `hpm-rtt` | Software RTT implementation for HPMicro RISC-V MCUs | Yes |
| 1 | `probex-targets` | HPM/RISC-V boards, XPI manifests, and WCH series table (`wch-cores.tsv`) | Yes |
| 2 | `probex-script` | `.hpscript` virtual machine | Yes |
| 2 | `probex-core` | Session engine, framing, `TunnelTransport`, soft flash breakpoints (no `nusb`) | Yes |
| 3 | `probex-cortex` | Cortex-M catalog, DFP/FLM engine, `cortex_flash`, `cortex_patch` | Yes (`bundled-catalog`) |
| 4 | `probex-transport-native` | Native `UsbTransport`, probe discovery, TCP/Unix proxy, and HIL tests | Native only |

### Raw four-wire JTAG

`Session::jtag_execute_packed` clocks exactly the supplied vector. When extra idle clocks are acceptable, `jtag_execute_packed_allow_idle` can round a **complete** vector to a byte boundary after proving the final TAP state is Run-Test/Idle. For example, a 46-clock DR scan can use 48 wire clocks while returning only the original 46 TDO bits. Pass the known initial TAP state (or `None`) and the current probe’s advertised `max_cycles`. Never opt in for timing-sensitive vectors or cJTAG.

### Shared Assets

- `flashloader/`: WCH (`code_flash.c`, guarded by `#ifdef PROBEX_WCH_PACKAGE_ID`) and RV32 flashloaders.
- `assets/`: embedded FLM & catalog assets consumed by `probex-cortex`.
- `tools/` & `fixtures/examples/cortex-m-attach.hpscript`: embedded scripts and test fixtures referenced by `probex-cortex`.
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
