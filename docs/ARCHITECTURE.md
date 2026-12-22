# Architecture

`probex-backend` is the shared, frontend-agnostic backend consumed by `probex-host-tools` and
`probex-insight` via git submodule. This document describes the layer boundaries, core runtime
contracts, and safety invariants.

## Layer Model

Dependencies flow strictly downward from Layer 4 to Layer 0 (enforced by
`./scripts/check_architecture.sh`):

```text
Layer 4  Native Host I/O     probex-transport-native
                                 │  (nusb, TCP/Unix proxy, Linux URB, live HIL tests)
Layer 3  Cortex-M Engine     probex-cortex
                                 │  (DFP/FLM catalog, cortex_flash, cortex_patch, cortex_points)
Layer 2  Session & Script    probex-core         probex-script
                                 │  (Session, wire framing, RTT, flash breakpoints)
Layer 1  Device Catalog      probex-targets
                                 │  (HPM/RISC-V boards, XPI manifests, WCH series table)
Layer 0  Pure Leaf Crates    probex-proto · probex-clock · probex-flash-meta
                             probex-step  · rv32-breakpoint-step · probex-symbols
                             rsp          · hpm-rtt
```

### Hard Boundary Rules

- No crate may depend on `eframe`, `tauri`, `clap`, `tokio`, `wayland`, `x11`, or `glow`.
- Only `probex-transport-native` may depend on `nusb` or open TCP/Unix sockets.
- `probex-targets` stays pure device descriptions (must not depend on `probex-core`,
  `probex-script`, or `probex-cortex`).
- `probex-proto` carries pure protocol vocabulary only (no `wasm32` FFI imports).
- `probex-step` isolates Cortex-M and RV32 stepping behind `thumb` and `rv32` Cargo features.
- Cross-parent `#[path = "../..."]` includes and legacy `desktop/` directories are forbidden.

## Transport Abstraction Contracts

Two traits decouple protocol/target logic from how bytes actually reach a probe:

| Trait | Defined In | Purpose | Typical Implementations |
| :--- | :--- | :--- | :--- |
| `TunnelTransport` | `probex-core` (`transport_wire`) | Raw ProbeX V2.0 tunnel frame exchange (`exchange`, `exchange_instance_with_status`, `exchange_stream`, `exchange_sba_dma`, `max_payload`). | `probex_transport_native::UsbTransport` (native USB / `tcp://` / `unix://`), browser WebUSB worker bridge, unit-test mocks. |
| `CortexWire` | `probex-core` (`wire`) | Hardware-neutral ARM DAP/SWJ/MEM-AP operation surface consumed by `probex-cortex::programmer::Arm`. | `probex_core::Session` (via blanket/direct impl), `MockCortexWire`, `probex-insight`'s `CortexWireBridge` (sync worker bridged to async Tauri IPC). |

**Rule of thumb:**
- Host tools that own a live USB probe construct `Session::new(Box::new(UsbTransport::open(...)?))`.
- Frontends that own an async or WebUSB transport implement `TunnelTransport` or `CortexWire` and
  never pull in `probex-transport-native`.

## Cortex-M Software Flash Breakpoint Lifecycle

Cortex-M software breakpoints are split into three modules inside `probex-cortex` (all gated by
`bundled-catalog`; `cortex_points` is additionally gated by `not(target_arch = "wasm32")` because
it manages backup files):

| Module | Responsibility |
| :--- | :--- |
| `cortex_flash` | Pure journal model (`Journal`, `Pages`), probe step machine (`probe_step`), NVMC register planning, and sector geometry helpers. |
| `cortex_patch` | Re-resolves the bundled FLM loader inside the exclusive debug transport and executes preflight or sector-level patching (`Request`, `execute`). No user-supplied loaders or scripts. |
| `cortex_points` | Shared `Profile` validation, SHA-256 backup serialization (`backup_bytes`), crash-safe backup file lifecycle (`write_backup_file`, `verify_backup_file`, `begin_pending`, `finish_pending`, `remove_backup_file`), `BKPT` overlay masking (`overlay_bkpt`, `original_halfword`), and `sector_spans`. |

### Transaction & Crash-Recovery State Machine

Both `probex-gdbserver` (sync `Arm<'_>`) and `probex-insight` (async `Target`) execute the same
sequence:

```text
  [1. Validate]   profile.valid(), normalize_probe_state (clear DHCSR.S_RETIRE_ST)
        │
  [2. Read live]  sector_spans() -> read affected Flash sectors into `live`
        │
  [3. Plan]       journal.plan(state, &live, restore)
        │         (for FLM targets, run cortex_patch with preflight=true first)
        │
  [4. Backup]     write_backup_file(path, sha256_wrapped_journal)
        │         - refuses if `path` or `path.pending` already exists
        │         - creates with mode 0o600 on Unix + fsync
        │
  [5. Mutate]     FLM path:  begin_pending() renames `path` -> `path.pending`
        │                    set `uncertain = true`, execute(preflight=false)
        │         NVMC path: set `uncertain = true`, re-verify state/live/backup
        │                    before each sector write; on error, poll READY and
        │                    reset CONFIG = 0
        │
  [6. Verify]     re-read probe state and every expected Flash sector
        │
  [7. Commit]     FLM path:  finish_pending() verifies `path.pending` & renames back
        │         clear `uncertain = false`
        │         on restore: remove_backup_file() after verifying contents
```

If a transaction crashes or disconnects while `uncertain == true` or `path.pending` exists on
disk, subsequent updates refuse to proceed until the operator verifies the target and backup.

## `wasm32-unknown-unknown` Browser Worker ABI

The following crates compile cleanly to `wasm32-unknown-unknown`:

`probex-proto`, `probex-clock`, `probex-flash-meta`, `probex-targets`, `probex-core`,
`probex-script`, `probex-step` (default and `--features thumb`), `rv32-breakpoint-step`
(`--no-default-features`), `rsp`, `hpm-rtt`, and `probex-cortex` (`--features bundled-catalog`).

### Host Clock Imports (`probex-clock`)

On native targets `probex-clock` re-exports `std::time::Instant` and `std::thread::sleep`.
On `wasm32-unknown-unknown`, it declares two imports from the `"env"` module:

```rust
#[link(wasm_import_module = "env")]
extern "C" {
    fn now_ms() -> f64;   // Monotonic timestamp from performance.now() (ms)
    fn wait_ms(ms: f64);  // Suspends the Wasm stack for `ms` milliseconds
}
```

- `now_ms()` must be monotonic and never touch guest memory.
- `wait_ms()` suspends the worker stack just like an async USB exchange; no guest pointers are
  shared during suspension.

### Non-Blocking DFP Queries

`std::sync::mpsc::Receiver::recv_timeout` is unavailable on `wasm32-unknown-unknown`. In
`probex-cortex::dfp_runtime`, the browser host suspends the progress callback until the user
answers, after which Wasm reads the reply via `try_recv()`.

## Instruction Stepping Boundaries

`probex-step` provides pure, register-only single-instruction emulation for halted cores (zero
memory, CSR, or transport side effects):

- `thumb_step` (feature `thumb`): 16-bit Thumb (ARMv6-M / ARMv7-M) and supported 32-bit forms
  (non-Secure Mainline only). Returns `None` for unproven fetch views, v8.1-M hidden state, active
  caches/loops, pending exceptions, or unsupported encodings.
- `hpm_step` (feature `rv32`, backed by `rv32-breakpoint-step`): RV32IC + optional M/B/XAndesPerf
  given the 42-word `rv32::STOP` register snapshot. Returns `None` whenever `misa`, `dcsr`,
  interrupts, or opcode class require executing on hardware.

Callers must always verify breakpoint ownership (that target bytes are an inserted breakpoint,
not a loader's own `ebreak`) before applying returned register writes.

## Flashloader Assets

- `flashloader/wch/code_flash.c`: shared WCH internal Code Flash loader. Insight's exact
  package-ID and `0x20001400` buffer-address checks are guarded behind `#ifdef
  PROBEX_WCH_PACKAGE_ID` so the default ABI remains unchanged.
- `assets/`, `tools/`, `fixtures/examples/`, and `docs/*.tsv`: embedded FLM binaries, `.hpscript`
  attach scripts, and audit tables verified by `probex-cortex` tests.
