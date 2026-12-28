# Consumer Integration Guide

This guide describes how `probex-host-tools` and `probex-insight` consume `probex-backend` via
git submodule, which Cargo features each target enables, and how to update the pinned revision.

## Submodule Layout

Both repositories reference the same HTTPS remote:

```ini
url = https://github.com/probex-embedded/probex-backend.git
```

| Consumer Repository | Submodule Path | CI Checkout Requirement |
| :--- | :--- | :--- |
| `probex-host-tools` | `third_party/probex-backend` | `submodules: recursive` |
| `probex-insight` | `src-tauri/vendor/probex-backend` | `submodules: recursive` |

> Never edit files inside the submodule directory as part of a consumer PR. Make all backend
> changes in `probex-backend`, run `./scripts/verify.sh`, push, and then bump the gitlink commit.

## Consumer Dependency Matrix

### `probex-host-tools`

Root `Cargo.toml` excludes `third_party/probex-backend` and lists only host crates as workspace
members (`probex-runtime`, `probex-devices`, `cli`, `probex-device-picker`, `probex-gdbserver`,
`probex-mcp`). Each member references backend crates via relative `path =`:

- `probex-core`, `probex-proto`, `probex-targets`, `probex-cortex`, `probex-symbols`,
  `probex-script`, `rsp`, `hpm-rtt`: shared backend logic.
- `probex-transport-native`: added to `cli`, `desktop`, `probex-runtime`, and `probex-gdbserver`
  for `UsbTransport`, `list_probes`, `auto_select_probe`, and proxy URI resolution.
- `probex-gdbserver/src/cortex_gdb/points.rs`: thin synchronous `Arm<'_>` adapter calling
  `probex_cortex::cortex_points`.

### `probex-insight`

| Sub-project | Target | Backend Crates & Features |
| :--- | :--- | :--- |
| `src-tauri` | Native desktop | `probex-core`, `probex-step`, `rv32-breakpoint-step` (`default-features = false`), `probex-cortex` (`bundled-catalog`; dev-dep adds `test-support`) |
| `web-cortex` | `wasm32-unknown-unknown` | `probex-core`, `probex-cortex` (`bundled-catalog`) |
| `web-debug` | `wasm32-unknown-unknown` | `probex-step`, `rv32-breakpoint-step` (`default-features = false`) |

Key re-exports inside `src-tauri/src/lib.rs`:

```rust
pub(crate) use probex_cortex::cortex_flash;
pub(crate) use probex_cortex::cortex_patch;
#[cfg(test)]
pub(crate) use probex_cortex::debug_mcu;
pub(crate) use probex_step::{hpm_step, thumb_step};
```

`src-tauri/src/gdb_server/cortex_points.rs` is a thin async `Target` adapter calling
`probex_cortex::cortex_points` (inheriting `.pending` crash checks, Unix `0o600` backup files, and
NVMC `uncertain = true` tracking).

### Asset Paths Inside the Submodule

- FLM & catalog binaries: `<submodule>/assets/...`
- Attach scripts & build helpers: `<submodule>/tools/...`
- WCH series core table: `<submodule>/crates/probex-targets/wch-cores.tsv`
- WCH / RV32 flashloaders: `<submodule>/flashloader/...`

## Cargo Feature Reference

| Crate | Feature | Default | Purpose |
| :--- | :--- | :---: | :--- |
| `probex-cortex` | `catalog` | off | Enables DFP/XML/ZIP catalog parsing (`zip`, `roxmltree`). |
| `probex-cortex` | `bundled-catalog` | off | Embeds catalog assets and enables `development_boards`, `cortex_flash`, `cortex_patch`, and (non-`wasm32`) `cortex_points`. |
| `probex-cortex` | `test-support` | off | Exposes `cortex_patch::{check_download, debug_loader, page_admissions}` for consumer unit tests only. Never enable in production profiles. |
| `probex-core` | `hil-diagnostics` | off | Exposes narrow white-box `Session` hooks solely for `probex-transport-native`'s ignored HIL tests. |
| `probex-step` | `thumb` | on | Enables Cortex-M `thumb_step` with zero RV32/C dependencies. |
| `probex-step` | `rv32` | on | Enables `hpm_step` backed by `rv32-breakpoint-step`. |
| `probex-transport-native` | `usb-stop-trace` | off | Enables USB stop-timing trace instrumentation. |

## Direct DFP & `PackStore` Host Integration

Frontends (`probex-host-tools` and `probex-insight`) can load unmodified CMSIS `.pack` files,
`<PackStem>.probex-ext.json` sidecars, and self-contained ProbeX pack directories through
`probex_cortex::pack_store::PackStore` and `probex_cortex::profile::Profile`:

### Native Desktop / CLI / GDBServer (`probex-host-tools`, `probex-insight` Tauri)

```rust
use std::path::Path;
use probex_cortex::pack_store::PackStore;

// 1. Start from bundled catalog (or PackStore::empty()) and layer user packs directory
let mut store = PackStore::with_bundled();
store.load_path(Path::new("/path/to/user-packs"))?;

// 2. Feed structured DTOs to device picker / Tauri IPC
let devices = store.device_summaries();

// 3. Resolve a runnable Profile directly from the layered store (STM32H563ZITx is on AP 1)
let profile = store.profile("STM32H563ZITx", Some("STMicroelectronics"), None, Some(1))?;

// 4. Optional: query Ping-Pong / TrustZone / stack overrides for a selected bank
let ext = store.loader_extension(&profile.device().banks[0]);
```

`PackStore::catalog` is an `Arc<Catalog>`. Keep its clone with the current
selection. A later import leaves running sessions on their original catalog.
Use `Profile::exact` for the full picker key (vendor, part, core, processor, AP).
For requests that may omit fields, `Profile::from_selection` applies the
provided filters before checking for ambiguity. With a full picker key,
an absent processor selects an unnamed core.
`Profile::load_target` also resolves installed board IDs, names and aliases. It
uses AP to disambiguate profiles and allows a connection AP override on a
unique target. `Profile::load_with_ap` always requires a matching AP.

Use `Profile::bindings` for image routing. A GUI with an explicitly loaded
FLM or DFP sequence can use `Device::bind_flash` to keep its manual work area,
stack and script settings while applying the same routing constraints.

Native GDB servers use `gdb_flash::Profile` for erase geometry and the memory
map. Pass decoded erase and write packets to `gdb_flash::Transaction`. Call
`reject` on a packet error and `finish` at vFlashDone, then prepare the batch.

Native pack paths accept a single `.pack` or `.pdsc` file (with an optional
`<stem>.probex-ext.json` sidecar), a `pack.json` manifest, its directory or
a directory of packs. If importing a directory fails, the previous catalog
remains available.

### Browser WebUSB (`probex-insight` `web-cortex`, `wasm32-unknown-unknown`)

```rust
use probex_cortex::pack_store::PackStore;

// Drag-and-drop an unmodified .pack (and optional probex-ext.json) in the browser — zero FS I/O
let mut store = PackStore::with_bundled();
store.load_pack_bytes("Vendor.Family_DFP.pack", &pack_bytes, optional_ext_json)?;

let devices = store.device_summaries(); // Serialize straight to JS
let profile = store.profile("PartName", None, None, None)?;
```

## Standard Update Workflow

1. Make changes in `probex-backend` on a branch.
2. Run the verification suite (and `wasm32` checks if your default toolchain lacks that target):
   ```sh
   ./scripts/verify.sh
   ```
3. Push and merge into `probex-backend` `main`.
4. Update each consumer repository:
   ```sh
   # In probex-host-tools or probex-insight
   git -C <submodule-path> fetch origin main
   git -C <submodule-path> checkout --detach <commit-sha>
   git add <submodule-path>
   git commit -m "chore: bump probex-backend to <short-sha>"
   ```
5. Verify the consumer's CI passes (`cargo test`, `web-cortex`/`web-debug` WASM builds, and catalog
   checks).
6. Keep `probex-host-tools` and `probex-insight` pinned to the same `probex-backend` commit unless
   a staged migration explicitly requires otherwise.

## Optional SWO receiver

Use `Session::arm_swo_capabilities_with_rates()` for discovery. It returns
`Ok(None)` for unsupported or unavailable CAPS, `Some((caps, None))` for
legacy receivers and `Some((caps, Some(rates)))` for receivers with a complete
rate table. `Session::arm_swo_capabilities()` performs the same validation but
returns only CAPS. The low-level `arm_swo(SwoCommand::Capabilities)` reads
just the original 24-byte header. Never infer support from a model or version.

Both `Session::arm_swo(SwoCommand::Start { baud })` and
`Session::stream_swo(baud, receive)` check live CAPS before each eligible START.
Rates below 10,000 baud fail locally. A busy receiver or a request above
`caps.baud` fails before START. The streaming API maps unsupported or unavailable
CAPS to `Ok(None)`. Errors in advertised RATES or START always propagate.

### Optional SWO RATES query

Only CAPS body byte 2 bit 7 (`0x80`) advertises RATES. This bit is independent
of the sticky capture error flags. If clear, send no extra query. The legacy
maximum alone cannot exclude gaps. If set, send the read-only body
`[6, 0, 0, 0, 0]` on ARM tunnel `0x03`, opcode `0x11`. Decode the successful
reply with `probex_core::swo_baud::parse_rates(body, caps.baud)`. Pass the
standalone body without opcode, status or capture header.

| Byte offset | Little-endian field |
| --- | --- |
| 0–3 | Four bytes containing version 1, command 6, NRZ encoding 1 and count N (0–32) |
| 4 | `min_baud` (u32, at least 10,000) |
| 8 | `max_baud` (u32, must match CAPS) |
| 12 | `continuous_max_baud` (u32, zero for discrete-only) |
| 16 | `discrete_bauds` (N strictly increasing u32 values) |

The length must equal 16 + 4N. A nonzero continuous range includes both
endpoints. Discrete rates must be above that range. The union must cover
both advertised endpoints. Use `Rates::supports` to check exact membership.
For example, a receiver can accept 10,000–8,000,000 baud and 50,000,000 baud
while excluding 20,000,000 baud. A malformed or failed advertised query
blocks START. No result is reused across attempts.

A permitted rate is requested once without scanning, clamping or retrying.
The receiver may still reject it or report a different actual baud. A caller
using individual commands owns the capture until RELEASE, even if it cannot
use the returned rate.

For passive NRZ streaming, use `Session::stream_swo(baud, receive)`.
Keep the session exclusive. Stream chunks directly to storage and use one
`ItmDecoder` per recording for a live preview. Return `Ok(true)` to continue,
`Ok(false)` to stop (including on empty reads), or an I/O error to abort.
The callback still receives the frozen tail after stop. Only a successful
report confirms continuity and release. The receiver checks actual baud
(2% tolerance), flags, wrapping 32-bit wire offsets and tail length.

### Planning SWO rates without I/O

Use `probex_core::swo_baud::plan(Request)` with the requested baud and the
current CAPS maximum. Omit both target fields for passive reception. For a
known trace clock supply `trace_clock_hz` and the inclusive `max_divisor`
together. Neither the CPU clock nor the SWD clock implies the trace clock.
The result preserves the request and leaves unknown rates unset. Planning
does not authorize target writes or guarantee firmware accepts a rate.

Supply `actual_baud` from START to recheck the plan before any target setup.
The closest feasible clock/divisor rate and the receiver must each be within
2% of the request. The receiver must also be within 2% of the exact target
rate. Only the returned `target_baud` is rounded. At 8 Mbaud a 120 MHz trace
clock uses divisor 15 (ACPR 14). A 100 MHz clock has no suitable divisor.
An individual START still owns the receiver if later planning fails. Release
it using the same session.

### Managed STM32F103ZE capture

Use a dedicated, idle control lease for `Session::preview_swo_target` and
`Session::stream_swo_target`. The latter revalidates the approved preview,
checks the actual baud and manages SWD AP0 configuration, capture and cleanup.
The caller must confirm the package, trace clock and PB3 for each attempt.
Discard approval on cancellation or failure. The streaming sink must accept
tail chunks after a stop request, just like `stream_swo`.

Clock drift stops capture but permits rollback on the same intact target.
Reset, uncertain reset status, changed identity or lost ownership block stale
writes. Disable TER before waiting for ITM BUSY. Recheck the full word before
writing and verify owned fields afterward. Independent field failures preserve
the gate and are reported along with capture and release failures. A successful
report with `trace_retained` means another consumer still needs TRCENA.

The daemon's `AttachControl` IPC request obtains a control tunnel without
selecting JTAG or attaching SWD. The proxy negotiates HELLO once. The client
owns pin cleanup, including the decision to avoid release after an uncertain
START. Older daemons require direct mode or an update.

### STM32F103ZE target planning

`probex_core::swo_target` computes register changes only. The caller must
verify STM32F103ZE (Cortex-M3, device 0x414, 512 KiB), SWD AP0, the live
session, write permission, explicit PB3 availability and an independently
provided trace clock. Use passive capture if any precondition is unknown.
Do not halt the core or change RCC, AFIO, DWT, TPR or the ITM lock.

1. Preview `plan_baud(request)` with no actual rate. Use a positive clock
   up to 72 MHz and an inclusive divisor limit up to 8192. Confirm the scope
   of the changes before starting the receiver. Recheck with the actual
   START rate before any target write. A different divisor is refused.
2. Use `trace_gate(demcr)` for the optional DEMCR.TRCENA edit. Do not trust
   TPIU zeros with the gate closed. Verify the gate, then read a fresh
   `Snapshot` and call `plan(request, snapshot)`. Failure at this point still
   requires undoing any gate edit. An external DAP may report LSR zero.
   Always verify writes and refuse a locked ITM.
3. Apply only the returned edits, in order, on the same target. Check the
   preimage before each write and record the attempt before sending it.
   Re-read the owned bits after each write. The last edit enables ITM with
   a nonzero trace bus ID. The application must emit privileged or otherwise
   permitted port 0 stimuli. Setup does not grant unprivileged access.
4. On failure or stop, walk the attempted edits in reverse, including the
   separate gate last. Call `restore(&edit, current, retain_trace)` with a
   fresh read. Skip unchanged values, never overwrite a conflict and never
   replay a snapshot after reconnect. Preserve TRCENA when shared. Coordinate
   STOP, drain and RELEASE with the receiver owner even when setup fails.

With 72 MHz and 2 Mbaud the divisor is 36 and ACPR is 35. A snapshot with
`demcr=0x01000000`, `devid=0x800` and all other words zero produces
DBGMCU_CR=0x20, TPIU_ACPR=35, TPIU_SPPR=2, ITM_TER=1 and ITM_TCR=0x10001.
An already bypassed formatter needs no edit. The TCR BUSY bit is never owned.

Register references include [ST RM0008, sections on DBGMCU and the TPIU](https://www.st.com/resource/en/reference_manual/rm0008-stm32f101xx-stm32f102xx-stm32f103xx-stm32f105xx-and-stm32f107xx-advanced-armbased-32bit-mcus-stmicroelectronics.pdf#page=1108)
and [Arm CMSIS Cortex-M3 definitions](https://github.com/ARM-software/CMSIS_6/blob/main/CMSIS/Core/Include/core_cm3.h).

### Selecting a link in Host Tools and Insight

Check the **selected mode** as well as the probe's advertised capabilities.
A six-interface probe can advertise both Arm SWD and JTAG at all times.
An SWO capability reply alone never authorizes reconfiguring a target.

| Mode | Target-side trace configuration | Probe-side SWO reception |
| --- | --- | --- |
| Idle, dedicated passive capture | None | After HELLO, query SWO directly. No SWD probe, JTAG selection or target discovery. |
| Connected Arm SWD | Only for a supported target, using its trace clock and selected NRZ rate | Use the same session. Start reception before enabling output or resuming the target. |
| Arm JTAG, RISC-V JTAG or cJTAG | Disable SWD-only and SWO configuration actions | Disable capture, including scripts and automatic restart. Keep existing recordings readable. |
| Switching, disconnected or unknown ownership | Block target writes | Do not start a new capture. |

For interactive SWD use the individual `Session::arm_swo` commands. Serialize
them with SWD transactions through one owner. A second HELLO can release the
existing debug transport. The SWO bit rate follows the target trace clock and
prescaler, independently of SWCLK. USB/TCP arrival times do not establish
cycle-accurate correlation with SWD samples.

When switching to JTAG, block new work first. If the tool enabled target
trace, quiesce it while SWD is still attached. Stop the receiver, drain all
frozen bytes and wait for RELEASE before releasing SWD and attaching JTAG.
For `stream_swo`, request cancellation and await the result. For manual capture,
`Session::swo_capture_id()` stays set through STOP and failed RELEASE. Abort the
switch on cleanup failure. An explicit session reset can recover ownership
but cannot validate an incomplete trace. Never reset automatically to force
a switch. Recheck mode and probe identity after each asynchronous transition.
Do not silently restart a previous recording on reconnect.

Apply the same checks to UI controls, command handlers and raw frame paths.
The typed session checks local ownership only. Raw tunnel clients and other
processes still require firmware-side pin arbitration.

## Explicit secondary startup

Enable the `probex-cortex` feature `catalog`. Resolve the exact part and
processor from a trusted PDSC or pack. Loading a plan has no target I/O.
Only offer the action if the application has identified the board, checked
the image and obtained exclusive control of secondary boot with the primary.
Use a dedicated DP0 attachment with `plan.controller_ap()` and
`plan.memory_ap()` outside a download or
existing debug view. Keep ordinary attach and core selection independent.

```rust
let plan = probex_cortex::SecondaryStart::load(pack_path, part, processor)?;
arm.start_secondary(&plan, confirmed_vector_base, report)?;
let peer = plan.peer_ap();
```

The vector base must already be configured, nonzero and aligned to at
least 128 bytes. The scripts compare the configured base and check the
initial stack pointer and Thumb reset vector. The caller remains responsible
for image integrity, required alignment, memory permissions and boot policy.

| Pack | Processor | Release operation |
|---|---|---|
| Renesas RA_DFP, dual-core RA8P1 | CPU1 (AP2) | Check CPU0 active, CPU1 inactive, CPUWAIT clear and INITVTOR. Issue one 16-bit activation request and poll ACT with a bound. |
| NXP MCXN947_DFP | cm33_core1 (AP1) | Check held reset and CPBOOT. Invoke the selected DFP ResetProcessor and verify CPUCTRL. |
| Infineon CAT1A_DFP or PSoC6_DFP, CY8C62xA | Cortex-M4 (AP2) | Use Cortex-M0+ on AP1 and system memory on AP0. Check silicon identity, 1 KiB aligned vector and settled off or reset state. Request power once and verify completion. |

All profiles require the described APv1 topology and MEM-AP register access. RA8P1
and MCXN947 also require authorized Secure access on AP0. Unrecognized routes and
older probes lacking these capabilities cannot start a peer. Normal APv2
and legacy debug paths remain available. The operation scopes CSW ownership
and never writes a boot vector. Success confirms release at the controller.
Verify the application independently before assuming it has initialized.
After a timeout, cancellation or communication error, inspect the target
state before any further action. A release can already have taken effect.

For the built-in PSoC 6 ROM loader, download through AP1 with AP0 memory
access. Leave an off or reset M4 alone. Reject retention and uncertain
power states. For an enabled M4 use the common peer halt policy, including
on legacy firmware with classic AP access. Resume only an owned stop on
success or failure before mutation. After a failed mutation leave the peer
halted for inspection. A controller reset can change both cores independently.
