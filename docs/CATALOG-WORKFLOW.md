# Device Catalog Architecture & Workflow

This document defines the unified device catalog schema, directory layout, and maintenance workflow for `probex-backend`.

## Four-Layer Entity Model

The catalog schema lives in `probex-targets::catalog` (Layer 1, pure data + validation, `wasm32`-compatible) and separates four orthogonal concerns:

1. **`LoaderSpec`** — Reusable Flash loader contract (independent of specific parts):
   - **Addressing**: `SingleWindow` vs `MultiSegment { reinit_per_segment, max_segments }`.
   - **RAM Layout**: `Relocatable`, `Pinned { base, buffer, stack, stack_size }`, or `Fixed { trap, buffer, stack, ... }`.
   - **Stack & Work RAM**: `StackPolicy` (`Default` / `Minimum(n)` / `Required(n)`) and `WorkRamPolicy` (`AnyWorkRam` / `MustUseDeclared` / `RequiredTag(tag)`).
   - **Buffering (Optional Ping-Pong)**: `ping_pong: Option<PingPongSpec>` declares optional double-buffer fast programming (`slot_bytes`, `min_work_ram_bytes`, `second_buffer_addr`, `concurrent_sba_upload`). When absent (or RAM is insufficient), the runtime falls back to synchronous single-buffer programming.
   - **ARMv8-M / ARMv8.1-M TrustZone**: `TrustZonePolicy { target_state, ownership, ap_view }` binds distinct loaders, work RAM aliases, and MEM-AP security views for `TZEN=0` (Disabled), `TZEN=1` Secure, and `TZEN=1` Non-Secure.
   - **Lifecycle & Safety**: `LoaderOps` (`has_uninit`, `has_verify`, `has_blank_check`, `has_check_range`) and `LoaderLifecycle` (`setup_hooks`, `teardown_hooks`, `post_program`, `in_session_safe`).

2. **`ScriptSpec`** — Reusable `.hpscript` contract:
   - Standardized lifecycle hooks (`PortSetup`, `AttachSetup`, `Reset`, `FlashSetup`, `FlashEraseSetup/Done`, `FlashProgramSetup/Done`, `FlashInit/Uninit`, `DebugFlashCheck`, `DisconnectTeardown`).
   - Strongly typed `parameters` (`U32`, `Bool`, `String`) — never string-concatenate script source at runtime.
   - Explicit `side_effects` (`wipes_ram`, `resets_core`, `changes_clock`, `safe_while_attached`) and SPDX provenance.

3. **`DeviceSpec`** — Unified target profile (Cortex-M & RV32):
   - Unified `memory_regions` (`Flash`, `Ram`, `Rom`, `Peripheral`) with `alias_of`, `security`, `cpu_cache`, `sba_aliases`, `gdb_exposed` (forbidden on peripherals), `loader_work_ram`, and hardware `tags` (e.g. `dtcm`, `non-ecc`).
   - `flash_banks` linking address window(s) to a `LoaderSpec`, with optional `work_ram`, `stack_bytes`, `trustzone`, `setup_hooks`, `teardown_hooks`, `work_exclusions`, and `erase_exclusions`.
   - `provenance` trace recording upstream sources and every applied `OverlayRule`.

4. **`BoardSpec`** — Pure composition layer (`catalog/boards.json`):
   - References `part_refs`, explicit `program_core` (for multi-core kits), `boot_bases`, `allowed_banks`, `external_banks`, and optional `script_override`.

## Directory Layout

- `catalog/boards.json` — Single structured manifest for all Cortex-M development boards (replaces legacy `development-boards.tsv` and `nxp-development-boards.tsv`).
- `catalog/overlays/*.json` — Declarative `OverlayRule` files applied at `bundled` and/or `external-pack` stages.
- `crates/probex-cortex/src/bundled_assets.rs` — Unified FLM asset registry (`Origin::Asset(u16)`).
- `crates/probex-targets/src/catalog/` — Pure schema, static validator (`validate`), overlay engine (`overlay`), and `explain` formatter.
- `crates/probex-cortex/src/bin/probex-catalog.rs` — Offline catalog CLI.

## Standard Maintenance Workflow

```bash
# 0. Inspect a new upstream CMSIS DFP (.pack) before onboarding
cargo run -p probex-cortex --features bundled-catalog --bin probex-catalog -- \
  inspect-dfp /path/to/Vendor.Family_DFP.pack --explain <PartName> --export /tmp/dfp.json

# 1. Inspect catalog summary & health
cargo run -p probex-cortex --features bundled-catalog --bin probex-catalog -- stats

# 2. Validate all static invariants (enforced by ./scripts/verify.sh)
cargo run -p probex-cortex --features bundled-catalog --bin probex-catalog -- validate

# 3. Inspect resolved Memory Map, Flash Banks, TrustZone, Ping-Pong, Lifecycle & Provenance
cargo run -p probex-cortex --features bundled-catalog --bin probex-catalog -- explain GD32W515PIQ6
cargo run -p probex-cortex --features bundled-catalog --bin probex-catalog -- explain hpm6750evk2

# 4. Compile & regression-diff against a saved baseline snapshot
cargo run -p probex-cortex --features bundled-catalog --bin probex-catalog -- compile /tmp/catalog.json
cargo run -p probex-cortex --features bundled-catalog --bin probex-catalog -- compile /tmp/catalog-new.json --check-against /tmp/catalog.json
```

### Adding a New Device / Board / Loader

1. **New bundled FLM**: Place the binary under `assets/<family>/` and add one entry to `ASSETS` in `crates/probex-cortex/src/bundled_assets.rs` — do **not** add new `Origin` enum variants.
2. **Metadata fixes / tags / stack / TrustZone / Ping-Pong overrides**: Add a declarative `OverlayRule` under `catalog/overlays/` with `stages: ["bundled", "external-pack"]` when it also fixes upstream CMSIS `.pack` bugs.
3. **New development board**: Add one JSON entry to `catalog/boards.json` (set `program_core` explicitly for multi-core boards).
4. **Verify**: Run `probex-catalog validate`, `probex-catalog explain <part-or-board>`, and `./scripts/verify.sh`.
