# Pluggable Pack & Direct-DFP Architecture

`probex-backend` uses a **self-contained, pluggable Pack model** modeled on CMSIS-Pack rather than a monolithic central vendor database.

## Core Principles

1. **Unmodified CMSIS `.pack` files work directly.**
   Drop any upstream `.pack` (or `.pdsc`) into a Pack Store directory (or pass `--dfp <file.pack>`). `probex-cortex` parses `.pdsc` memory maps, `.FLM` ELF loaders, `<sequences>`, and `<flashinfo>` directly.
2. **Thin `probex-ext.json` sidecars carry ProbeX-only capabilities.**
   Capabilities outside CMSIS-Pack—such as optional **ping-pong double-buffer** fast programming (`PingPongSpec`), explicit **ARMv8-M / ARMv8.1-M TrustZone** state & AP view policies (`TrustZonePolicy`), explicit **`stack_bytes`**, **setup/teardown lifecycle hooks**, or fixing broken vendor metadata—live in a small `<PackStem>.probex-ext.json` sidecar (or inside a self-contained ProbeX pack directory) without modifying upstream `.pack` files or engine Rust code.
3. **Self-contained ProbeX packs share the same layout.**
   ProbeX's own clean-room FLMs, custom attach scripts, and pack-local board definitions live in independent pack directories (`pack.json` + optional `probex-ext.json` + local `flm/` & `scripts/`), layered cleanly at runtime via `PackStore`.
4. **Never swallow loader or script errors.**
   `CatalogDocument` export surfaces FLM parse failures (`loader.parse_failed`), DFP sequence conversion failures (`script.convert_failed`), and script parse failures (`script.parse_failed`) as explicit diagnostics.

## Pack Directory Layout

```text
<packs-dir>/
├── Keil.STM32H5xx_DFP.2.3.1.pack               # Unmodified upstream CMSIS DFP
├── Keil.STM32H5xx_DFP.2.3.1.probex-ext.json    # Optional thin sidecar (TrustZone / Ping-Pong / stack)
└── probex-acme/                                # Self-contained ProbeX pack directory
    ├── pack.json                               # PackManifest (id, vendor, version, pdsc, extensions, boards)
    ├── probex-ext.json                         # ProbexExtension (overlays, loader_overrides, boards)
    ├── boards.json                             # Optional pack-local BoardSpec list (referenced by pack.json)
    ├── AcmeSemi.ACME32_DFP.pdsc                # Optional bundled/clean-room PDSC
    └── attach.hpscript                         # Optional pack-local scripts
```

## Runtime Layering Order

`PackStore` overlays packs deterministically:
`User / Local Pack Directory` > `ProbeX Enhancement Pack` > `Bundled Base Catalog`

## Runtime Enforcement

Each pack loads as a unit. If parsing a sidecar or applying an overlay fails,
previously loaded profiles remain available. Directory scans load entries in
sorted order. Earlier extensions also apply to matching profiles from later packs.
Profiles on different access ports (APs) remain distinct.

- Device and bank actions include `set-jtag-debug`, `add-memory-region`,
  `add-bank`, `replace-bank-by-loader`, `remove-bank-by-loader`,
  `override-bank-stack`, `set-bank-trust-zone` and `set-script`.
- Use a bank's declared ID or its display name to select it. A pack-defined
  runtime bank has one Flash window. Profile bindings honor `auto_program`,
  `physical_start`, `work_exclusions` and `erase_exclusions`.
- Loader overrides match FLM basenames case-insensitively. Later packs override
  individual fields. Stack size and TrustZone ownership affect runtime banks.
  `loader_extension()` exposes the merged loader policy. The host can inspect
  `device_summaries().ping_pong_declared` for declared double-buffer support.
- `export_document()` retains memory tags, script parameters and full TrustZone
  metadata. Work RAM policy, lifecycle and ping-pong metadata describe loader
  capabilities. The executor currently runs sequentially, so `ping_pong_available`
  is false even if parameters have been declared.
- Pack boards are available on `store.catalog.pack_boards` and resolve by ID,
  name or alias. The runtime selects installed banks using vendor, part,
  program core, boot bases and allowed bank IDs or loader names. Define new
  banks and scripts through overlays. Board-level `external_banks` and
  `script_override` remain descriptive metadata.
- File-based extensions resolve `set-script` paths relative to the pack directory.
  For `load_pack_bytes`, use a `.pack` containing the FLMs. A standalone in-memory
  PDSC cannot open neighboring files, and in-memory sidecars cannot load scripts.

### Bundled SRAM / Work-RAM Audit

- `catalog/overlays/nxp-work-ram.json` records loader-only i.MX RT work windows by part, core and AP. They stay out of the application SRAM map and have `gdb_exposed: false` in the export.
- `catalog_bundle::normalize_work_ram` keeps the largest contiguous intersection of the vendor work window and declared SRAM. A disjoint window remains unchanged for validation.
- `./scripts/verify.sh` runs `validate --strict`, so any catalog error or warning fails verification.

## CLI Workflow (`probex-catalog`)

```bash
# 1. Inspect an unmodified upstream CMSIS DFP (.pack)
cargo run -p probex-cortex --features bundled-catalog --bin probex-catalog -- \
  inspect-dfp /path/to/Vendor.Family_DFP.pack --explain <PartName>

# 2. Load and validate a Pack Store directory (unmodified .pack + sidecars + ProbeX packs)
cargo run -p probex-cortex --features bundled-catalog --bin probex-catalog -- \
  packs /path/to/packs-dir --validate --explain <PartName>

# 3. Validate the bundled catalog (enforced by ./scripts/verify.sh)
cargo run -p probex-cortex --features bundled-catalog --bin probex-catalog -- \
  validate --strict
```
