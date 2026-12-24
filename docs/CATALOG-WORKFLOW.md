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
    ├── pack.json                               # PackManifest (id, vendor, version, pdsc, extensions)
    ├── probex-ext.json                         # ProbexExtension (overlays, loader_overrides, boards)
    ├── AcmeSemi.ACME32_DFP.pdsc                # Optional bundled/clean-room PDSC
    └── attach.hpscript                         # Optional pack-local scripts
```

## Runtime Layering Order

`PackStore` overlays packs deterministically:
`User / Local Pack Directory` > `ProbeX Enhancement Pack` > `Bundled Base Catalog`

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
  validate --errors-only
```
