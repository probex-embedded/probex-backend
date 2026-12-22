# HPM XPI NOR Flashloader

See [device support, Flash bank selection and XPI1](../docs/flash-support.md).

[English](README.md) | [简体中文](README.zh-CN.md) · [← Host Tools](../README.md)

Target-resident XPI NOR flash programming subsystem shared across `probex-core`, `probex-cli`, `probex-gdbserver`, and `probex-mcp`.

![HPM XPI NOR Flashloader Architecture](flashloader-architecture.svg)

## Responsibility Split (Three Layers)

1. **Host (`probex-core` / `probex-gdbserver` / `probex-cli` / `probex-mcp`)**: Target manifest selection, ELF/HEX/BIN image parsing, sparse sector coalescing, ILM/register backup and restoration, fail-closed blank verification, checksum verification, rollback journaling, and transaction policy.
2. **Probe Firmware**: Target-neutral USB V2.0 transfers (JTAG / cJTAG SBA memory access, RISC-V abstract register access, and halt/resume control). Probe firmware contains **no** SoC-specific XPI logic.
3. **Target RAM Loader (`unified/hpm_xpi_flash.bin`)**: Position-independent RV32 loader running out of target Core-0 ILM that calls HPMicro BootROM XPI NOR routines, synchronizes caches, and signals completion via `ebreak`.

## Directory Layout

| Path | Contents |
|---|---|
| [`unified/`](unified/) | Single shared position-independent loader source ([`loader.c`](unified/loader.c), [`func_table.S`](unified/func_table.S), [`CMakeLists.txt`](unified/CMakeLists.txt)), compiled image (`hpm_xpi_flash.bin`, **4,176 B**), and SoC runtime manifests ([English](unified/README.md) · [简体中文](unified/README.zh-CN.md)) |
| [`unified/manifests/`](unified/manifests/) | Runtime target data for [`hpm5151.json`](unified/manifests/hpm5151.json), [`hpm6880.json`](unified/manifests/hpm6880.json), and [`hpm6p81.json`](unified/manifests/hpm6p81.json) (same binary, per-SoC XPI base and flash option words) |
| [`include/`](include/) | Shared C ABI headers between host and target loaders (see below) |
| [`runtime/`](runtime/) | Tiny XIP/flash-breakpoint helper image ([`hpm_tiny_flash.bin`](runtime/hpm_tiny_flash.bin), **646 B**) and [`manifest.json`](runtime/manifest.json) |
| [`targets/`](targets/) | Per-target documentation and qualification notes for [HPM5151](targets/hpm5151/README.md), [HPM6880](targets/hpm6880/README.md), and [HPM6P81](targets/hpm6p81/README.md) |

## ABI & Header Reference (`include/`)

| Header | Purpose |
|---|---|
| [`probex_flashloader_abi.h`](include/probex_flashloader_abi.h) | Generic 160-byte mailbox layout (`magic = 0x414C4650` `"PFLA"`), commands, status codes, and digest modes (`CRC-32/ISO-HDLC`, `SHA-256`, strict compare) |
| [`probex_flashloader_pipeline.h`](include/probex_flashloader_pipeline.h) | 64-byte two-slot ping-pong control block (`magic = 0x474E4950` `"PING"`) enabling concurrent SBA slot upload while BootROM programs the alternate slot |
| [`probex_flashloader_compression.h`](include/probex_flashloader_compression.h) | 80-byte compressed ping-pong control block (`magic = 0x43504950` `"CPIP"`) supporting Raw (`0`), PackBits (`1`), and LZ4-Block (`2`) decoding |
| [`probex_flashloader_erase.h`](include/probex_flashloader_erase.h) | Shared complete-block erase check helper (`probex_flashloader_has_complete_block`) |
| [`probex_flashloader_runtime.h`](include/probex_flashloader_runtime.h) | 304-byte runtime export ABI (`magic = 0x31585046` `"FPX1"`) exposing ROM version, XPI/channel/hybrid metadata, BootROM function pointers, and the 256-byte `nor_config` |

## Target Call Contract & Memory Safety

When executing a loader operation, `probex-core` (`session/flashloader/mod.rs` and `session/flash.rs`):

1. **Verifies image integrity**: Computes SHA-256 of the binary against the manifest (`2293508c0693867bcba9170ac9d3fd10bee033082cf8e635ef52334fb6d71fdf` for `hpm_xpi_flash.bin`).
2. **Preserves target state**: Halts Hart 0, backs up the borrowed `0x00000000..0x000050A0` (**20,640 B**) ILM region (loader + workspace + stack), and saves modified GPRs / `dpc` / `mstatus` / `fcsr`.
3. **Executes via `jal` + `ebreak` table**:
   - Writes function arguments to `a0..a7` (`0x100A..0x1011`).
   - Sets `ra` (`0x1001`) to the entry's `completion_offset` (the `ebreak` instruction immediately following `jal <fn>`).
   - Sets `sp` (`0x1002`) to `0x00005090` and `dpc` (`0x07B1`) to the function's entry offset.
   - Resumes the hart and waits for Debug Mode halt at the `ebreak`, then reads the return code from `a0`.
4. **Cleans up & restores**: Invokes mandatory `flash_deinit` (`0x24`) so the loader invalidates stale caches and restores `mcache_ctl` (plus `mstatus.FS`/`fcsr` on HPM6200 BootROM `0x56010000`), then writes back the saved ILM bytes and CPU registers.

> [!NOTE]
> The GDB server (`probex-gdbserver`) and `.hpscript` targets supply flash parameters via `PROBEX_ConfigureFlash(base, controller, header, option0, option1)`. The host driver validates these parameters before dispatching flash operations through `probex-core`.

## Bundled Binaries & Verification

```text
unified/hpm_xpi_flash.bin   4,176 bytes   sha256: 2293508c0693867bcba9170ac9d3fd10bee033082cf8e635ef52334fb6d71fdf
runtime/hpm_tiny_flash.bin    646 bytes   sha256: 6a48c533ecbd7333d12004eebcf9c118cb899531647d74283c647006928204c1
```

See [unified/README.md](unified/README.md) for the complete function table, ISA constraints (`rv32imafc_zicsr_zifencei`, zero B-extension instructions), and CMake rebuild instructions.
