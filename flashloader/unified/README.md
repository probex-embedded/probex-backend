# Unified HPM XPI NOR Flashloader

[English](README.md) | [简体中文](README.zh-CN.md) · [← Flashloader Overview](../README.md)

Single position-independent RV32 XPI NOR loader (`hpm_xpi_flash.bin`) shared across all supported HPMicro SoCs. Board-specific Flash base addresses, XPI controller base addresses, and option words are supplied dynamically at `flash_init` time rather than compiled into separate per-board binaries.

## Function Table ([`func_table.S`](func_table.S))

Each slot in `.func_table` is a 4-byte `jal <fn>` immediately followed by a 2-byte compressed `c.ebreak` (**6-byte stride**). The host sets `ra` to `entry + 0x04` and treats `ebreak` halt as completion.

| Entry Offset | Completion Offset | Symbol ([`loader.c`](loader.c)) | Role |
|---:|---:|---|---|
| `0x00` | `0x04` | `flash_init(flash_base, header, opt0, opt1, xpi_base)` | Save/writeback/disable D-cache, configure XPI NOR, normalize clock |
| `0x06` | `0x0A` | `flash_erase(flash_base, addr, size)` | Sector prefix + BootROM block erase + trailing sector suffix |
| `0x0C` | `0x10` | `flash_program(flash_base, addr, data_ptr, size)` | Serial BootROM programming from RAM workspace |
| `0x12` | `0x16` | `flash_read(flash_base, addr, out_ptr, size)` | Read flash range via BootROM XPI NOR API |
| `0x18` | `0x1C` | `flash_get_info(flash_base, info_out)` | Write 16-byte `hpm_flash_info_t` (total, page, sector, block sizes) |
| `0x1E` | `0x22` | `flash_erase_chip(flash_base)` | Full-chip erase (`rom_xpi_nor_erase_chip`) |
| `0x24` | `0x28` | `flash_deinit()` | Mandatory cleanup: invalidate stale caches & restore `mcache_ctl` / FPU workaround state |
| `0x2A` | `0x2E` | `flash_verify_checksum(flash_base, addr, size, crc_out)` | Compute reflected CRC-32/ISO-HDLC (`0xEDB88320`, init/xor `0xFFFFFFFF`) locally on target |
| `0x30` | `0x34` | `flash_program_ping_pong(...)` | Two-buffer asynchronous A/B sector programming ([`probex_flashloader_pipeline.h`](../include/probex_flashloader_pipeline.h)) |
| `0x36` | `0x3A` | `flash_program_ping_pong_compressed(...)` | Two-buffer Raw / PackBits / LZ4-block sector programming ([`probex_flashloader_compression.h`](../include/probex_flashloader_compression.h)) |
| `0x3C` | `0x40` | `flash_recover_erase(...)` | Wait-busy candidate entry (diagnostic only; not a full BootROM interrupt recovery contract) |
| `0x42` | `0x46` | `flash_read_jedec_id(...)` | Read JEDEC ID (`0x9F`) / UID (`0x4B` / `0x90`) in extended SPI mode and restore XPI config |
| `0x48` | `0x4C` | `flash_read_sfdp(...)` | Issue SPI `0x5A` + 24-bit address + 8 dummy clocks and restore XPI config |
| `0x4E` | `0x52` | `flash_export_runtime(out, capacity)` | Export 304-byte [`probex_flash_runtime_t`](../include/probex_flashloader_runtime.h) snapshot |

## Memory Map (Target Core-0 ILM, 20,640 B)

```text
0x00000000 .. 0x00001050   4,176 B   hpm_xpi_flash.bin (PIC executable + .flash_algo.data)
0x00001050 .. 0x000040E0  12,432 B   Shared workspace (0x3090 B)
                                       Compressed layout: 80 B ctrl + 2×4,128 B slots + 4,096 B decode
0x000040E0 .. 0x000050A0   4,032 B   Stack (0x0FC0 B, initial sp = 0x00005090)
```

## Bundled Manifests (`manifests/`)

| Manifest | Target / Board | `expected_idcode` | `xpi_base` | `config_header` / `option0` / `option1` |
|---|---|---|---|---|
| [`manifests/hpm5151.json`](manifests/hpm5151.json) | `HPM5151` / `hpm5100evk` | `0x1000563d` | `0xF00E0000` | `0xFCF90002` / `0x5` / `0x1000` |
| [`manifests/hpm6880.json`](manifests/hpm6880.json) | `HPM6880` / `hpm6800evk` | `0x1000563d` | `0xF3000000` | `0xFCF90001` / `0x7` / `0x0` |
| [`manifests/hpm6p81.json`](manifests/hpm6p81.json) | `HPM6P81` / `hpm6p00evk` | `0x1000563d` | `0xF3000000` | `0xFCF90001` / `0x5` / `0x0` |

## Build & ISA Constraints

[`CMakeLists.txt`](CMakeLists.txt) compiles with `hpm5100evk` as the SDK build environment and enforces:
- `-fpic -Os -march=rv32imafc_zicsr_zifencei` and `-mabi=ilp32f`
- **No RISC-V B-extension (`Zba`, `Zbb`, `Zbc`, `Zbs`) instructions**, ensuring compatibility across all HPM D25/D45 cores

```sh
HPM_SDK_TOOLCHAIN_VARIANT=gcc \
GNURISCV_TOOLCHAIN_PATH=/path/to/riscv-toolchain \
cmake -S ./flashloader/unified -B build/unified-flashloader \
  -DBOARD=hpm5100evk -DHPM_BUILD_TYPE=ram -DHPM_SDK_BASE=/path/to/hpm_sdk
cmake --build build/unified-flashloader -j
```

> [!IMPORTANT]
> Checked-in [`hpm_xpi_flash.bin`](hpm_xpi_flash.bin) (`sha256: 2293508c0693867bcba9170ac9d3fd10bee033082cf8e635ef52334fb6d71fdf`) and `manifests/*.json` must match byte-for-byte; `probex-core` tests verify the digest before any target execution. Do not replace the checked-in image without auditing ISA instructions (`rv32imafc_zicsr_zifencei`, zero B-ext mnemonics) and updating the manifest digests together.
