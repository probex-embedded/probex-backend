# AG32 Code Flash Loader (`flashloader/ag32`)

Minimal, position-independent pure-RV32I (`< 1 KiB`) target-side flashloader for AG32 / AGRV2K (`AG32VF303` and `AG32VF407`).

## Entry Table (`load_address = 0x2000_0000`)

| Offset | Entry | Signature |
| :--- | :--- | :--- |
| `0x00` | `init` | `(flash_base, size, device_id) -> status` |
| `0x04` | `erase` | `(flash_base, offset, length) -> status` (4 KiB sector erase only) |
| `0x08` | `program` | `(flash_base, offset, data_ptr, length) -> status` (256 B page `FASTPG`) |
| `0x0c` | `read` | `(flash_base, data_ptr, offset, length) -> status` |
| `0x10` | `get_info` | `(flash_base, info_words_ptr) -> status` |
| `0x14` | `deinit` | `() -> status` (`fence.i` + lock + XIP dummy read) |
| `0x18` | `verify_checksum` | `(flash_base, offset, length, crc32_out_ptr) -> status` (IEEE CRC-32 `0xEDB88320`) |
| `0x1c` | completion `ebreak` | `0x00100073` |

## Safety Invariants

- **No chip erase (`MER`)**: `EraseChip` is deliberately omitted from both the entry table and the C implementation.
- **Read-protection guard**: Rejects any flash operation when `FLASH_OBR (0x4000_101C) & RDPRT (bit 1) != 0`.
- **FPGA bitstream protection**: Hard-caps all flash accesses to `[0x8000_0000, 0x800E_7000)` (`924 KiB` max on `AG32VF407`, `256 KiB` on `AG32VF303`).
- **HSI boost**: When running on HSI (`(CLK_CNTL 0x0300_000C & 0x3) == 0`), boosts HSI (`*(0x0300_0018) |= 0xF`) during `init`.

## Reproducible Build

```bash
./build.sh riscv64-unknown-elf
```

or on Windows PowerShell:

```powershell
.\build.ps1
```
