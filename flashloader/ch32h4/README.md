# ProbeX CH32H417 Code Flashloader

`code_flash.bin` runs from Shared SRAM (`0x20100000`) on the dual-core CH32H417 (QingKe V3F + V5F). The host verifies the electronic chip ID (`0x1ffff704`) before uploading it. The loader exports init, erase, program, read, geometry, and deinit through the shared RV32 entry table (`../rv32-code-flash/entry.S`).

It bounds all erase and program calls to dual-bank 960 KiB Code Flash (`FLASH_CFGR0.DBMODE = 1`), disables Flash enhance mode (`ACTLR.EHMOD` + `CTLR.RSENACT`) when active before modifying Flash, supports 8 KiB sector erase and 256-byte fast page programming with `fence` barriers, and restores `ACTLR`, `CTLR`, and `ADDR` in `deinit`.

The machine code uses the RV32 integer ABI. To reproduce the bundled image with the same RISC-V GCC build, run `bash build.sh /path/to/riscv32-unknown-elf`. The image SHA-256 and call ABI are checked in `probex-core/src/session/flashloader/wch.rs` and `probex-flash-meta/src/manifest.rs`.

The driver follows the Flash controller register layout and programming sequence documented in the [CH32H417 Reference Manual](https://www.wch.cn/downloads/CH32H417RM_PDF.html).
