# ProbeX WCH Code Flashloader

`code_flash.bin` runs from SRAM on CH32X315 and CH32V407. The host checks the electronic chip ID before uploading it. The loader exports init, erase, program, read, geometry and deinit through the entry table. It limits all erase and program calls to Code Flash and supports 4 KiB sector erase and 256-byte fast page programming. Init records CTLR and ADDR and deinit restores them.

The machine code uses the RV32 integer ABI. To reproduce the bundled image with the same RISC-V GCC build, run `bash build.sh /path/to/riscv32-unknown-elf`. The image SHA-256 and call ABI are checked in `probex-core/src/session/flashloader/wch.rs` and `manifest.rs`.

The two target drivers use the geometry and controller behavior documented in the reference manuals. [CH32X315/X305](https://github.com/openwch/ch32x315) · [CH32V407/V467](https://www.wch.cn/downloads/CH32V407RM_PDF.html)
