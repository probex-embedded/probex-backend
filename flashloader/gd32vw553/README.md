# GD32VW553 main Flash · offline preview

This RV32 SRAM loader has passed instruction-level emulation and host-side tests. Physical timing, reset behavior, I-cache coherency, radio activity and software-started watchdogs remain unverified. Keep the bootloader, NVDS, calibration and application partitions separate. The loader cannot infer the board's partition table.

## Selection and limits

Select the exact marking. Both package letters (H, K) and temperature grades (6, 7) are supported. See the [vendor ordering table](https://www.gd32mcu.com/data/documents/datasheet/GD32VW553xx%20Datasheet_Rev1.6.pdf#page=75). The shared DTM ID 0x10307a6d cannot confirm density. The [GD32VW55x user manual, Rev. 1.7](https://www.gd32mcu.com/data/documents/userManual/GD32VW55x_User_Manual_Rev1.7.pdf) documents the memory map, FMC, eFuse shadows and watchdog in chapters 1, 2, 3 and 13. Its revision history records removal of the electronic signature section. This implementation avoids the GD32VF103 density address.

| Suffix | Capacity | Accepted physical addresses |
| --- | --- | --- |
| IQ6, IQ7 | 2 MiB | 0x08000000–0x081fffff |
| MQ6, MQ7 | 4 MiB | 0x08000000–0x083fffff |

- JTAG and cJTAG use hart 0. Before borrowing SRAM the host checks the DTM, read protection and hardware watchdog selection. The loader rejects a busy timeout, conflicting FMC modes, read protection, hardware watchdog, enabled Flash encryption or an active offset mapping.
- Only the requested 4 KiB pages may be erased. The host checks protection across each complete contiguous request before erasing, and the loader checks again. Separate segments can succeed or fail independently. A failed operation may already have changed Flash.
- The host preserves partial-page edges and verifies all reconstructed bytes. GDB explicit erases define whole pages with 0xff in unwritten gaps. The loader programs blank 32-bit words and skips 0xffffffff. There is no mass-erase command, option-byte programming, protection removal or eFuse write.
- The [specified typical times](https://www.gd32mcu.com/data/documents/datasheet/GD32VW553xx%20Datasheet_Rev1.6.pdf#page=54) are 1 ms per word and 100 ms per erase page. A full 4 MiB of nonblank words can take about 19 minutes before transport and verification. Avoid interrupting a download.

## SRAM and return codes

The host borrows 0x20000000–0x200023ff. Six 4-byte jumps at the base select init, erase, program, read, info and deinit. The return breakpoint is at +0x18. The 4 KiB transfer buffer starts at 0x20001000. The stack grows down from 0x20002400. After a confirmed halt and deinit, the host restores and verifies SRAM, fences instruction fetches and restores registers. A failed cleanup blocks resume.

The result in a0 is 0 for success, 1 for invalid arguments or controller state, 2 for timeout, 3 for protection or unsupported Flash view, 4 for a locked controller, 5 for missing completion, 6 for a nonblank destination and 7 for hardware watchdog mode.

## Reproduce offline

Run from the backend repository root. ProbeX host tools compile the copy under their third_party/probex-backend submodule. Keep their top-level flashloader mirror identical. The pinned image digest is in crates/probex-flash-meta/src/gd32vw553.rs. The emulator uses Python with unicorn==2.1.4. For the stalled-controller test it advances the poll counter to its last iteration while BUSY remains asserted.

```sh
out=$(mktemp -d)
prefix=/opt/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf
bash flashloader/rv32-code-flash/build.sh "$prefix" "$PWD/flashloader/gd32vw553" "$out/code_flash.bin"
cmp "$out/code_flash.bin" flashloader/gd32vw553/code_flash.bin
python3 -B flashloader/gd32vw553/rv32_test.py -v
cargo test --offline --locked -p probex-core -p probex-flash-meta -p probex-targets --lib gd32vw553
```
