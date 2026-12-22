# GD32VF103 main Flashloader

The RV32 image runs from `0x20000000` and borrows 6 KiB of SRAM for its code, one 1 KiB sector buffer, and a stack. ProbeX checks the two-TAP JTAG chain and the Flash/SRAM density word before borrowing SRAM. The loader checks the same density word and protects access to the main Flash range starting at `0x08000000`. It uses 1 KiB page erase and 32-bit word programming, checks read and write protection, and restores `FMC_CTL` on deinitialization. [GD32VF103 user manual](https://www.gd32mcu.com/data/documents/userManual/GD32VF103_User_Manual_Rev1.9.pdf#page=32)

From `.`, regenerate `gd32vf103/code_flash.bin` with the xPack RISC-V GCC 15.2.0-1 toolchain and run the positive host-register model as follows.

```sh
bash flashloader/rv32-code-flash/build.sh /path/to/riscv-none-elf "$PWD/flashloader/gd32vf103"
tmp=$(mktemp -d)
gcc -std=c11 -Wall -Wextra -Werror -DPROBEX_GD32VF103_FMC_MODEL \
  flashloader/gd32vf103/code_flash.c flashloader/gd32vf103/fmc_model_test.c \
  -o "$tmp/fmc-model"
"$tmp/fmc-model"
rm -rf -- "$tmp"
```
