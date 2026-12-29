/* SPDX-License-Identifier: BSD-3-Clause */
ENTRY(entries)
SECTIONS
{
    . = 0x20000000;
    .loader : {
        KEEP(*(.entries))
        *(.text .text.* .rodata .rodata.* .data .data.* .sdata .sdata.*)
        . = ALIGN(4);
        *(.bss .bss.* .sbss .sbss.* COMMON)
        . = ALIGN(4);
    }
    /DISCARD/ : { *(.comment .eh_frame .riscv.attributes .note.*) }
}
ASSERT(SIZEOF(.loader) < 0x400, "AG32 Code Flash loader must be smaller than 1 KiB")
