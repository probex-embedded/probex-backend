/* SPDX-License-Identifier: BSD-3-Clause */
ENTRY(entries)
SECTIONS
{
    . = 0x20100000;
    .loader : {
        KEEP(*(.entries))
        *(.text .text.* .rodata .rodata.* .data .data.* .sdata .sdata.*)
        . = ALIGN(4);
        *(.bss .bss.* .sbss .sbss.* COMMON)
        . = ALIGN(4);
    }
    /DISCARD/ : { *(.comment .eh_frame .riscv.attributes) }
}
ASSERT(SIZEOF(.loader) <= 0x1000, "CH32H4 Code Flash loader overlaps its workspace")
