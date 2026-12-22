/* SPDX-License-Identifier: BSD-3-Clause */
ENTRY(Init)
SECTIONS
{
    PrgCode 0 : {
        KEEP(*(.text.Init .text.UnInit .text.EraseSector .text.ProgramPage .text.BlankCheck))
        KEEP(*(.text.ProbeXCheckRange .text.Verify))
        *(.text .text.* .rodata .rodata.*)
    }
    PrgData : { KEEP(*(.probex_static)) }
    FlashDescription : { KEEP(*(.flash_device)) }
    /DISCARD/ : { *(.ARM.exidx* .ARM.extab* .comment .note* .eh_frame .debug_* .zdebug_*) }
}
