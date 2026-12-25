ENTRY(Init)
SECTIONS {
    PrgCode 0 : { *(.text*) *(.rodata*) }
    DevDscr : { *(.descriptor) }
    /DISCARD/ : { *(.comment*) *(.ARM.attributes) }
}
