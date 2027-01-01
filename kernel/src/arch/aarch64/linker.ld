OUTPUT_ARCH(aarch64)
ENTRY(_start)

SECTIONS {
    . = 0;
    .text : {
        __guard_bottom = .;
        KEEP(*(.text.boot))
        KEEP(*(.text.vectors))
        *(.text .text.*)
        __guard_top = .;
    }
    . = ALIGN(16384);
    __text_end = .;
    .rodata : { *(.rodata .rodata.*) }
    .dynsym : { *(.dynsym) }
    .dynstr : { *(.dynstr) }
    .gnu.hash : { *(.gnu.hash) }
    .hash : { *(.hash) }
    .rela.dyn : ALIGN(8) {
        __rela_start = .;
        *(.rela.dyn)
        __rela_end = .;
    }
    . = ALIGN(16384);
    __rw_start = .;
    /* Everything with pointers, which boot.S relocates in place. */
    .data : {
        *(.data .data.* .got .got.*)
        . = ALIGN(8);
        __next_sites_start = .;
        KEEP(*(.next.sites))
        __next_sites_end = .;
    }
    .dynamic : { *(.dynamic) }
    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __bss_end = .;
        . = ALIGN(16384);
        /* Reports an overflow of the real stack. */
        . += 0x8000;
        __emergency_stack_top = .;
        __stack_guard = .;
        . += 0x4000;
        __stack_bottom = .;
        . += 0x100000;
        __stack_top = .;
        __page_tables = .;
        . += 0x200000;
        __page_tables_end = .;
        __image_end = .;
    }
    /DISCARD/ : { *(.eh_frame* .comment .note.*) }
}
