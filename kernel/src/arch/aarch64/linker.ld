OUTPUT_ARCH(aarch64)
ENTRY(_start)

SECTIONS {
    . = 0;
    .text : {
        KEEP(*(.text.boot))
        KEEP(*(.text.vectors))
        *(.text .text.*)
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
    .data : { *(.data .data.* .got .got.*) }
    .dynamic : { *(.dynamic) }
    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16384);
        __user_pages = .;
        . += 0x200000;
        __bss_end = .;
        . = ALIGN(16384);
        . += 0x40000;
        __stack_top = .;
        __page_tables = .;
        . += 0x100000;
        __page_tables_end = .;
        __heap_start = .;
        . += 0x800000;
        . = ALIGN(16384);
        __image_end = .;
    }
    /DISCARD/ : { *(.eh_frame* .comment .note.*) }
}
