/* Static, position-independent image. No libc, dynamic linker or writable
 * globals. All persistent state comes from the kernel through the ABI. */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(next_entry)
SECTIONS {
    . = 0;
    .next : {
        LONG(0x5458454e)
        SHORT(1)
        SHORT(62)
        LONG(image_end)
        LONG(next_entry)
        KEEP(*(.next.meta))
        LONG(relocations)
        LONG(SIZEOF(.rela.dyn))
        end_header = .;
        *(.text .text.*)
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.* .got)
        . = ALIGN(8);
        relocations = .;
    }
    .rela.dyn : { *(.rela.dyn) }
    image_end = relocations + SIZEOF(.rela.dyn);
    /* Only the relative relocation table is needed from the PIE. */
    .dynsym : { *(.dynsym) }
    .gnu.hash : { *(.gnu.hash) }
    .hash : { *(.hash) }
    .dynstr : { *(.dynstr) }
    .dynamic : { *(.dynamic) }
    .unsupported : {
        *(.data* .bss* COMMON .got* .plt* .iplt* .igot* .tdata* .tbss* .rela.got .rela.iplt)
        *(.init_array* .fini_array* .ctors* .dtors*)
    }
    /DISCARD/ : { *(.comment .note* .eh_frame* .llvm_addrsig) }
    ASSERT(end_header == 64, "expected one NeXT module declaration")
    ASSERT(SIZEOF(.unsupported) == 0, "NeXT requires PIC and kernel-provided state")
    ASSERT(next_entry >= 64 && next_entry < SIZEOF(.next), "missing next_entry")
    ASSERT(!SIZEOF(.rela.dyn) || ADDR(.rela.dyn) == relocations, "unexpected relocation layout")
    ASSERT(image_end <= 65536, "NeXT v1 image exceeds 64 KiB")
}
