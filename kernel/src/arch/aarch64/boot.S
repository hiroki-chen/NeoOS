// arm64 Image header. The bootloader supplies the physical FDT pointer in x0.
.equ OFFSET, 0xffff800000000000     // mm::OFFSET
.equ TCR0, 17 | 1 << 8 | 1 << 10 | 3 << 12 | 2 << 14
.equ TCR1, 17 << 16 | 1 << 24 | 1 << 26 | 3 << 28 | 1 << 30
.section .text.boot, "ax"
.global _start
_start:
    b       boot
    .long   0
    .quad   0x80000
    .quad   __image_end - _start
    .quad   0x8             // LE, unspecified granule, relocatable
    .quad   0, 0, 0
    .ascii  "ARM\x64"
    .long   0

boot:
    msr     daifset, #15
    mrs     x1, CurrentEL
    cmp     x1, #4
    b.eq    el1
    cmp     x1, #8
    b.ne    park
    // Apple cores implement HCR_EL2.E2H as RAO/WI. Keep the loader's value
    // instead of assuming that it can be cleared. With E2H set, SCTLR_EL1
    // names SCTLR_EL2 and the EL1 counter enables are bits 10 and 11.
    mrs     x3, hcr_el2
    and     x3, x3, #(1 << 34)
    mov     x2, #(1 << 31)  // HCR_EL2.RW, EL1 is AArch64
    orr     x2, x2, x3
    msr     hcr_el2, x2
    isb
    ldr     x4, =0x30d00800
    cbnz    x3, 1f
    mov     x2, #3
    msr     sctlr_el1, x4
    b       2f
1:  mov     x2, #(3 << 10)
    msr     S3_5_C1_C0_0, x4    // SCTLR_EL12
2:  msr     cnthctl_el2, x2
    msr     cntvoff_el2, xzr
    // EL1 reads its ID registers from here.
    mrs     x2, midr_el1
    msr     vpidr_el2, x2
    mrs     x2, mpidr_el1
    msr     vmpidr_el2, x2
    // Trap controls have no defined reset value. Clear the optional ones.
    mrs     x2, id_aa64mmfr0_el1
    ubfx    x2, x2, #56, #4
    cbz     x2, 4f              // FEAT_FGT
    msr     S3_4_C1_C1_4, xzr   // HFGRTR_EL2
    msr     S3_4_C1_C1_5, xzr   // HFGWTR_EL2
    msr     S3_4_C1_C1_6, xzr   // HFGITR_EL2
    msr     S3_4_C3_C1_4, xzr   // HDFGRTR_EL2
    msr     S3_4_C3_C1_5, xzr   // HDFGWTR_EL2
4:  mrs     x2, id_aa64mmfr1_el1
    ubfx    x2, x2, #40, #4
    cbz     x2, 4f              // FEAT_HCX
    msr     S3_4_C1_C2_2, xzr   // HCRX_EL2
4:  // A pending EL2 timer would reach EL1 as an interrupt without a handler.
    msr     cnthp_ctl_el2, xzr
    cbz     x3, 4f
    msr     S3_4_C14_C3_1, xzr  // CNTHV_CTL_EL2, part of VHE
4:  // Apple cores signal the EL1 timers as FIQs if VM_TMR_FIQ_ENA_EL2 allows
    // it. The M5 Pro locks both enables to one and makes any write undefined.
    mrs     x2, midr_el1
    ubfx    x2, x2, #24, #8
    cmp     x2, #0x61
    b.ne    4f
    mrs     x2, S3_5_C15_C1_3
    and     x4, x2, #3
    cmp     x4, #3
    b.eq    4f
    orr     x2, x2, #3
    msr     S3_5_C15_C1_3, x2
4:  // Let EL1 use the GIC system registers where the CPU has them.
    mrs     x2, id_aa64pfr0_el1
    ubfx    x2, x2, #24, #4
    cbz     x2, 3f
    mrs     x2, S3_4_C12_C9_5   // ICC_SRE_EL2
    orr     x2, x2, #1          // SRE
    orr     x2, x2, #8          // Enable
    msr     S3_4_C12_C9_5, x2
    isb
    mrs     x2, S3_4_C12_C9_5
    tbz     x2, #0, 3f
    msr     S3_4_C12_C11_0, xzr // ICH_HCR_EL2
3:
    adr     x2, el1
    msr     elr_el2, x2
    mov     x2, #0x3c5      // masked EL1h
    msr     spsr_el2, x2
    eret

el1:
    msr     spsel, #1
    lsr     x20, x1, #2     // initial exception level
    mov     x19, x0         // physical FDT address
    adrp    x2, __stack_top
    mov     sp, x2
    adrp    x2, vectors
    add     x2, x2, :lo12:vectors
    msr     vbar_el1, x2
    isb
    mov     x29, xzr

    // The image runs at its physical address until the MMU is on. Rust code
    // needs relocated pointers even for that first step.
    adrp    x6, _start
    tst     x6, #0x3fff     // sections are mapped in 16 KiB pages
    b.ne    park
    mov     x4, x6
    bl      relocate
    mov     x0, x19
    bl      arm_early       // build the page tables
    cbz     x0, park
    mov     x21, x0

    // MAIR: write-back, Device-nGnRnE and uncached normal memory.
    // TCR: 47-bit halves, 16 KiB pages, WBWA inner shareable walks. Without
    // FEAT_LPA2 this granule is limited to 48-bit physical addresses.
    ldr     x2, =0x4400ff
    msr     mair_el1, x2
    mrs     x3, id_aa64mmfr0_el1
    and     x3, x3, #15
    mov     x2, #5
    cmp     x3, x2
    csel    x3, x3, x2, lo
    ldr     x2, =(TCR0 | TCR1)
    orr     x2, x2, x3, lsl #32
    msr     tcr_el1, x2
    // Both halves start from the same tables. The low 47 bits of a direct
    // map address are the physical address, so TTBR0 is an identity map.
    adrp    x3, __page_tables
    msr     ttbr0_el1, x3
    msr     ttbr1_el1, x3
    isb
    tlbi    vmalle1
    ic      iallu
    dsb     nsh
    isb
    mrs     x2, sctlr_el1
    mov     x3, #0x1005     // I, C and M
    orr     x2, x2, x3
    msr     sctlr_el1, x2
    isb

    // Point everything at the direct map, then continue there.
    mov     x5, #OFFSET
    adrp    x6, _start
    add     x4, x6, x5
    bl      relocate
    adrp    x2, __bss_start
    add     x2, x2, :lo12:__bss_start
    adrp    x3, __bss_end
    add     x3, x3, :lo12:__bss_end
1:  cmp     x2, x3
    b.hs    2f
    stp     xzr, xzr, [x2], #16
    b       1b
2:  adr     x2, 3f
    add     x2, x2, x5
    br      x2
3:  adrp    x2, vectors
    add     x2, x2, :lo12:vectors
    msr     vbar_el1, x2
    isb
    adrp    x2, __stack_top
    mov     sp, x2
    mov     x29, xzr
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      arm_start
park:
    wfe
    b       park

// Apply the relative relocations of this static PIE to the image at x6 as
// if it had been loaded at x4. The addends make this repeatable.
relocate:
    adrp    x2, __rela_start
    add     x2, x2, :lo12:__rela_start
    adrp    x3, __rela_end
    add     x3, x3, :lo12:__rela_end
1:  cmp     x2, x3
    b.hs    2f
    ldp     x7, x8, [x2], #16
    cmp     x8, #1027       // R_AARCH64_RELATIVE
    b.ne    park
    ldr     x8, [x2], #8
    add     x8, x8, x4
    str     x8, [x6, x7]
    b       1b
2:  ret

.section .text.vectors, "ax"
.balign 2048
vectors:
.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    .balign 128
    sub     sp, sp, #176
    stp     x0, x1, [sp, #0]
    mov     x0, #\n
    b       exception
.endr
.balign 128
exception:
    // Rust preserves x19-x29. The soft-float target never touches SIMD.
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x30, [sp, #144]
    mrs     x1, esr_el1
    mrs     x2, elr_el1
    mrs     x3, far_el1
    mrs     x4, spsr_el1
    stp     x2, x4, [sp, #160]
    mov     x5, sp
    bl      arm_exception
    ldp     x1, x3, [sp, #160]
    msr     elr_el1, x1
    msr     spsr_el1, x3
    ldp     x18, x30, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8, x9, [sp, #64]
    ldp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp, #0]
    add     sp, sp, #176
    eret
