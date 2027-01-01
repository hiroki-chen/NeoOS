// arm64 Image header. The bootloader supplies the physical FDT pointer in x0.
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
    adr     x2, el1
    msr     elr_el2, x2
    mov     x2, #0x3c5      // masked EL1h
    msr     spsr_el2, x2
    eret

el1:
    msr     spsel, #1
    adrp    x2, __stack_top
    add     x2, x2, :lo12:__stack_top
    mov     sp, x2
    adrp    x2, __bss_start
    add     x2, x2, :lo12:__bss_start
    adrp    x3, __bss_end
    add     x3, x3, :lo12:__bss_end
1:  cmp     x2, x3
    b.hs    2f
    stp     xzr, xzr, [x2], #16
    b       1b

    // Apply relative pointers in this static PIE before calling Rust.
2:  adr     x4, _start
    adrp    x2, __rela_start
    add     x2, x2, :lo12:__rela_start
    adrp    x3, __rela_end
    add     x3, x3, :lo12:__rela_end
3:  cmp     x2, x3
    b.hs    4f
    ldp     x5, x6, [x2], #16
    cmp     x6, #1027       // R_AARCH64_RELATIVE
    b.ne    park
    ldr     x7, [x2], #8
    add     x7, x7, x4
    str     x7, [x4, x5]
    b       3b

4:  adr     x2, vectors
    msr     vbar_el1, x2
    isb
    mov     x29, xzr
    lsr     x1, x1, #2
    bl      arm_start
park:
    wfe
    b       park

.section .text.vectors, "ax"
.balign 2048
vectors:
.rept 16
    .balign 128
    b       exception
.endr
.balign 128
exception:
    // Rust preserves x19-x29. The soft-float target never touches SIMD.
    sub     sp, sp, #176
    stp     x0, x1, [sp, #0]
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x30, [sp, #144]
    mrs     x0, esr_el1
    mrs     x1, elr_el1
    mrs     x2, far_el1
    mrs     x3, spsr_el1
    stp     x1, x3, [sp, #160]
    mov     x4, sp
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
