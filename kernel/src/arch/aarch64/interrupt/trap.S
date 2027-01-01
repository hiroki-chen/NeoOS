// Exception entry and the switch to user mode. Offsets match Context and
// KernelFrame in mod.rs and FpState in cpu.rs.
.equ CONTEXT_X30, 240   // followed by sp
.equ CONTEXT_PC, 256    // followed by pstate
.equ CONTEXT_TLS, 272   // followed by esr
.equ CONTEXT_FAR, 288   // followed by the vector

.section .text.vectors, "ax"
.global vectors
.balign 2048
vectors:
// Entries 8 to 11 come from 64-bit EL0 while enter_user() waits for them.
// All others interrupt the kernel or cannot happen.
.macro from_kernel n
    .balign 128
    msr     tpidr_el1, x0       // only used here
    adrp    x0, __stack_bottom
    sub     sp, sp, #176
    cmp     sp, x0
    b.hs    1f
    adrp    x0, __emergency_stack_top
    sub     sp, x0, #176
1:  mrs     x0, tpidr_el1
    stp     x0, x1, [sp]
    mov     x0, #\n
    b       kernel_trap
.endm
.irp n, 0,1,2,3,4,5,6,7
    from_kernel \n
.endr
.irp n, 8,9,10,11
    .balign 128
    stp     x0, x1, [sp, #104]
    mov     x0, #\n
    b       user_trap
.endr
.irp n, 12,13,14,15
    from_kernel \n
.endr
.balign 128

kernel_trap:
    // Rust preserves x19 to x29. The soft-float target never touches SIMD.
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x30, [sp, #144]
    mrs     x1, elr_el1
    mrs     x2, spsr_el1
    stp     x1, x2, [sp, #160]
    mrs     x1, esr_el1
    mrs     x2, far_el1
    mov     x3, sp
    bl      arm_kernel_trap
    ldp     x1, x2, [sp, #160]
    msr     elr_el1, x1
    msr     spsr_el1, x2
    ldp     x18, x30, [sp, #144]
    ldp     x16, x17, [sp, #128]
    ldp     x14, x15, [sp, #112]
    ldp     x12, x13, [sp, #96]
    ldp     x10, x11, [sp, #80]
    ldp     x8, x9, [sp, #64]
    ldp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #32]
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp], #176
    eret

// extern "C" fn enter_user(context: *mut Context)
// Resume a user thread and return after its next trap. The frame below stays
// at the top of the kernel stack meanwhile, where user_trap finds it.
.global enter_user
.type enter_user, @function
enter_user:
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    str     x0, [sp, #96]   // 104 to 119 hold x0 and x1 during entry
    ldp     x1, x2, [x0, #CONTEXT_PC]
    msr     elr_el1, x1
    msr     spsr_el1, x2
    ldr     x1, [x0, #CONTEXT_TLS]
    msr     tpidr_el0, x1
    ldp     x30, x1, [x0, #CONTEXT_X30]
    msr     sp_el0, x1
    ldp     x28, x29, [x0, #224]
    ldp     x26, x27, [x0, #208]
    ldp     x24, x25, [x0, #192]
    ldp     x22, x23, [x0, #176]
    ldp     x20, x21, [x0, #160]
    ldp     x18, x19, [x0, #144]
    ldp     x16, x17, [x0, #128]
    ldp     x14, x15, [x0, #112]
    ldp     x12, x13, [x0, #96]
    ldp     x10, x11, [x0, #80]
    ldp     x8, x9, [x0, #64]
    ldp     x6, x7, [x0, #48]
    ldp     x4, x5, [x0, #32]
    ldp     x2, x3, [x0, #16]
    ldp     x0, x1, [x0]
    eret
    dsb     nsh             // stop speculation past the return
    isb

user_trap:
    ldr     x1, [sp, #96]
    stp     x2, x3, [x1, #16]
    stp     x4, x5, [x1, #32]
    stp     x6, x7, [x1, #48]
    stp     x8, x9, [x1, #64]
    stp     x10, x11, [x1, #80]
    stp     x12, x13, [x1, #96]
    stp     x14, x15, [x1, #112]
    stp     x16, x17, [x1, #128]
    stp     x18, x19, [x1, #144]
    stp     x20, x21, [x1, #160]
    stp     x22, x23, [x1, #176]
    stp     x24, x25, [x1, #192]
    stp     x26, x27, [x1, #208]
    stp     x28, x29, [x1, #224]
    ldp     x2, x3, [sp, #104]
    stp     x2, x3, [x1]
    mrs     x2, sp_el0
    stp     x30, x2, [x1, #CONTEXT_X30]
    mrs     x2, elr_el1
    mrs     x3, spsr_el1
    stp     x2, x3, [x1, #CONTEXT_PC]
    mrs     x2, tpidr_el0
    mrs     x3, esr_el1
    stp     x2, x3, [x1, #CONTEXT_TLS]
    mrs     x2, far_el1
    stp     x2, x0, [x1, #CONTEXT_FAR]
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret

.arch_extension fp
.arch_extension simd
// extern "C" fn save_fp(state: *mut FpState)
.global save_fp
save_fp:
    stp     q0, q1, [x0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    stp     q6, q7, [x0, #96]
    stp     q8, q9, [x0, #128]
    stp     q10, q11, [x0, #160]
    stp     q12, q13, [x0, #192]
    stp     q14, q15, [x0, #224]
    stp     q16, q17, [x0, #256]
    stp     q18, q19, [x0, #288]
    stp     q20, q21, [x0, #320]
    stp     q22, q23, [x0, #352]
    stp     q24, q25, [x0, #384]
    stp     q26, q27, [x0, #416]
    stp     q28, q29, [x0, #448]
    stp     q30, q31, [x0, #480]
    mrs     x1, fpcr
    mrs     x2, fpsr
    add     x0, x0, #512
    stp     x1, x2, [x0]
    ret

// extern "C" fn restore_fp(state: *const FpState)
.global restore_fp
restore_fp:
    ldp     q0, q1, [x0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96]
    ldp     q8, q9, [x0, #128]
    ldp     q10, q11, [x0, #160]
    ldp     q12, q13, [x0, #192]
    ldp     q14, q15, [x0, #224]
    ldp     q16, q17, [x0, #256]
    ldp     q18, q19, [x0, #288]
    ldp     q20, q21, [x0, #320]
    ldp     q22, q23, [x0, #352]
    ldp     q24, q25, [x0, #384]
    ldp     q26, q27, [x0, #416]
    ldp     q28, q29, [x0, #448]
    ldp     q30, q31, [x0, #480]
    add     x0, x0, #512
    ldp     x1, x2, [x0]
    msr     fpcr, x1
    msr     fpsr, x2
    ret
.arch_extension nosimd
.arch_extension nofp
