//! x86_64 support for signal handling.

use core::mem::{offset_of, size_of};

use super::interrupt::Context;
use crate::{
    hal::UserContext,
    signal::{SigInfo, SigSet, SigStack},
};

/// A function may use this much memory below its stack pointer.
pub const RED_ZONE: u64 = 128;
/// The handler has returned through the first word of its frame.
pub const RETURN_SP: u64 = 8;

/// See <https://elixir.bootlin.com/linux/latest/source/include/uapi/asm-generic/ucontext.h#L5>
#[repr(C)]
pub struct SigUcontext {
    pub uc_flags: usize,
    /// The original one should be like `SigUcontext* uc_link`, but we avoid using raw pointers due to safety reasons.
    /// Do not use smart pointers because we need to produce `repr(C)`.
    pub uc_link: usize,
    pub uc_stack: SigStack,
    pub uc_context: SigContext,
    pub uc_mask: SigSet,
}

/// x86-64 rt_sigframe. The user's restorer invokes rt_sigreturn after ret.
#[repr(C)]
pub struct SigFrame {
    pub pretcode: u64,
    pub ucontext: SigUcontext,
    pub info: SigInfo,
}

impl SigFrame {
    /// Linux has no restorer of its own on this machine.
    pub fn restorer(supplied: Option<u64>) -> Option<u64> {
        supplied
    }

    /// Align as for a call: a multiple of 16 before the return address.
    pub fn place(top: u64) -> Option<u64> {
        (top.checked_sub(size_of::<Self>() as u64)? & !15).checked_sub(8)
    }

    pub fn new(
        user: &Context,
        restorer: u64,
        stack: SigStack,
        mask: SigSet,
        info: SigInfo,
    ) -> Self {
        Self {
            pretcode: restorer,
            ucontext: SigUcontext {
                uc_flags: 0,
                uc_link: 0,
                uc_stack: stack,
                uc_context: SigContext::from_uctx(user),
                uc_mask: mask,
            },
            info,
        }
    }

    /// Call handler(signo, info, ucontext) with the frame stored at sp.
    pub fn enter(user: &mut Context, sp: u64, signo: usize, handler: u64, _restorer: u64) {
        user.set_sp(sp);
        user.set_pc(handler);
        user.regs.rdi = signo as u64;
        user.regs.rsi = sp + offset_of!(Self, info) as u64;
        user.regs.rdx = sp + offset_of!(Self, ucontext) as u64;
        user.regs.rax = 0;
        user.regs.rflags &= !(1 << 10); // System V ABI requires DF clear.
    }
}

#[derive(Debug, Clone)]
#[repr(C)]
pub struct SigContext {
    pub r8: usize,
    pub r9: usize,
    pub r10: usize,
    pub r11: usize,
    pub r12: usize,
    pub r13: usize,
    pub r14: usize,
    pub r15: usize,
    pub rdi: usize,
    pub rsi: usize,
    pub rbp: usize,
    pub rbx: usize,
    pub rdx: usize,
    pub rax: usize,
    pub rcx: usize,
    pub rsp: usize,
    pub rip: usize,
    pub eflags: usize,

    pub cs: u16,
    pub gs: u16,
    pub fs: u16,
    pub _pad: u16,

    pub err: usize,
    pub trapno: usize,
    pub oldmask: usize,
    pub cr2: usize,
    pub fpstate: usize,
    // reserved
    pub _reserved1: [usize; 8],
}

impl SigContext {
    pub fn from_uctx(ctx: &Context) -> Self {
        // Do some copies.
        Self {
            r8: ctx.regs.r8 as _,
            r9: ctx.regs.r9 as _,
            r10: ctx.regs.r10 as _,
            r11: ctx.regs.r11 as _,
            r12: ctx.regs.r12 as _,
            r13: ctx.regs.r13 as _,
            r14: ctx.regs.r14 as _,
            r15: ctx.regs.r15 as _,
            rdi: ctx.regs.rdi as _,
            rsi: ctx.regs.rsi as _,
            rax: ctx.regs.rax as _,
            rbx: ctx.regs.rbx as _,
            rcx: ctx.regs.rcx as _,
            rdx: ctx.regs.rdx as _,
            rbp: ctx.regs.rbp as _,
            rsp: ctx.regs.rsp as _,
            rip: ctx.regs.rip as _,
            eflags: ctx.regs.rflags as _,
            cs: 0,
            gs: 0,
            fs: 0,
            _pad: 0,
            err: ctx.errno as _,
            trapno: ctx.trapno as _,
            oldmask: 0,
            cr2: 0,
            fpstate: 0,
            _reserved1: [0; 8],
        }
    }
}
