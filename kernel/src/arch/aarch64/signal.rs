//! The stack frame of a signal handler on arm64.
use super::interrupt::Context;
use crate::{
    hal::UserContext,
    signal::{SigInfo, SigSet, SigStack},
};
use core::mem::{offset_of, size_of};

/// Nothing below the stack pointer survives a signal.
pub const RED_ZONE: u64 = 0;
/// The handler returns through the link register.
pub const RETURN_SP: u64 = 0;
/// Programs need not supply a restorer on this machine. Their handlers return
/// to this address in the page that nothing can map. The instruction abort
/// then counts as rt_sigreturn().
pub const RETURN: u64 = 8;

#[repr(C)]
pub struct SigFrame {
    info: SigInfo,
    ucontext: Ucontext,
}

#[repr(C)]
struct Ucontext {
    flags: u64,
    link: u64,
    stack: SigStack,
    mask: SigSet,
    /// Room for 1024 signals.
    _unused: [u8; 120],
    context: SigContext,
}

#[repr(C, align(16))]
struct SigContext {
    fault_address: u64,
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
    extensions: Extensions,
}

/// A list of tagged records. A header of zeros ends it.
#[repr(C, align(16))]
struct Extensions([u8; 4096]);

const _: () = {
    assert!(size_of::<SigInfo>() == 128);
    assert!(offset_of!(Ucontext, context) == 176);
    assert!(offset_of!(SigContext, extensions) == 288);
};

impl SigFrame {
    pub fn restorer(supplied: Option<u64>) -> Option<u64> {
        Some(supplied.unwrap_or(RETURN))
    }

    pub fn place(top: u64) -> Option<u64> {
        Some(top.checked_sub(size_of::<Self>() as u64)? & !15)
    }

    pub fn new(
        user: &Context,
        _restorer: u64,
        stack: SigStack,
        mask: SigSet,
        info: SigInfo,
    ) -> Self {
        Self {
            info,
            ucontext: Ucontext {
                flags: 0,
                link: 0,
                stack,
                mask,
                _unused: [0; 120],
                context: SigContext {
                    fault_address: 0,
                    regs: user.regs,
                    sp: user.sp,
                    pc: user.pc,
                    pstate: user.pstate,
                    extensions: Extensions([0; 4096]),
                },
            },
        }
    }

    /// Call handler(signo, info, ucontext) with the frame stored at sp.
    pub fn enter(user: &mut Context, sp: u64, signo: usize, handler: u64, restorer: u64) {
        user.set_sp(sp);
        user.set_pc(handler);
        user.regs[0] = signo as u64;
        user.regs[1] = sp + offset_of!(Self, info) as u64;
        user.regs[2] = sp + offset_of!(Self, ucontext) as u64;
        // Start a new chain of frames and return to the restorer.
        user.regs[29] = 0;
        user.regs[30] = restorer;
        user.pstate = 0;
    }
}
