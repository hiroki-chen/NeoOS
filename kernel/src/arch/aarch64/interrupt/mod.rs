//! Interrupt masking, traps and the registers of user threads.
use super::{abi, signal};
use crate::{
    hal::{UserContext, SYSCALL_ARGS},
    mm::AccessType,
};
use controller::{Line, LINES};
use core::{
    arch::{asm, global_asm},
    mem::offset_of,
};

pub mod controller;
pub mod dispatcher;
pub mod ipi;
pub mod timer;

pub use crate::hal::SYSCALL_ARGS as SYSCALL_REGS_NUM;
pub use controller::enable_irq;

global_asm!(include_str!("trap.S"));

// What can stop a user thread. The classes of synchronous exceptions that
// need separate handling get a number of their own.
pub const SYSCALL: usize = 0x100;
pub const PAGE_FAULT_INTERRUPT: usize = 0x101;
pub const IRQ: usize = 0x102;
pub const FIQ: usize = 0x103;
pub const SYSTEM_ERROR: usize = 0x104;
pub const BREAKPOINT: usize = 0x105;
pub const MISALIGNED: usize = 0x106;
pub const MEMORY_ERROR: usize = 0x107;
pub const FLOATING_POINT: usize = 0x108;
pub const WAIT_INSTRUCTION: usize = 0x109;
pub const ILLEGAL: usize = 0x10a;

/// The registers of a user thread. trap.S knows the layout.
#[derive(Debug, Default, Clone)]
#[repr(C)]
pub struct Context {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    pub tls: u64,
    esr: u64,
    far: u64,
    vector: u64,
}

const _: () = {
    assert!(offset_of!(Context, sp) == 248);
    assert!(offset_of!(Context, pc) == 256);
    assert!(offset_of!(Context, tls) == 272);
    assert!(offset_of!(Context, far) == 288);
};

/// A fault address can have any low bits.
#[derive(Clone, Copy)]
pub(super) struct Syndrome(pub u64);

impl Syndrome {
    fn class(self) -> u64 {
        self.0 >> 26 & 0x3f
    }

    fn is_data_abort(self) -> bool {
        self.class() & !1 == 0x24
    }

    fn is_instruction_abort(self) -> bool {
        self.class() & !1 == 0x20
    }

    /// A translation, access flag or permission fault at any level. Other
    /// aborts are errors of the memory system or of the program.
    pub fn is_page_fault(self) -> bool {
        (self.is_data_abort() || self.is_instruction_abort()) && matches!(self.0 >> 2 & 15, 1..=3)
    }

    /// Why the access failed, in terms of x86 page fault error codes.
    pub fn access(self) -> AccessType {
        const WRITE: u64 = 1 << 6;
        const CACHE_MAINTENANCE: u64 = 1 << 8;
        let mut access = AccessType::empty();
        // Only a translation fault means that nothing is mapped.
        access.set(AccessType::PRESENT, self.0 >> 2 & 15 != 1);
        access.set(AccessType::USER, self.class() & 1 == 0);
        if self.is_instruction_abort() {
            access |= AccessType::INSTRUCTION;
        } else {
            // Cache maintenance always claims to be a write but only needs
            // read access.
            let write = self.0 & (WRITE | CACHE_MAINTENANCE) == WRITE;
            access.set(AccessType::WRITE, write);
        }
        access
    }
}

extern "C" {
    fn enter_user(context: *mut Context);
}

impl Context {
    /// The return to a program without a signal restorer.
    fn is_sigreturn(&self) -> bool {
        self.pc == signal::RETURN && Syndrome(self.esr).is_instruction_abort()
    }
}

impl UserContext for Context {
    fn reset(&mut self, entry: u64, stack: u64) {
        *self = Self {
            sp: stack,
            pc: entry,
            ..Default::default()
        };
    }

    fn start(&mut self) {
        // Programs own the condition flags, SSBS, DIT and the branch type.
        // EL0, 64-bit state and the interrupt masks are not theirs to choose.
        const FLAGS: u64 = 0xf << 28 | 1 << 24 | 1 << 12 | 3 << 10;
        const MASK: u64 = (0x3c0 & !(LINES << 6)) as u64;
        self.pstate = self.pstate & FLAGS | MASK;
        unsafe {
            disable();
            enter_user(self);
        }
    }

    fn trap(&self) -> usize {
        match self.vector {
            9 => return IRQ,
            10 => return FIQ,
            11 => return SYSTEM_ERROR,
            _ => (),
        }
        let syndrome = Syndrome(self.esr);
        match syndrome.class() {
            0x15 => SYSCALL,
            0x20 if self.is_sigreturn() => SYSCALL,
            0x20 | 0x24 if syndrome.is_page_fault() => PAGE_FAULT_INTERRUPT,
            0x24 if self.esr & 0x3f == 0x21 => MISALIGNED,
            0x20 | 0x24 => MEMORY_ERROR,
            0x22 | 0x26 => MISALIGNED,
            0x01 => WAIT_INSTRUCTION,
            0x2c => FLOATING_POINT,
            0x30..=0x35 | 0x3c => BREAKPOINT,
            _ => ILLEGAL,
        }
    }

    fn pc(&self) -> u64 {
        self.pc
    }

    fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
    }

    fn sp(&self) -> u64 {
        self.sp
    }

    fn set_sp(&mut self, sp: u64) {
        self.sp = sp;
    }

    fn set_tls(&mut self, base: u64) {
        self.tls = base;
    }

    fn syscall(&self) -> (u64, [u64; SYSCALL_ARGS]) {
        let (native, mut args) = self.native_syscall();
        if native == abi::CLONE {
            // The thread pointer comes before the child's TID address here.
            args.swap(3, 4);
        }
        (abi::shared_number(native), args)
    }

    fn native_syscall(&self) -> (u64, [u64; SYSCALL_ARGS]) {
        let number = if self.is_sigreturn() {
            abi::RT_SIGRETURN
        } else {
            // Linux only looks at the low half.
            self.regs[8] as u32 as u64
        };
        (number, core::array::from_fn(|i| self.regs[i]))
    }

    fn result(&self) -> u64 {
        self.regs[0]
    }

    fn set_result(&mut self, value: u64) {
        self.regs[0] = value;
    }

    fn restart_syscall(&mut self) {
        self.pc -= 4;
    }

    fn fault(&self) -> (u64, AccessType) {
        (self.far, Syndrome(self.esr).access())
    }
}

/// Mask the lines that the kernel handles.
#[inline(always)]
pub unsafe fn disable() {
    asm!("msr daifset, #3", options(nostack));
}

#[inline(always)]
pub fn enable() {
    unsafe { asm!("msr daifclr, #{}", const LINES, options(nostack)) };
}

#[inline(always)]
pub unsafe fn disable_and_store() -> usize {
    let flags;
    asm!("mrs {}, daif", "msr daifset, #3", out(reg) flags, options(nostack));
    flags
}

#[inline(always)]
pub unsafe fn restore(flags: usize) {
    asm!("msr daif, {}", in(reg) flags, options(nostack));
}

/// Sleep until an interrupt is pending and handle it. Called and returns with
/// interrupts masked. WFI also wakes up for masked interrupts, so none can
/// slip in before the core goes to sleep.
pub fn wait() {
    // Apple cores from M4 on lose register state in WFI on bare metal. Poll
    // there until the power states are under control.
    #[cfg(not(feature = "apple"))]
    unsafe {
        asm!("dsb sy", "wfi", options(nostack));
    }
    enable();
    unsafe {
        asm!("isb", options(nostack));
        disable();
    }
}

/// Whether this trap came from the periodic clock. The trap number only names
/// the line, but no other interrupt ends a time slice.
pub fn is_clock(trap: usize) -> bool {
    matches!(trap, IRQ | FIQ)
}

fn line(trap: usize) -> Option<Line> {
    match trap {
        IRQ => Some(Line::Irq),
        FIQ => Some(Line::Fiq),
        _ => None,
    }
}
