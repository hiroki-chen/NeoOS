//! What to do about a trap.
use super::{
    controller::{self, Line},
    line, Syndrome, BREAKPOINT, FIQ, FLOATING_POINT, ILLEGAL, IRQ, MEMORY_ERROR, MISALIGNED,
    PAGE_FAULT_INTERRUPT, SYSCALL, SYSTEM_ERROR, WAIT_INSTRUCTION,
};
use crate::{
    arch::{signal, USER_MEM_TOP},
    hal::UserContext,
    mm::fault::FaultRun,
    process::thread::{current, Thread, ThreadContext},
    signal::{force_fault, Signal},
    syscall::handle_syscall,
};
use alloc::sync::Arc;

/// The registers that trap.S saves when the kernel itself is interrupted.
#[derive(Debug)]
#[repr(C)]
struct KernelFrame {
    regs: [u64; 19],
    lr: u64,
    pc: u64,
    pstate: u64,
}

const _: () = assert!(size_of::<KernelFrame>() == 176);

#[no_mangle]
unsafe extern "C" fn arm_kernel_trap(vector: usize, esr: u64, far: u64, frame: &KernelFrame) {
    let syndrome = Syndrome(esr);
    match vector {
        // The kernel reads and writes user memory in place.
        4 if syndrome.is_page_fault() && far < USER_MEM_TOP => {
            if let Ok(thread) = current() {
                let space = thread.vm();
                // A fault run only looks for the mapping. The access came
                // from the kernel on behalf of the program.
                let access = syndrome.access();
                if FaultRun::new(&space).resolve(far, access).is_some() {
                    return;
                }
            }
        }
        5 => {
            controller::dispatch(Line::Irq);
            return;
        }
        6 => {
            controller::dispatch(Line::Fiq);
            return;
        }
        _ => (),
    }
    panic!("exception {vector} ESR={esr:#x} FAR={far:#x} {frame:#x?}");
}

/// The return value tells whether the thread can resume.
pub async fn trap_dispatcher_user(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    should_yield: &mut bool,
    exited: &mut bool,
) -> bool {
    let signal = match ctx.get_trapno() {
        SYSCALL => {
            let pc = ctx.get_user_context().pc();
            *exited = handle_syscall(thread, ctx).await;
            // There is nothing to return to if this was not a signal handler.
            if pc != signal::RETURN || *exited || ctx.get_user_context().pc() != pc {
                return true;
            }
            Signal::SIGSEGV
        }
        IRQ => {
            *should_yield |= controller::dispatch(Line::Irq);
            return true;
        }
        FIQ => {
            *should_yield |= controller::dispatch(Line::Fiq);
            return true;
        }
        WAIT_INSTRUCTION => {
            // WFI and WFE may return at any time. Let others run instead.
            let user = ctx.get_user_context();
            user.set_pc(user.pc() + 4);
            *should_yield = true;
            return true;
        }
        // Resolvable faults were handled before leaving the active set.
        PAGE_FAULT_INTERRUPT => Signal::SIGSEGV,
        MISALIGNED | MEMORY_ERROR | SYSTEM_ERROR => Signal::SIGBUS,
        FLOATING_POINT => Signal::SIGFPE,
        BREAKPOINT => Signal::SIGTRAP,
        ILLEGAL => Signal::SIGILL,
        trap => unreachable!("trap {trap:#x}"),
    };
    force_fault(thread, signal);
    true
}

/// A retired thread may have left user mode on an unrelated interrupt.
pub(crate) fn finish_interrupt(trap: usize) {
    if let Some(line) = line(trap) {
        controller::dispatch(line);
    }
}
