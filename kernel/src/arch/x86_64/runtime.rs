use crate::{
    arch,
    arch::cpu::{cpu_id, BSP_ID},
    debug::{Frame, UNWIND_DEPTH},
    fs,
    logging::print_banner,
    memory, net, process,
    process::scheduler::SCHEDULER,
    sync::irq_alloc::IrqSafeAllocator,
};
use alloc::string::String;
use buddy_system_allocator::LockedHeapWithRescue;
use core::panic::PanicInfo;
use lazy_static::lazy_static;

lazy_static! {
    pub static ref LOG_LEVEL: String = option_env!("OS_LOG_LEVEL").unwrap_or("info").to_lowercase();
}

extern "C" {
    /// A guard symbol for locating the top of the code segment.
    pub static __guard_top: u8;
    /// A guard symbol for locating the bottom of the code segment.
    pub static __guard_bottom: u8;
}

/// Kernel main. It mainly performs CPU idle to wait for scheduling, if any.
pub fn kmain() -> ! {
    if cpu_id() == BSP_ID.get().copied().unwrap() as usize {
        kinfo!("kmain(): kernel main procedure started.");
        print_banner();
    }

    cpu_idle();
}

pub fn cpu_idle() -> ! {
    use crate::arch::interrupt::timer::{monotonic, MONOTONIC_TICK};
    use core::sync::atomic::Ordering;

    let cpu = cpu_id();
    let primary = cpu == BSP_ID.get().copied().unwrap_or(0) as usize;
    if !primary {
        SCHEDULER.online(cpu);
    }
    let mut service = true;
    #[cfg(all(feature = "mount_apfs", feature = "apfs_write"))]
    let mut last_writeback = 0;
    loop {
        let tick = MONOTONIC_TICK.load(Ordering::Relaxed);
        if primary && (service || net::poll_pending()) {
            fs::devfs::tty::TTY.service();
            net::service_io();
            process::alarm::service();
            process::poller::expire(monotonic());
            process::scheduler::notify_waiters();
        }
        // Every 25 scheduler ticks (~250 ms), outside interrupt context.
        // Retry a busy filesystem after the next scheduling opportunity.
        #[cfg(all(feature = "mount_apfs", feature = "apfs_write"))]
        if primary
            && tick.wrapping_sub(last_writeback) >= 25
            && fs::WRITEBACK_FS.get().is_none_or(|fs| fs.try_writeback())
        {
            last_writeback = tick;
        }
        if SCHEDULER.start_schedule() {
            // A pipe or futex can immediately hand off to a peer. Waking
            // every interrupt waiter on each handoff would cause a busy loop.
            service = MONOTONIC_TICK.load(Ordering::Relaxed) != tick;
        } else {
            // Pair the final work check with STI + HLT. An RX interrupt
            // between polling the driver and going idle must not be lost.
            x86_64::instructions::interrupts::disable();
            if primary && net::poll_pending() {
                x86_64::instructions::interrupts::enable();
                continue;
            }
            SCHEDULER.idle(primary);
            x86_64::instructions::interrupts::enable();
            service = true;
        }
    }
}

#[global_allocator]
pub(crate) static ALLOCATOR: IrqSafeAllocator<LockedHeapWithRescue<32>> =
    IrqSafeAllocator::new(LockedHeapWithRescue::new(memory::grow_heap_on_oom));

/// The kernel aborts on panic after logging a stack trace.
#[panic_handler]
pub fn panic_unwind(info: &PanicInfo<'_>) -> ! {
    // TODO: Make backtrace more meaningful.
    kerror!("{}", info);
    let frame = Frame::new();
    frame.unwind(*UNWIND_DEPTH);
    arch::cpu::die();
}

#[alloc_error_handler]
pub fn alloc_error(layout: alloc::alloc::Layout) -> ! {
    kerror!("allocator: allocation failed in {:?}", layout);
    arch::cpu::die();
}

/// Panics when stack smash is detected (to prevent ROPs)
pub extern "C" fn __stack_chk_fail() -> ! {
    panic!("__stack_chk_fail(): Stack smashing detected!");
}
