#![cfg_attr(not(test), no_std)]
#![no_main]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::uninit_assumed_init)]
#![allow(clippy::new_without_default)]
#![allow(clippy::fn_to_numeric_cast)]
#![allow(clippy::empty_loop)]
#![allow(clippy::identity_op)]
#![allow(clippy::upper_case_acronyms)]
#![allow(clippy::declare_interior_mutable_const)]
#![allow(unused_variables)]
#![allow(unreachable_code)]
#![allow(dead_code)]
#![feature(c_size_t)]
#![feature(btree_cursors)]
#![feature(linkage)]
#![feature(alloc_error_handler)]

extern crate alloc;

pub mod debug;
pub mod drivers;
pub mod elf;
pub mod fs;
pub mod irq;
pub mod net;
pub mod sys;

#[macro_use]
pub mod error;
#[macro_use]
pub mod logging;
#[macro_use]
pub mod memory;

pub mod mm;
pub mod process;
mod random;
pub mod signal;
pub mod sync;
pub mod syscall;
pub mod time;
pub mod trigger;
pub mod utils;

#[cfg(target_arch = "x86_64")]
pub mod f32;
#[cfg(target_arch = "x86_64")]
pub mod f64;
#[cfg(target_arch = "x86_64")]
pub mod float;

use alloc::string::String;
use buddy_system_allocator::LockedHeapWithRescue;
use core::panic::PanicInfo;
use lazy_static::lazy_static;
use process::scheduler::SCHEDULER;

use crate::{
    arch::cpu::{cpu_id, BSP_ID},
    debug::{Frame, UNWIND_DEPTH},
    logging::print_banner,
    sync::irq_alloc::IrqSafeAllocator,
};

lazy_static! {
    pub static ref LOG_LEVEL: String = option_env!("OS_LOG_LEVEL").unwrap_or("info").to_lowercase();
}

// We currently only support x86_64
#[cfg(target_arch = "x86_64")]
#[path = "arch/x86_64/mod.rs"]
pub mod arch;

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
    use arch::interrupt::timer::MONOTONIC_TICK;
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
static ALLOCATOR: IrqSafeAllocator<LockedHeapWithRescue<32>> =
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
