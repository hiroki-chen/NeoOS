//! Periodic tick from the EL1 virtual timer, which bare metal and hypervisor
//! guests share.
use core::{
    arch::asm,
    sync::atomic::{AtomicU64, Ordering},
};

/// The same rate as the x86 scheduler tick.
const HZ: u64 = 100;
static TICKS: AtomicU64 = AtomicU64::new(0);
static USER_TICKS: AtomicU64 = AtomicU64::new(0);

pub fn frequency() -> u64 {
    let hz;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) hz, options(nomem, nostack)) };
    hz
}

pub fn counter() -> u64 {
    let count;
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) count, options(nomem, nostack)) };
    count
}

fn set_deadline(count: u64) {
    unsafe { asm!("msr cntv_cval_el0, {}", "isb", in(reg) count, options(nostack)) };
}

/// The timer is enabled, unmasked and past its deadline.
#[cfg(feature = "apple")]
pub fn firing() -> bool {
    let control: u64;
    unsafe { asm!("mrs {}, cntv_ctl_el0", out(reg) control, options(nomem, nostack)) };
    control & 7 == 5
}

pub(super) fn start() {
    set_deadline(counter() + frequency() / HZ);
    unsafe { asm!("msr cntv_ctl_el0, {}", "isb", in(reg) 1u64, options(nostack)) };
}

/// Advance the deadline, which also deasserts the interrupt.
pub(super) fn tick(from_user: bool) {
    let (interval, now): (u64, u64) = (frequency() / HZ, counter());
    let last: u64;
    unsafe { asm!("mrs {}, cntv_cval_el0", out(reg) last, options(nomem, nostack)) };
    // Keep the phase unless whole periods were lost, for example while the
    // host was suspended.
    let next = last.wrapping_add(interval);
    set_deadline(if next > now { next } else { now + interval });
    TICKS.fetch_add(1, Ordering::Relaxed);
    if from_user {
        USER_TICKS.fetch_add(1, Ordering::Relaxed);
    }
}

/// All ticks so far and those that interrupted EL0.
pub fn ticks() -> (u64, u64) {
    (
        TICKS.load(Ordering::Relaxed),
        USER_TICKS.load(Ordering::Relaxed),
    )
}
