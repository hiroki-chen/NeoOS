//! Periodic tick from the EL1 virtual timer, which bare metal and hypervisor
//! guests share, and the clock behind it.
use crate::{arch::cpu, process::scheduler::SCHEDULER};
use core::{
    arch::asm,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use spin::Once;

/// The same rate as the x86 scheduler tick.
const HZ: u64 = 100;

/// Timer interrupts so far.
pub static MONOTONIC_TICK: AtomicUsize = AtomicUsize::new(0);

static START: Once<u64> = Once::new();

/// Time since boot. All CPUs share one counter.
pub fn monotonic() -> Duration {
    let start = *START.call_once(cpu::tsc);
    cpu::tsc_duration(cpu::tsc().saturating_sub(start))
}

/// The start of the current tick. Unlike a count of interrupts, this does not
/// fall behind while they are masked.
pub fn tick_microsecond() -> Duration {
    const TICK: u64 = 1_000_000 / HZ;
    let now = monotonic().as_micros() as u64;
    Duration::from_micros(now - now % TICK)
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
    monotonic();
    set_deadline(cpu::tsc() + cpu::frequency() / HZ);
    unsafe { asm!("msr cntv_ctl_el0, {}", "isb", in(reg) 1u64, options(nostack)) };
}

/// Advance the deadline, which also deasserts the interrupt. Returns true if
/// the time slice of the running thread is over.
pub(super) fn tick() -> bool {
    let (interval, now): (u64, u64) = (cpu::frequency() / HZ, cpu::tsc());
    let last: u64;
    unsafe { asm!("mrs {}, cntv_cval_el0", out(reg) last, options(nomem, nostack)) };
    // Keep the phase unless whole periods were lost, for example while the
    // host was suspended.
    let next = last.wrapping_add(interval);
    set_deadline(if next > now { next } else { now + interval });
    let ticks = MONOTONIC_TICK.fetch_add(1, Ordering::Relaxed) + 1;
    if ticks.is_multiple_of(500) {
        crate::process::usage::sample_load();
    }
    SCHEDULER.schedule_tick(ticks)
}
