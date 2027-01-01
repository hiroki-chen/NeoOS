//! Handles timer interrupt 0x00.

use core::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use lazy_static::lazy_static;

use crate::{
    arch::{
        cpu::{cpu_id, AP_UP_NUM, BSP_ID, CPU_NUM},
        timer::rdtsc_timer,
    },
    process::scheduler::SCHEDULER,
    sync::mutex::SpinLockNoInterrupt as Mutex,
    trigger::Trigger,
};

/// This tick will continuously increment.
pub static MONOTONIC_TICK: AtomicUsize = AtomicUsize::new(0usize);
pub static TICK_WALL: AtomicUsize = AtomicUsize::new(0usize);
pub static APIC_UP: AtomicBool = AtomicBool::new(false);

lazy_static! {
    /// A clock that will trigger the callback if the given time ends.
    pub static ref TRIGGER: Mutex<Trigger> = Mutex::new(Trigger::default());
}

/// Returns the tick after.
pub fn tick_microsecond() -> Duration {
    let tick = TICK_WALL.load(Ordering::Acquire);
    // Our timer interrupt ticks per 10,000 us.
    Duration::from_micros(10000 * tick as u64)
}

// Every clock read loads this line. Nothing writes to it after boot.
#[repr(align(64))]
struct Clock {
    start: spin::Once<(Duration, u64)>,
    synchronized: AtomicBool,
}

static CLOCK: Clock = Clock {
    start: spin::Once::new(),
    synchronized: AtomicBool::new(false),
};

/// Measure short intervals between the 10 ms scheduler ticks. Keep a single
/// epoch for all CPUs. Until the CPUs are known to agree on the TSC, clamp
/// small skews when a task migrates. That writes to a line shared by all CPUs.
pub fn monotonic() -> Duration {
    use crate::arch::cpu::{tsc, tsc_duration};
    use core::sync::atomic::AtomicU64;

    static LAST: AtomicU64 = AtomicU64::new(0);
    let &(base, start) = CLOCK.start.call_once(|| (tick_microsecond(), tsc()));
    let elapsed = tsc_duration(tsc().saturating_sub(start));
    if CLOCK.synchronized.load(Ordering::Relaxed) {
        return base + elapsed;
    }
    let elapsed = elapsed.as_nanos() as u64;
    let prev = LAST.fetch_max(elapsed, Ordering::Relaxed);
    base + Duration::from_nanos(elapsed.max(prev))
}

/// Every CPU calls this once, after all of them are up and before any of
/// them runs tasks. Keep the clamp if the counters disagree, or if this is
/// real hardware whose counter may change its rate with the CPU frequency.
pub fn synchronize_clock() {
    use crate::arch::{
        cpu::{has_steady_tsc, tsc},
        tsc_sync::Agreement,
    };

    static AGREEMENT: Agreement = Agreement::new();
    let agreed = AGREEMENT.check(CPU_NUM.get().copied().unwrap_or(1), tsc);
    if cpu_id() == *BSP_ID.get().unwrap_or(&0) as usize {
        let steady = has_steady_tsc();
        CLOCK
            .synchronized
            .store(agreed && steady, Ordering::Relaxed);
        kinfo!("synchronize_clock(): CPUs agree on the TSC: {agreed}, steady rate: {steady}.");
    }
}

/// Return whether the interrupted user thread has exhausted its slice.
pub fn handle_timer() -> bool {
    let mut expired = false;
    if cpu_id() == *BSP_ID.get().unwrap_or(&0) as usize {
        TICK_WALL.fetch_add(1, Ordering::Relaxed);
        let ticks = MONOTONIC_TICK.fetch_add(1, Ordering::Relaxed) + 1;
        if ticks.is_multiple_of(500) {
            crate::process::usage::sample_load();
        }
        let ap_num = AP_UP_NUM.load(Ordering::Acquire);
        let cpu_num = CPU_NUM.get().copied().unwrap_or(1);

        if ap_num == cpu_num - 1 {
            expired = SCHEDULER.schedule_tick(ticks);
        }
    }

    if APIC_UP.load(Ordering::Relaxed) {
        TRIGGER.lock().expire(rdtsc_timer());
    }
    expired
}
