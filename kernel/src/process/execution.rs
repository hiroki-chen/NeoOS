//! A process has one kernel turn at a time, but any number of CPUs may
//! run its userspace, populate missing pages and handle nonblocking
//! syscall fast paths in the active set. The turn lasts only
//! until the current poll suspends. No syscall keeps it across a sleep.
use crate::arch::{
    cpu::{cpu_id, MAX_CPU_NUM},
    interrupt::ipi::request_tlb_flush,
};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use neoos_next::trace::CONTENDED;
use x86_64::instructions::tlb::flush_all;

crate::tracepoint!(static KERNEL_TURN = "kernel_turn");

// All contenders poll this line. Keep new arrivals and writes to
// the active CPU set from invalidating it on every trap.
#[repr(align(64))]
#[derive(Default)]
struct Serving(AtomicUsize);

/// Updated by the ticket holder only. Keep diagnostic traffic off both
/// ticket cache lines and out of production builds.
#[cfg(feature = "turn_stats")]
#[repr(align(64))]
#[derive(Default)]
struct TurnStats {
    acquired: AtomicU64,
    waited: AtomicU64,
    held: AtomicU64,
    count: AtomicU64,
    contended: AtomicU64,
}

#[derive(Default)]
pub(crate) struct Execution {
    next: AtomicUsize,
    serving: Serving,
    users: [AtomicU64; MAX_CPU_NUM.div_ceil(64)],
    generation: AtomicU64,
    syscall_epoch: AtomicU64,
    pid: AtomicU64,
    trace_start: AtomicU64,
    trace_acquired: AtomicU64,
    trace_contended: AtomicBool,
    pub(crate) futexes: crate::sync::futex::Futexes,
    #[cfg(feature = "turn_stats")]
    stats: TurnStats,
}

impl Execution {
    pub(super) fn set_pid(&self, id: u64) {
        self.pid.store(id, Ordering::Relaxed);
    }

    pub(crate) fn pid(&self) -> u64 {
        self.pid.load(Ordering::Relaxed)
    }

    // The process lock serializes signals, stop notifications and changes
    // to the parent, process group or session with the user-entry snapshot.
    pub(crate) fn invalidate_syscalls(&self) {
        self.syscall_epoch.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn syscall_epoch(&self) -> u64 {
        self.syscall_epoch.load(Ordering::Acquire)
    }

    // A hint only. A busy kernel turn is a poor time to delay a
    // quiesce request or compete with other waiters for the user word.
    pub(crate) fn turn_idle(&self) -> bool {
        self.next.load(Ordering::Relaxed) == self.serving.0.load(Ordering::Relaxed)
    }

    // FIFO ordering prevents a CPU doing repeated syscalls from starving
    // a sibling returning from a trap. The scheduler polls with IRQs off.
    fn enter(&self) {
        let tracing = KERNEL_TURN.enabled();
        let timing = tracing || cfg!(feature = "turn_stats");
        let before = if timing { crate::arch::cpu::tsc() } else { 0 };
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);
        let contended = self.serving.0.load(Ordering::Acquire) != ticket;
        if contended {
            while self.serving.0.load(Ordering::Acquire) != ticket {
                core::hint::spin_loop();
            }
        }
        if !timing {
            return;
        }
        let now = crate::arch::cpu::tsc();
        if tracing {
            self.trace_start.store(before, Ordering::Relaxed);
            self.trace_acquired.store(now, Ordering::Relaxed);
            self.trace_contended.store(contended, Ordering::Relaxed);
        }
        #[cfg(feature = "turn_stats")]
        {
            self.stats
                .waited
                .fetch_add(now.wrapping_sub(before), Ordering::Relaxed);
            if contended {
                self.stats.contended.fetch_add(1, Ordering::Relaxed);
            }
            self.stats.acquired.store(now, Ordering::Relaxed);
        }
    }

    fn leave(&self) {
        #[cfg(feature = "turn_stats")]
        {
            let elapsed =
                crate::arch::cpu::tsc().wrapping_sub(self.stats.acquired.load(Ordering::Relaxed));
            self.stats.held.fetch_add(elapsed, Ordering::Relaxed);
            self.stats.count.fetch_add(1, Ordering::Relaxed);
        }
        // Snapshot under the ticket but dispatch after releasing it. A
        // newly enabled probe rejects acquisitions preceding its start.
        let sample = KERNEL_TURN.enabled().then(|| {
            let acquired = self.trace_acquired.load(Ordering::Relaxed);
            let held = crate::arch::cpu::tsc().saturating_sub(acquired);
            (
                self.trace_start.load(Ordering::Relaxed),
                acquired,
                held,
                self.trace_contended.load(Ordering::Relaxed),
            )
        });
        // Only the current ticket holder advances the counter.
        let current = self.serving.0.load(Ordering::Relaxed);
        self.serving
            .0
            .store(current.wrapping_add(1), Ordering::Release);
        if let Some((start, acquired, held, contended)) = sample {
            KERNEL_TURN.emit(
                self.pid(),
                start,
                acquired,
                held,
                if contended { CONTENDED } else { 0 },
                0,
            );
        }
    }

    /// Approximate concurrent snapshot. Totals include every acquisition,
    /// including those after leaving userspace, but exclude time outside.
    #[cfg(feature = "turn_stats")]
    pub(crate) fn turn_stats(&self) -> (u64, u64, u128, u128) {
        let ns = |cycles: &AtomicU64| {
            crate::arch::cpu::tsc_duration(cycles.load(Ordering::Relaxed)).as_nanos()
        };
        (
            self.stats.count.load(Ordering::Relaxed),
            self.stats.contended.load(Ordering::Relaxed),
            ns(&self.stats.waited),
            ns(&self.stats.held),
        )
    }

    pub(crate) fn poll<R>(&self, f: impl FnOnce() -> R) -> R {
        self.enter();
        let result = f();
        self.leave();
        result
    }

    /// Only for synchronous work in the current poll. The caller must
    /// release all process and VM locks before giving up its turn.
    pub(super) fn outside<R>(&self, f: impl FnOnce() -> R) -> R {
        self.leave();
        let result = f();
        self.enter();
        result
    }

    pub(super) fn user<R>(&self, f: impl FnOnce() -> R) -> R {
        let cpu = cpu_id();
        let word = &self.users[cpu / 64];
        let bit = 1 << (cpu % 64);
        let generation = self.generation.load(Ordering::Relaxed);
        // Publish before dropping the turn. A writer either sees this
        // CPU or finishes its change before the next user entry.
        word.fetch_or(bit, Ordering::Relaxed);
        let result = self.outside(|| {
            let result = f();
            // Acknowledge even on a simultaneous syscall, exception or
            // timer IRQ. Never wait for the kernel turn while still active.
            word.fetch_and(!bit, Ordering::Release);
            result
        });
        // No access to user memory is permitted between acknowledging
        // and flushing. CPUs between polls reload CR3 on their next poll.
        if generation != self.generation.load(Ordering::Relaxed) {
            flush_all();
        }
        result
    }

    /// Stop concurrent user accesses before touching live translations.
    /// Called under the kernel turn, before acquiring any other locks.
    /// The issuer can free frames as soon as all CPUs have acknowledged.
    /// One generation covers the whole range, even on partial failure.
    pub(crate) fn quiesce(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
        for (index, word) in self.users.iter().enumerate() {
            let mut mask = word.load(Ordering::Acquire);
            while mask != 0 {
                request_tlb_flush(index * 64 + mask.trailing_zeros() as usize);
                mask &= mask - 1;
            }
        }
        for word in &self.users {
            while word.load(Ordering::Acquire) != 0 {
                core::hint::spin_loop();
            }
        }
    }
}
