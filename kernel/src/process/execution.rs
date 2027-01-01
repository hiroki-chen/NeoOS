//! A process has one kernel turn at a time, but any number of CPUs may
//! run its userspace, populate missing pages and handle nonblocking
//! syscall fast paths in the active set. The turn lasts only
//! until the current poll suspends. No syscall keeps it across a sleep.
use crate::arch::{
    cpu::{cpu_id, MAX_CPU_NUM},
    interrupt::ipi::request_tlb_flush,
};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use x86_64::instructions::tlb::flush_all;

// All contenders poll this line. Keep new arrivals and writes to
// the active CPU set from invalidating it on every trap.
#[repr(align(64))]
#[derive(Default)]
struct Serving(AtomicUsize);

#[derive(Default)]
pub(crate) struct Execution {
    next: AtomicUsize,
    serving: Serving,
    users: [AtomicU64; MAX_CPU_NUM.div_ceil(64)],
    generation: AtomicU64,
    syscall_epoch: AtomicU64,
    pub(crate) futexes: crate::sync::futex::Futexes,
}

impl Execution {
    // The process lock serializes signal and stop notifications with
    // taking the snapshot on user entry. Futex queues synchronize separately.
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
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);
        while self.serving.0.load(Ordering::Acquire) != ticket {
            core::hint::spin_loop();
        }
    }

    fn leave(&self) {
        // Only the current ticket holder advances the counter.
        let current = self.serving.0.load(Ordering::Relaxed);
        self.serving
            .0
            .store(current.wrapping_add(1), Ordering::Release);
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
