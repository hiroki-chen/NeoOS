//! Check at boot that every CPU reads the same time-stamp counter.
//!
//! CPUID cannot answer this. A hypervisor commonly hides the invariant-TSC
//! bit even though it keeps the virtual counters together, and firmware can
//! offset the counter of a physical CPU. Compare the readings instead.
use core::{
    hint::spin_loop,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

const ROUNDS: usize = 1000;

// Written in every round. Keep it away from the counters CPUs wait on.
#[repr(align(64))]
struct Latest(AtomicU64);

pub struct Agreement {
    latest: Latest,
    arrived: AtomicUsize,
    sampled: AtomicUsize,
    finished: AtomicUsize,
    warped: AtomicBool,
}

impl Agreement {
    pub const fn new() -> Self {
        Self {
            latest: Latest(AtomicU64::new(0)),
            arrived: AtomicUsize::new(0),
            sampled: AtomicUsize::new(0),
            finished: AtomicUsize::new(0),
            warped: AtomicBool::new(false),
        }
    }

    /// Each CPU calls this once, and all of them wait for the last one.
    /// Return false to everybody if any CPU read an earlier time than one
    /// already published by another CPU. That is the order in which two
    /// callers of an unclamped clock could see time run backwards.
    pub fn check(&self, cpus: usize, clock: impl Fn() -> u64) -> bool {
        let meet = |counter: &AtomicUsize| {
            counter.fetch_add(1, Ordering::AcqRel);
            while counter.load(Ordering::Acquire) < cpus {
                spin_loop();
            }
        };
        meet(&self.arrived);
        // Keep comparing until the slowest CPU has finished its rounds. A
        // hypervisor may suspend one virtual CPU while the others sample.
        let mut round = 0;
        while round < ROUNDS || self.sampled.load(Ordering::Acquire) < cpus {
            let seen = self.latest.0.load(Ordering::Acquire);
            let now = clock();
            if now < seen {
                self.warped.store(true, Ordering::Relaxed);
            }
            self.latest.0.fetch_max(now, Ordering::AcqRel);
            round += 1;
            if round == ROUNDS {
                self.sampled.fetch_add(1, Ordering::AcqRel);
            }
        }
        meet(&self.finished);
        !self.warped.load(Ordering::Relaxed)
    }
}
