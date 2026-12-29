//! CPU accounting for NeoOS's single-threaded processes. The scheduler
//! charges only active polls. A pending future accrues no time while asleep.
use crate::arch::cpu::{tsc, tsc_duration};
use core::time::Duration;

#[derive(Default, Clone, Copy)]
pub struct CpuTime {
    total: u64,
    user: u64,
}

impl CpuTime {
    pub fn add(&mut self, other: Self) {
        self.total = self.total.saturating_add(other.total);
        self.user = self.user.saturating_add(other.user);
    }

    pub fn total(self) -> Duration {
        tsc_duration(self.total)
    }

    fn parts(self) -> (Duration, Duration) {
        (
            tsc_duration(self.user),
            tsc_duration(self.total.saturating_sub(self.user)),
        )
    }

    /// Linux x86-64 rusage consists of two timevals followed by 14 longs.
    /// Initialize even the counters which we do not yet collect.
    pub fn rusage(self) -> [u64; 18] {
        let mut output = [0; 18];
        let (user, system) = self.parts();
        output[..4].copy_from_slice(&[
            user.as_secs(),
            user.subsec_micros() as u64,
            system.as_secs(),
            system.subsec_micros() as u64,
        ]);
        output
    }

    pub fn ticks(self) -> [u64; 2] {
        // x86-64 USER_HZ = 100.
        let (user, sys) = self.parts();
        [
            (user.as_millis() / 10) as u64,
            (sys.as_millis() / 10) as u64,
        ]
    }
}

#[derive(Default)]
pub struct Accounting {
    own: CpuTime,
    pub children: CpuTime,
    running_since: Option<u64>,
}

impl Accounting {
    pub fn resume(&mut self) {
        self.running_since = Some(tsc());
    }

    pub fn charge_user(&mut self, elapsed: u64) {
        self.own.user = self.own.user.saturating_add(elapsed);
    }

    pub fn current(&self) -> CpuTime {
        let mut usage = self.own;
        if let Some(start) = self.running_since {
            usage.total = usage.total.saturating_add(tsc().saturating_sub(start));
        }
        usage
    }

    pub fn pause(&mut self) {
        self.own = self.current();
        self.running_since = None;
    }

    pub fn with_children(&self) -> CpuTime {
        let mut usage = self.current();
        usage.add(self.children);
        usage
    }
}
