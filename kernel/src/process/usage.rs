//! Process-wide CPU accounting for NeoOS. The scheduler
//! charges only active polls. A pending future accrues no time while asleep.
use crate::arch::cpu::{tsc, tsc_duration, MAX_CPU_NUM};
use core::sync::atomic::{AtomicU64, Ordering};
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
    last_cpu: usize,
}

impl Accounting {
    pub fn resume(&mut self, cpu: usize) {
        self.last_cpu = cpu;
        self.running_since = Some(tsc());
    }

    pub fn last_cpu(&self) -> usize {
        self.last_cpu
    }

    pub fn running(&self) -> bool {
        self.running_since.is_some()
    }

    pub fn charge_user(&mut self, elapsed: u64) {
        USER[self.last_cpu].fetch_add(elapsed, Ordering::Relaxed);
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
        let end = self.current();
        if self.running() {
            BUSY[self.last_cpu].fetch_add(end.total - self.own.total, Ordering::Relaxed);
        }
        self.own = end;
        self.running_since = None;
    }

    pub fn with_children(&self) -> CpuTime {
        let mut usage = self.current();
        usage.add(self.children);
        usage
    }
}

pub fn uptime_ticks() -> u64 {
    (crate::arch::interrupt::timer::monotonic().as_millis() / 10) as u64
}

// The BSP's 100 Hz timer samples the run queue every five seconds.
// Weights are round((1 - exp(-5 / seconds)) * 2^16) for 1, 5 and 15 minutes.
// Keep the same fixed point representation as sysinfo(2).
static LOAD: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
pub fn sample_load() {
    let current = super::scheduler::runnable() << 16;
    for (avg, weight) in LOAD.iter().zip([5240, 1083, 363]) {
        let prev = avg.load(Ordering::Relaxed);
        let next = (prev * (65536 - weight) + current * weight + 32768) >> 16;
        avg.store(next, Ordering::Relaxed);
    }
}

pub fn load_averages() -> [u64; 3] {
    LOAD.each_ref().map(|v| v.load(Ordering::Relaxed))
}

// Keep totals independent of process lifetime and charge each poll to the
// CPU that actually ran it, even if a later poll runs on another CPU.
static USER: [AtomicU64; MAX_CPU_NUM] = [const { AtomicU64::new(0) }; MAX_CPU_NUM];
static BUSY: [AtomicU64; MAX_CPU_NUM] = [const { AtomicU64::new(0) }; MAX_CPU_NUM];

pub fn cpu_ticks(id: usize, elapsed: u64) -> [u64; 3] {
    let cpu = CpuTime {
        user: USER[id].load(Ordering::Relaxed),
        total: BUSY[id].load(Ordering::Relaxed),
    };
    let [user, sys] = cpu.ticks();
    [user, sys, elapsed.saturating_sub(user + sys)]
}
