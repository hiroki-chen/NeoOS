//! Process-wide CPU accounting for NeoOS. The scheduler
//! charges only active polls. A pending future accrues no time while asleep.
use crate::arch::{
    cpu::{cpu_id, tsc, tsc_duration, MAX_CPU_NUM},
    PAGE_SIZE,
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;

#[derive(Default, Clone, Copy)]
pub struct CpuTime {
    total: u64,
    user: u64,
    pub minor: u64,
    pub major: u64,
    pub peak_pages: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub voluntary: u64,
    pub involuntary: u64,
}

// A page fault can interrupt a syscall holding the process lock. Accumulate
// on the CPU running this poll and fold into the process when it suspends.
#[repr(align(64))]
struct Faults {
    read_bytes: AtomicU64,
    write_bytes: AtomicU64,
    minor: AtomicU64,
    major: AtomicU64,
    peak: AtomicU64,
}

static FAULTS: [Faults; MAX_CPU_NUM] = [const {
    Faults {
        read_bytes: AtomicU64::new(0),
        write_bytes: AtomicU64::new(0),
        minor: AtomicU64::new(0),
        major: AtomicU64::new(0),
        peak: AtomicU64::new(0),
    }
}; MAX_CPU_NUM];

pub(crate) fn disk_read(bytes: usize) {
    FAULTS[cpu_id()]
        .read_bytes
        .fetch_add(bytes as u64, Ordering::Relaxed);
}

pub(crate) fn disk_write(bytes: usize) {
    FAULTS[cpu_id()]
        .write_bytes
        .fetch_add(bytes as u64, Ordering::Relaxed);
}

pub(crate) fn read_count() -> u64 {
    FAULTS[cpu_id()].read_bytes.load(Ordering::Relaxed)
}

pub(crate) fn record_fault(before: u64, resident: usize) {
    let f = &FAULTS[cpu_id()];
    let count = if f.read_bytes.load(Ordering::Relaxed) != before {
        &f.major
    } else {
        &f.minor
    };
    count.fetch_add(1, Ordering::Relaxed);
    f.peak.fetch_max(resident as u64, Ordering::Relaxed);
}

impl CpuTime {
    pub fn add(&mut self, other: Self) {
        self.total = self.total.saturating_add(other.total);
        self.user = self.user.saturating_add(other.user);
        self.minor = self.minor.saturating_add(other.minor);
        self.major = self.major.saturating_add(other.major);
        self.peak_pages = self.peak_pages.max(other.peak_pages);
        self.read_bytes = self.read_bytes.saturating_add(other.read_bytes);
        self.write_bytes = self.write_bytes.saturating_add(other.write_bytes);
        self.voluntary = self.voluntary.saturating_add(other.voluntary);
        self.involuntary = self.involuntary.saturating_add(other.involuntary);
    }

    pub fn total(self) -> Duration {
        tsc_duration(self.total)
    }

    /// User and total time in TSC cycles.
    pub fn cycles(self) -> [u64; 2] {
        [self.user, self.total]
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
        output[4] = self.peak_pages * (PAGE_SIZE / 1024) as u64;
        output[8] = self.minor;
        output[9] = self.major;
        output[16] = self.voluntary;
        output[17] = self.involuntary;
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
    // A CPU runs at most one poll at a time. Siblings may overlap on
    // different CPUs, each with its own fault counters and start TSC.
    active: Vec<(usize, u64)>,
    last_cpu: usize,
    preempted: bool,
}

impl Accounting {
    pub fn resume(&mut self, cpu: usize, resident: usize) {
        let f = &FAULTS[cpu];
        f.read_bytes.store(0, Ordering::Relaxed);
        f.write_bytes.store(0, Ordering::Relaxed);
        f.minor.store(0, Ordering::Relaxed);
        f.major.store(0, Ordering::Relaxed);
        f.peak.store(resident as u64, Ordering::Relaxed);
        self.preempted = false;
        self.last_cpu = cpu;
        self.active.push((cpu, tsc()));
    }

    pub fn preempt(&mut self) {
        self.preempted = true;
    }

    pub fn suspend(&mut self) {
        if self.preempted {
            self.own.involuntary += 1;
        } else {
            self.own.voluntary += 1;
        }
    }

    pub fn last_cpu(&self) -> usize {
        self.last_cpu
    }

    pub fn running(&self) -> bool {
        !self.active.is_empty()
    }

    pub fn charge_user(&mut self, elapsed: u64) {
        USER[cpu_id()].fetch_add(elapsed, Ordering::Relaxed);
        self.own.user = self.own.user.saturating_add(elapsed);
    }

    fn sample(cpu: usize, start: u64, now: u64) -> CpuTime {
        let f = &FAULTS[cpu];
        CpuTime {
            total: now.saturating_sub(start),
            minor: f.minor.load(Ordering::Relaxed),
            major: f.major.load(Ordering::Relaxed),
            peak_pages: f.peak.load(Ordering::Relaxed),
            read_bytes: f.read_bytes.load(Ordering::Relaxed),
            write_bytes: f.write_bytes.load(Ordering::Relaxed),
            ..Default::default()
        }
    }

    pub fn current(&self) -> CpuTime {
        let mut usage = self.own;
        let now = tsc();
        for &(cpu, start) in &self.active {
            usage.add(Self::sample(cpu, start, now));
        }
        usage
    }

    pub fn pause(&mut self) {
        let cpu = cpu_id();
        let Some(i) = self.active.iter().position(|&(id, _)| id == cpu) else {
            return; // exit_process already froze the final sample
        };
        let (_, start) = self.active.swap_remove(i);
        let sample = Self::sample(cpu, start, tsc());
        BUSY[cpu].fetch_add(sample.total, Ordering::Relaxed);
        self.own.add(sample);
        self.last_cpu = cpu;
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

/// User and total cycles of all CPUs since boot.
pub fn total_cycles() -> [u64; 2] {
    [&USER, &BUSY].map(|cpus| cpus.iter().map(|n| n.load(Ordering::Relaxed)).sum())
}

pub fn cpu_ticks(id: usize, elapsed: u64) -> [u64; 3] {
    let cpu = CpuTime {
        user: USER[id].load(Ordering::Relaxed),
        total: BUSY[id].load(Ordering::Relaxed),
        ..Default::default()
    };
    let [user, sys] = cpu.ticks();
    [user, sys, elapsed.saturating_sub(user + sys)]
}
