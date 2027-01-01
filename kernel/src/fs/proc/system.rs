//! System-wide statistics. No process locks are taken during path lookup.
use super::{mounts, String, JOURNAL_FS, JOURNAL_ID, PROC_ID, SYS_ID};
use crate::{
    arch::cpu::{cpuid, CPU_NUM},
    fs::devfs::{DEVICE_ID, DEVPTS_ID},
    process::usage::{cpu_ticks, uptime_ticks},
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};
use alloc::format;
use core::{
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering},
};

static PROCESSES: AtomicU64 = AtomicU64::new(0);
static LAST_PID: AtomicU64 = AtomicU64::new(0);
pub(super) fn registered(pid: u64) {
    PROCESSES.fetch_add(1, Ordering::Relaxed);
    LAST_PID.store(pid, Ordering::Relaxed);
}

pub(super) fn loadavg() -> String {
    use crate::process::{scheduler, thread::THREAD_TABLE, usage};
    let mut line = String::new();
    for load in usage::load_averages() {
        let hundredths = (load * 100 + 32768) >> 16;
        let _ = write!(line, "{}.{:02} ", hundredths / 100, hundredths % 100);
    }
    let _ = writeln!(
        line,
        "{}/{} {}",
        scheduler::runnable(),
        THREAD_TABLE.read().len(),
        LAST_PID.load(Ordering::Relaxed)
    );
    line
}

fn cpus() -> usize {
    CPU_NUM.get().copied().unwrap_or(1)
}

pub(super) fn uptime() -> String {
    let now = uptime_ticks();
    let idle = (0..cpus()).map(|i| cpu_ticks(i, now)[2]).sum::<u64>();
    format!(
        "{}.{:02} {}.{:02}\n",
        now / 100,
        now % 100,
        idle / 100,
        idle % 100
    )
}

pub(super) fn stat() -> String {
    let now = uptime_ticks();
    let mut per_cpu = String::new();
    let (mut user, mut sys, mut idle) = (0, 0, 0);
    for id in 0..cpus() {
        let [u, s, i] = cpu_ticks(id, now);
        let _ = writeln!(per_cpu, "cpu{id} {u} 0 {s} {i} 0 0 0 0 0 0");
        user += u;
        sys += s;
        idle += i;
    }
    static BOOT: OnceLock<u64> = OnceLock::new();
    let boot = BOOT.get_or_init(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_sub(now / 100)
    });
    let count = PROCESSES.load(Ordering::Relaxed);
    format!("cpu  {user} 0 {sys} {idle} 0 0 0 0 0 0\n{per_cpu}btime {boot}\nprocesses {count}\n")
}

pub(super) fn cpuinfo() -> String {
    let id = cpuid();
    let vendor = id.get_vendor_info();
    let brand = id.get_processor_brand_string();
    let features = id.get_feature_info();
    let mut out = String::new();
    for i in 0..cpus() {
        let _ = writeln!(out, "processor\t: {i}");
        if let Some(v) = &vendor {
            let _ = writeln!(out, "vendor_id\t: {}", v.as_str());
        }
        if let Some(f) = &features {
            let _ = writeln!(
                out,
                "cpu family\t: {}\nmodel\t\t: {}\nstepping\t: {}",
                f.family_id(),
                f.model_id(),
                f.stepping_id()
            );
        }
        if let Some(b) = &brand {
            let _ = writeln!(out, "model name\t: {}", b.as_str().trim());
        }
        out.push('\n');
    }
    out
}

/// The first block driver supplies /dev/sda in the mount table. Linux
/// diskstats counts 512-byte sectors. Merge and time fields are untracked.
pub(super) fn diskstats() -> String {
    let Some(device) = crate::drivers::BLOCK_DRIVERS.read().first().cloned() else {
        return String::new();
    };
    let s = device.statistics();
    format!(
        "8 0 sda {} 0 {} 0 {} 0 {} 0 0 0 0\n",
        s.reads, s.read_sectors, s.writes, s.written_sectors,
    )
}

pub(super) fn filesystems() -> String {
    let mut out = String::new();
    #[cfg(feature = "mount_apfs")]
    out.push_str("\tapfs\n");
    #[cfg(feature = "mount_sfs")]
    out.push_str("\tsfs\n");
    out.push_str(
        "nodev\ttmpfs\nnodev\tproc\nnodev\tsysfs\nnodev\tdevfs\nnodev\tdevpts\nnodev\tcgroup2\n",
    );
    if JOURNAL_FS.is_some() {
        out.push_str("nodev\tapfs-journal\n");
    }
    out
}

fn mount_device(fs: &str) -> usize {
    match fs {
        "devfs" => DEVICE_ID,
        "devpts" => DEVPTS_ID,
        "proc" => PROC_ID,
        "sysfs" => SYS_ID,
        "apfs-journal" => JOURNAL_ID,
        "cgroup2" => crate::fs::cgroup::DEVICE_ID,
        _ => 0,
    }
}

/// The initial mount namespace has one mount per device. Use the same
/// numbering as /proc/self/mountinfo, including on images missing a mount.
pub(crate) fn mount_id(dev: usize) -> Option<u64> {
    crate::fs::MOUNTS
        .get()?
        .lines()
        .position(|line| {
            line.split_whitespace()
                .nth(2)
                .is_some_and(|fs| mount_device(fs) == dev)
        })
        .map(|i| i as u64 + 1)
}

pub(super) fn mountinfo() -> String {
    // Parent mounts precede children in /proc/mounts. Device IDs match stat(2).
    let mut out = String::new();
    let mut dev_id = 1;
    let mut sys_id = 1;
    for (i, line) in mounts().lines().enumerate() {
        let mut fields = line.split_whitespace();
        let (Some(source), Some(path), Some(fs), Some(mode)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let id = i + 1;
        let device = mount_device(fs);
        let parent = match fs {
            "devfs" => {
                dev_id = id;
                1
            }
            "devpts" => dev_id,
            "sysfs" => {
                sys_id = id;
                1
            }
            "apfs-journal" | "cgroup2" => sys_id,
            _ => 1,
        };
        let _ = writeln!(
            out,
            "{id} {parent} 0:{device} / {path} {mode} - {fs} {source} {mode}"
        );
    }
    out
}
