//! Hooks run with interrupts off. They never acquire the extension registry,
//! process, VM or futex locks. Only readers and control operations can contend
//! with a CPU for its cache-line-aligned counter bank.
use super::{monotonic_ns, Entry, Request, SLOTS};
use crate::{
    arch::cpu::{cpu_id, tsc, tsc_duration, MAX_CPU_NUM},
    error::{Errno, KResult},
};
use alloc::{string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use neoos_next::{abi, trace::*};
use rcore_fs::vfs::{self, FsError};
use spin::{Mutex, Once};

// There are no slots without tracepoints.
#[allow(clippy::absurd_extreme_comparisons)]
const _: () = assert!(SLOTS <= 32);
static PROBES: [Once<Arc<Probe>>; SLOTS] = [const { Once::new() }; SLOTS];

/// Each invocation contributes a pointer to the kernel's read-only site
/// table. The mutable gate is private to that site, even for repeated names.
#[macro_export]
macro_rules! tracepoint {
    (static $id:ident = $name:literal) => {
        static $id: $crate::drivers::next::trace::Site =
            $crate::drivers::next::trace::Site::new($name);
        const _: () = {
            #[used]
            #[unsafe(link_section = ".next.sites")]
            static SITE: &$crate::drivers::next::trace::Site = &$id;
        };
    };
    ($name:literal, pid = $pid:expr $(, result = $result:expr)? $(, flags = $flags:expr)? $(,)?) => {{
        $crate::tracepoint!(static POINT = $name);
        let stamp = POINT.begin();
        if stamp != 0 {
            let result = $crate::tracepoint!(@default $($result)?);
            let flags = $crate::tracepoint!(@default $($flags)?);
            POINT.emit($pid, stamp, stamp, 0, flags, result);
        }
    }};
    (@default) => { 0 };
    (@default $expr:expr) => { $expr };
}

pub(crate) struct Site {
    name: &'static str,
    active: AtomicU32,
    // Program-local selector indices resolved once before publication.
    selectors: [AtomicU8; SLOTS],
}

impl Site {
    pub(crate) const fn new(name: &'static str) -> Self {
        assert!(valid_name(name, false));
        Self {
            name,
            active: AtomicU32::new(0),
            selectors: [const { AtomicU8::new(0) }; SLOTS],
        }
    }

    #[inline]
    pub(crate) fn enabled(&self) -> bool {
        self.active.load(Ordering::Relaxed) != 0
    }

    #[inline]
    pub(crate) fn begin(&self) -> u64 {
        if self.enabled() {
            tsc()
        } else {
            0
        }
    }

    #[inline(never)]
    pub(crate) fn emit(&self, pid: u64, start: u64, end: u64, held: u64, flags: u32, result: i64) {
        let mut bits = self.active.load(Ordering::Acquire);
        let ns = |cycles| tsc_duration(cycles).as_nanos() as u64;
        let mut event = Event {
            point: 0,
            pid,
            cpu: cpu_id() as u32,
            flags,
            result,
            reserved: 0,
            elapsed_ns: if start == end {
                0
            } else {
                ns(end.saturating_sub(start))
            },
            held_ns: if held == 0 { 0 } else { ns(held) },
        };
        while bits != 0 {
            let slot = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if let Some(probe) = PROBES[slot].get() {
                event.point = 1 << self.selectors[slot].load(Ordering::Relaxed);
                probe.observe(start, &event);
            }
        }
    }
}

fn sites() -> &'static [&'static Site] {
    unsafe extern "C" {
        static __next_sites_start: u8;
        static __next_sites_end: u8;
    }
    let start = &raw const __next_sites_start;
    let bytes = (&raw const __next_sites_end).addr() - start.addr();
    // SAFETY: linker.ld aligns and keeps a contiguous sequence of pointers
    // emitted only by tracepoint!. Both the table and sites live until reboot.
    unsafe { core::slice::from_raw_parts(start.cast::<&Site>(), bytes / size_of::<&Site>()) }
}

pub(crate) fn list() -> String {
    let mut names: Vec<_> = sites().iter().map(|s| s.name).collect();
    names.sort_unstable();
    names.dedup();
    let mut out = String::new();
    for name in names {
        out.push_str(name);
        out.push('\n');
    }
    out
}

struct Binding {
    site: &'static Site,
    selector: u8,
}

/// Resolve all names before publishing anything. Multiple sites may report
/// the same event. A site must have only one matching handler per program.
fn resolve(mask: u32, names: &Selectors) -> KResult<Vec<Binding>> {
    let mut bindings: Vec<Binding> = Vec::new();
    let mut bind = |index: usize, pattern: &str| -> KResult<()> {
        let before = bindings.len();
        for &site in sites() {
            let matches = match pattern.strip_suffix('*') {
                Some(prefix) => site.name.starts_with(prefix),
                None => site.name == pattern,
            };
            if matches {
                if bindings.iter().any(|b| core::ptr::eq(b.site, site)) {
                    return Err(Errno::EINVAL);
                }
                bindings.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
                bindings.push(Binding {
                    site,
                    selector: index as u8,
                });
            }
        }
        if bindings.len() == before {
            return Err(Errno::ENOENT);
        }
        Ok(())
    };
    if mask != 0 {
        for (i, name) in LEGACY_NAMES.iter().enumerate() {
            if mask & (1 << i) != 0 {
                bind(i, name)?;
            }
        }
    } else {
        let mut finished = false;
        for (i, field) in names.0.iter().enumerate() {
            let end = field.iter().position(|&b| b == 0).ok_or(Errno::EINVAL)?;
            if field[end..].iter().any(|&b| b != 0) {
                return Err(Errno::EINVAL);
            }
            if end == 0 {
                finished = true;
                continue;
            }
            let name = core::str::from_utf8(&field[..end]).map_err(|_| Errno::EINVAL)?;
            if finished || !valid_name(name, true) {
                return Err(Errno::EINVAL);
            }
            bind(i, name)?;
        }
    }
    if bindings.is_empty() {
        return Err(Errno::EINVAL);
    }
    Ok(bindings)
}

#[repr(align(64))]
#[derive(Default)]
struct Row(Mutex<PerCpuMap>);

pub(super) struct Probe {
    entry: Entry,
    config: Config,
    bindings: Vec<Binding>,
    slot: usize,
    rows: Vec<Row>,
    control: Mutex<()>,
    since: AtomicU64,
    pid: AtomicU64,
}

impl Probe {
    pub(super) fn new(entry: Entry, slot: usize) -> KResult<Arc<Self>> {
        let mut config = Config::default();
        let mut names = Selectors::default();
        let request = Request {
            abi: abi::ABI,
            op: abi::START,
            state_capacity: size_of::<Selectors>() as u32,
            state: (&raw mut names).cast(),
            data: (&raw mut config).cast(),
            len: size_of::<Config>(),
            offset: 0,
            monotonic_ns,
        };
        // SAFETY: The image remains live throughout initialization. The
        // outputs are disjoint Config and Selectors, validated before publication.
        if unsafe { entry(&request) } != 0 || config.points & !ALL != 0 {
            return Err(Errno::EINVAL);
        }
        for (i, name) in config.names.iter().enumerate() {
            let len = name.iter().position(|&b| b == 0).ok_or(Errno::EINVAL)?;
            if name[len..].iter().any(|&b| b != 0)
                || !name[..len]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
                || (len == 0 && i == 0)
                || (len != 0
                    && config.names[..i]
                        .iter()
                        .any(|old| old[0] == 0 || old == name))
            {
                return Err(Errno::EINVAL);
            }
        }
        let bindings = resolve(config.points, &names)?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(MAX_CPU_NUM)
            .map_err(|_| Errno::ENOMEM)?;
        rows.resize_with(MAX_CPU_NUM, Row::default);
        Ok(Arc::new(Self {
            entry,
            config,
            bindings,
            slot,
            rows,
            control: Mutex::new(()),
            since: AtomicU64::new(0),
            pid: AtomicU64::new(0),
        }))
    }

    pub(super) fn publish(self: &Arc<Self>) {
        for binding in &self.bindings {
            binding.site.selectors[self.slot].store(binding.selector, Ordering::Relaxed);
        }
        PROBES[self.slot].call_once(|| self.clone());
        self.configure(Some(0));
    }

    fn configure(&self, start: Option<u64>) {
        let _guard = self.control.lock();
        let bit = 1 << self.slot;
        for binding in &self.bindings {
            binding.site.active.fetch_and(!bit, Ordering::Release);
        }
        self.since.store(0, Ordering::Release);
        // Drain in-flight callbacks. Writers recheck the start timestamp
        // under this same row lock, including after an async wait resumes.
        for row in &self.rows {
            let mut map = row.0.lock();
            if start.is_some() {
                *map = PerCpuMap::default();
            }
        }
        if let Some(pid) = start {
            self.pid.store(pid, Ordering::Relaxed);
            self.since.store(tsc(), Ordering::Release);
            for binding in &self.bindings {
                binding.site.active.fetch_or(bit, Ordering::Release);
            }
        }
    }

    // Fixed-width little-endian stream. The header contains running, pid
    // and counter names. Each subsequent row has COUNTERS u64 values.
    pub(super) fn read(&self, offset: usize, dst: &mut [u8]) -> usize {
        const HEADER: usize = 16 + COUNTERS * KEY_LEN;
        if offset < HEADER {
            let mut header = [0; HEADER];
            let running = self.since.load(Ordering::Acquire) != 0;
            header[..8].copy_from_slice(&u64::from(running).to_le_bytes());
            header[8..16].copy_from_slice(&self.pid.load(Ordering::Relaxed).to_le_bytes());
            header[16..].copy_from_slice(self.config.names.as_flattened());
            let n = dst.len().min(HEADER - offset);
            dst[..n].copy_from_slice(&header[offset..offset + n]);
            return n;
        }
        let mut pos = offset - HEADER;
        let mut copied = 0;
        while copied < dst.len() {
            let Some(row) = self.rows.get(pos / size_of::<PerCpuMap>()) else {
                break;
            };
            let snapshot = *row.0.lock();
            let mut bytes = [0; COUNTERS * 8];
            for (i, val) in snapshot.values().iter().enumerate() {
                bytes[i * 8..i * 8 + 8].copy_from_slice(&val.to_le_bytes());
            }
            let data = &bytes[pos % bytes.len()..];
            let n = data.len().min(dst.len() - copied);
            dst[copied..copied + n].copy_from_slice(&data[..n]);
            pos += n;
            copied += n;
        }
        copied
    }

    pub(super) fn write(&self, src: &[u8]) -> vfs::Result<usize> {
        let pid = u64::from_le_bytes(src.try_into().map_err(|_| FsError::InvalidParam)?);
        self.configure((pid != u64::MAX).then_some(pid));
        Ok(src.len())
    }

    fn observe(&self, start: u64, event: &Event) {
        let Some(row) = self.rows.get(event.cpu as usize) else {
            return;
        };
        let mut map = row.0.lock();
        let since = self.since.load(Ordering::Acquire);
        let pid = self.pid.load(Ordering::Relaxed);
        if since == 0 || since > start || (pid != 0 && pid != event.pid) {
            return;
        }
        let req = Request {
            abi: abi::ABI,
            op: TRACE,
            state_capacity: size_of::<PerCpuMap>() as u32,
            state: (&raw mut *map).cast(),
            data: core::ptr::from_ref(event).cast_mut().cast(),
            len: size_of::<Event>(),
            offset: 0,
            monotonic_ns,
        };
        // SAFETY: A published image is pinned until reboot. Its ABI permits
        // concurrent invocation with separate per-CPU state and read-only events.
        unsafe { (self.entry)(&req) };
    }
}
