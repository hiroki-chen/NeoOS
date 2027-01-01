//! Trace programs receive a completed operation and the current CPU's
//! counter bank. No process, task or user memory pointers are exposed.
use crate::{abi, Error};

// Compatibility with early v1 modules that registered a fixed bitmask.
pub const KERNEL_TURN: u32 = 1;
pub const FUTEX_WAIT: u32 = 2;
pub const FUTEX_WAKE: u32 = 4;
pub const ALL: u32 = KERNEL_TURN | FUTEX_WAIT | FUTEX_WAKE;
#[doc(hidden)]
pub const LEGACY_NAMES: [&str; 3] = ["kernel_turn", "futex_wait", "futex_wake"];
pub const COUNTERS: usize = 16;
pub const KEY_LEN: usize = 24;
#[doc(hidden)]
pub const TRACE: u16 = 3;

/// One completed operation. The CPU is the one that completed the work.
/// For a turn, elapsed_ns is ticket acquisition time. Futex wait time
/// includes time suspended, and result is the return value or -errno.
#[repr(C)]
pub struct Event {
    pub pid: u64,
    pub cpu: u32,
    /// One bit per selector in this program's declaration order.
    pub point: u32,
    pub elapsed_ns: u64,
    pub held_ns: u64,
    pub result: i64,
    pub flags: u32,
    pub reserved: u32,
}

pub const CONTENDED: u32 = 1;
pub const FAST: u32 = 2;
pub const BITSET: u32 = 4;

/// A fixed-size array. A callback has exclusive access to its local row.
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct PerCpuMap([u64; COUNTERS]);

impl PerCpuMap {
    /// Out-of-range keys are ignored. Counters saturate on overflow.
    pub fn add(&mut self, key: usize, value: u64) {
        if let Some(slot) = self.0.get_mut(key) {
            *slot = slot.saturating_add(value);
        }
    }

    pub fn values(&self) -> &[u64; COUNTERS] {
        &self.0
    }
}

/// The kernel invokes this callback on the hot path. It must be bounded,
/// nonblocking, nonrecursive and safe to invoke on multiple CPUs at once.
pub trait TraceProgram {
    /// Exact event names or prefixes ending with a single `*`.
    const EVENTS: &'static [&'static str] = &[];
    /// Legacy v1 bitmask. Leave at zero for named subscriptions.
    const POINTS: u32 = 0;
    /// Names of the counters in map index order.
    const KEYS: &'static [&'static str];
    fn observe(event: &Event, map: &mut PerCpuMap);
}

/// The optional START output occupies the otherwise unused trace state
/// buffer. Old modules ignore it and keep returning a nonzero bitmask.
#[doc(hidden)]
#[repr(C, align(8))]
pub struct Selectors(pub [[u8; 48]; 16]);

impl Default for Selectors {
    fn default() -> Self {
        Self([[0; 48]; 16])
    }
}

#[doc(hidden)]
pub const fn valid_name(name: &str, allow_prefix: bool) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= 48 {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !(b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'-' | b'.' | b':' | b'/')
            || (allow_prefix && b == b'*' && i + 1 == bytes.len()))
        {
            return false;
        }
        i += 1;
    }
    true
}

impl Selectors {
    pub const fn for_program<T: TraceProgram>() -> Self {
        let mut names = [[0; 48]; 16];
        assert!(T::EVENTS.len() <= names.len());
        let mut i = 0;
        while i < T::EVENTS.len() {
            let s = T::EVENTS[i].as_bytes();
            assert!(valid_name(T::EVENTS[i], true));
            let mut j = 0;
            while j < s.len() {
                names[i][j] = s[j];
                j += 1;
            }
            i += 1;
        }
        Self(names)
    }
}

#[doc(hidden)]
#[repr(C)]
#[derive(Default)]
pub struct Config {
    pub points: u32,
    pub names: [[u8; KEY_LEN]; COUNTERS],
}

impl Config {
    pub const fn for_program<T: TraceProgram>() -> Self {
        assert!((T::POINTS != 0) == T::EVENTS.is_empty() && T::POINTS & !ALL == 0);
        assert!(!T::KEYS.is_empty() && T::KEYS.len() <= COUNTERS);
        let mut names = [[0; KEY_LEN]; COUNTERS];
        let mut i = 0;
        while i < T::KEYS.len() {
            let key = T::KEYS[i].as_bytes();
            assert!(!key.is_empty() && key.len() < KEY_LEN);
            let mut j = 0;
            while j < key.len() {
                assert!(key[j].is_ascii_alphanumeric() || key[j] == b'_');
                names[i][j] = key[j];
                j += 1;
            }
            i += 1;
        }
        Self {
            points: T::POINTS,
            names,
        }
    }
}

/// # Safety
/// START receives an aligned writable Config and optionally a disjoint
/// writable Selectors buffer. TRACE receives an immutable
/// Event and exclusive access to the CPU's PerCpuMap, valid for this call.
#[doc(hidden)]
pub unsafe fn dispatch<T: TraceProgram>(ptr: *const abi::Request) -> i64 {
    let req = unsafe { &*ptr };
    if req.abi == abi::ABI {
        match req.op {
            abi::START if req.len == size_of::<Config>() => {
                if !T::EVENTS.is_empty() {
                    if req.state.is_null() || req.state_capacity as usize != size_of::<Selectors>()
                    {
                        return -(Error::Unsupported as i64);
                    }
                    unsafe {
                        req.state
                            .cast::<Selectors>()
                            .write(const { Selectors::for_program::<T>() })
                    };
                }
                unsafe {
                    req.data
                        .cast::<Config>()
                        .write(const { Config::for_program::<T>() })
                };
                return 0;
            }
            TRACE
                if req.len == size_of::<Event>()
                    && req.state_capacity as usize == size_of::<PerCpuMap>() =>
            {
                unsafe {
                    T::observe(
                        &*req.data.cast::<Event>(),
                        &mut *req.state.cast::<PerCpuMap>(),
                    )
                };
                return 0;
            }
            _ => {}
        }
    }
    -(Error::Invalid as i64)
}

/// Export a trace program with a named per-CPU map.
#[macro_export]
macro_rules! tracepoint {
    ($name:literal, keys: [$($key:literal),+ $(,)?], $($pattern:literal => $handler:expr),+ $(,)?) => {
        struct NextTrace;
        impl $crate::trace::TraceProgram for NextTrace {
            const EVENTS: &'static [&'static str] = &[$($pattern),+];
            const KEYS: &'static [&'static str] = &[$($key),+];

            fn observe(event: &$crate::trace::Event, map: &mut $crate::trace::PerCpuMap) {
                type Handler = fn(&$crate::trace::Event, &mut $crate::trace::PerCpuMap);
                const HANDLERS: &[Handler] = &[$($handler),+];
                if let Some(callback) = HANDLERS.get(event.point.trailing_zeros() as usize) {
                    callback(event, map);
                }
            }
        }
        $crate::tracepoint!($name, NextTrace);
    };
    ($name:literal, $ty:ty) => {
        $crate::__next_image!($crate::abi::Metadata::trace($name), |req| {
            unsafe { $crate::trace::dispatch::<$ty>(req) }
        });
    };
}
