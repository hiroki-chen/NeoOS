//! CPU numbers, the cycle counter and floating-point state.
use crate::random::valid_seed;
use alloc::string::String;
use core::{arch::asm, fmt::Write, sync::atomic::AtomicUsize, time::Duration};
use spin::Once;

/// More than any machine in sight has.
pub const MAX_CPU_NUM: usize = 64;
/// CPUs besides the boot CPU. None of them is started yet.
pub static AP_UP_NUM: AtomicUsize = AtomicUsize::new(0);
pub static CPU_NUM: Once<usize> = Once::new();
pub static BSP_ID: Once<u32> = Once::new();
/// Known once the clock works. In GHz, as on x86.
pub static CPU_FREQUENCY: Once<f64> = Once::new();

macro_rules! read_register {
    ($name:literal) => {{
        let value: u64;
        // SAFETY: Reading this register has no side effects.
        unsafe { asm!(concat!("mrs {}, ", $name), out(reg) value, options(nomem, nostack)) };
        value
    }};
}

/// Called once on the boot CPU.
pub(super) fn init() {
    CPU_NUM.call_once(|| 1);
    BSP_ID.call_once(|| 0);
    CPU_FREQUENCY.call_once(|| frequency() as f64 / 1e9);
}

#[inline]
pub fn cpu_id() -> usize {
    0
}

#[inline]
pub fn local_cpu() -> Option<usize> {
    Some(cpu_id())
}

/// Ticks per second of the system counter.
#[inline]
pub fn frequency() -> u64 {
    read_register!("cntfrq_el0")
}

/// The system counter. It runs at a fixed rate and is the same on all CPUs.
#[inline]
pub fn tsc() -> u64 {
    // Without the barrier the counter may be read ahead of time.
    unsafe { asm!("isb", options(nomem, nostack)) };
    read_register!("cntvct_el0")
}

pub fn tsc_duration(cycles: u64) -> Duration {
    const NANOS: u64 = 1_000_000_000;
    let hz = frequency();
    Duration::new(cycles / hz, (cycles % hz * NANOS / hz) as u32)
}

/// Stop this CPU for good after an unrecoverable error.
pub fn die() -> ! {
    unsafe { asm!("msr daifset, #15", options(nostack)) };
    loop {
        unsafe { asm!("wfe", options(nomem, nostack)) }
    }
}

/// Used when the firmware supplies no seed. Few CPUs have this instruction.
pub fn hardware_seed(seed: &mut [u8; 32]) -> Option<&'static str> {
    if read_register!("id_aa64isar0_el1") >> 60 == 0 {
        return None;
    }
    for chunk in seed.chunks_exact_mut(8) {
        let word = (0..64).find_map(|_| {
            let (word, failed): (u64, u64);
            // RNDR sets the Z flag if it cannot deliver in time.
            unsafe {
                asm!("mrs {}, S3_3_C2_C4_0", "cset {}, eq",
                     out(reg) word, out(reg) failed, options(nomem, nostack));
            }
            (failed == 0).then_some(word)
        })?;
        chunk.copy_from_slice(&word.to_ne_bytes());
    }
    valid_seed(seed).then_some("RNDR")
}

/// The entry of one CPU in /proc/cpuinfo, in the format of Linux.
pub fn describe(cpu: usize) -> String {
    let midr = read_register!("midr_el1");
    let mut out = String::new();
    let _ = writeln!(
        out,
        "processor\t: {cpu}\n\
         Features\t: fp asimd\n\
         CPU implementer\t: {:#04x}\n\
         CPU architecture: 8\n\
         CPU variant\t: {:#x}\n\
         CPU part\t: {:#05x}\n\
         CPU revision\t: {}\n",
        midr >> 24 & 0xff,
        midr >> 20 & 0xf,
        midr >> 4 & 0xfff,
        midr & 0xf,
    );
    out
}

/// The SIMD and floating-point registers of a user thread. The kernel never
/// uses them itself. trap.S knows the layout.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C, align(16))]
pub struct FpState {
    vectors: [u128; 32],
    control: u64,
    status: u64,
}

const _: () = assert!(size_of::<FpState>() == 528);

extern "C" {
    fn save_fp(state: *mut FpState);
    fn restore_fp(state: *const FpState);
}

impl FpState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fxsave(&mut self) {
        unsafe { save_fp(self) }
    }

    pub fn fxrstor(&self) {
        unsafe { restore_fp(self) }
    }
}
