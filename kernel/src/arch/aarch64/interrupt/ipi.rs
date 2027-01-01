//! Signals between CPUs. There is only one so far.
use core::sync::atomic::AtomicU64;

/// The timer interrupt itself ends the time slice of this CPU.
pub fn preempt_cpus(_active: &[AtomicU64]) {}

pub fn wake_cpu(target: usize) {
    debug_assert_eq!(target, 0);
}

pub(crate) fn request_tlb_flush(target: usize) {
    unreachable!("CPU {target} is not running");
}
