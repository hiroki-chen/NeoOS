//! In computing, an inter-processor interrupt (IPI), also known as a shoulder tap, is a special type of interrupt
//! by which one processor may interrupt another processor in a multiprocessor system if the interrupting
//! processor requires action from the other processor. Actions that might be requested include:
//! * flushes of memory management unit caches, such as translation lookaside buffers, on other processors when
//!   memory mappings are changed by one processor;
//! * stopping when the system is being shut down by one processor.
//! * Notify a processor that higher priority work is available.
//! * Notify a processor of work that cannot be done on all processors due to, e.g.,
//! * asymmetric access to I/O channels[1] special features on some processors

use core::sync::atomic::{AtomicU64, Ordering};
use num_enum::TryFromPrimitive;

use crate::arch::{
    acpi::AP_STARTUP,
    apic::{ApicType, LOCAL_APIC},
    cpu::cpu_id,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Ord, PartialOrd, TryFromPrimitive)]
#[repr(u8)]
pub enum IpiType {
    /// Indicates that the target CPU(s) should flush the TLB (Translation Looka-side Buffer).
    TlbFlush = 0x40,
    /// Indicates that the target CPU(s) should be woken up.
    WakeUp = 0x41,
    /// The bootstrap CPU's periodic user time-slice interrupt.
    Sched = 0x42,
    /// Other Ipi types. This carries a callback for the target CPU to be exeucted.
    Others = 0x43,
}

/// This function deals with sending the initial IPI to the corresponding APs to indicate that they should be awaken.
///
/// In general; INIT IPI is like a soft reset for the (logical) CPU, that puts it into a "wait for SIPI state".
/// The Intel manuals have a table showing the default values of various registers after power on, after reset
/// and after INIT IPI.
///
/// # References
/// * https://stackoverflow.com/questions/40083533/what-is-the-effect-of-startup-ipi-on-application-processor
pub fn send_init_ipi(dst: u64) {
    kinfo!("sending INIT IPI to {:#x}...", dst);

    let lock = LOCAL_APIC.read();
    let lapic = lock.get(&cpu_id()).unwrap();
    // Select IPI.
    let icr = match lapic.ty() {
        ApicType::X2Apic => 0x4500 | dst << 32,
        ApicType::XApic => 0x4500 | dst << 56,
        ApicType::None => panic!("invalid APIC"),
    };

    lapic.set_icr(icr);
}

/// This function deals with sending the startup IPI to the corresponding APs to indicate that they could start
/// executing the `AP_TRAMPOLINE_CODE` assembly code and jumps to protected mode.
///
/// The Startup IPI is a way to tell the CPU to start executing at a certain address (an address derived from the
/// "vector field" of the Startup IPI) before a usable IDT can be set up. This also bumps the CPU out of the "wait
/// for SIPI state". Some (most) CPUs will respond to a Startup IPI when they aren't in the "wait for SIPI state",
/// but without a previous INIT IPI you can't expect the CPU to be in a known/safe state at the time.
pub fn send_startup_ipi(dst: u64) {
    kinfo!("sending startup IPI to {:#x}...", dst);
    // Start at 0x1000:0000 => 0x10000.
    let ap_segment = (AP_STARTUP >> 12) & 0xff;

    let lock = LOCAL_APIC.read();
    let lapic = lock.get(&cpu_id()).unwrap();
    // Select IPI.
    let icr = match lapic.ty() {
        ApicType::X2Apic => 0x4600 | ap_segment | dst << 32,
        ApicType::XApic => 0x4600 | ap_segment | dst << 56,
        ApicType::None => panic!("invalid APIC"),
    };

    lapic.set_icr(icr);
}

/// Deliver the timer only to active APs. The APIC map is fixed by the
/// time all APs have booted. No work queues or allocations in this path.
pub fn preempt_cpus(active: &[AtomicU64]) {
    let lock = LOCAL_APIC.read();
    let lapic = lock.get(&cpu_id()).unwrap();
    for (index, word) in active.iter().enumerate() {
        let mut mask = word.load(Ordering::Relaxed);
        while mask != 0 {
            let cpu = 64 * index + mask.trailing_zeros() as usize;
            mask &= mask - 1;
            lapic.send_ipi(cpu as u8, IpiType::Sched as u8);
        }
    }
}

/// Kick a queue after making a remote task runnable. No callback or
/// acknowledgement is needed, including when the target is already awake.
pub fn wake_cpu(target: usize) {
    let current = cpu_id();
    if target != current {
        if let Some(apic) = LOCAL_APIC.read().get(&current) {
            apic.send_ipi(target as u8, IpiType::WakeUp as u8);
        }
    }
}

/// Interrupt a CPU running a peer. The active-user bit, not delivery of
/// this vector, acknowledges the stop (a concurrent trap suffices).
pub(crate) fn request_tlb_flush(target: usize) {
    let current = cpu_id();
    debug_assert_ne!(target, current);
    LOCAL_APIC
        .read()
        .get(&current)
        .expect("local APIC")
        .send_ipi(target as u8, IpiType::TlbFlush as u8);
}
