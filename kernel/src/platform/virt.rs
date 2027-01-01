//! The QEMU virt board with one CPU.
use super::{gic, pl011, pl031, virtio};
use crate::{
    arch::{cpu, interrupt::controller},
    error::{Errno, KResult},
};
use alloc::sync::Arc;
use core::{arch::asm, ops::Range};
use fdt::Fdt;
use spin::Once;

pub const NAME: &str = "QEMU virt";

static CONSOLE: Once<Arc<pl011::Pl011>> = Once::new();

/// The instruction that calls the firmware.
#[derive(Clone, Copy)]
enum Conduit {
    Hypervisor,
    SecureMonitor,
}

static PSCI: Once<Conduit> = Once::new();

pub fn init_console(tree: &Fdt) {
    // There is no other way to report an error.
    let Some(port) = pl011::probe(tree) else {
        cpu::die()
    };
    // The size of the terminal at the other end is unknown.
    super::register_console(port.clone(), 24, 80);
    CONSOLE.call_once(|| port);
}

/// The part of a RAM range that the kernel may allocate from.
pub fn usable(ram: Range<usize>) -> Range<usize> {
    ram
}

pub fn init(tree: &Fdt) {
    let method = tree
        .find_node("/psci")
        .and_then(|node| node.property("method")?.as_str());
    match method {
        Some("smc") => PSCI.call_once(|| Conduit::SecureMonitor),
        Some("hvc") => PSCI.call_once(|| Conduit::Hypervisor),
        _ => panic!("no PSCI firmware"),
    };
    controller::init(gic::probe(tree).expect("missing GICv3"));
    let uart = tree.find_compatible(&["arm,pl011"]);
    let irq = uart.and_then(gic::interrupt).expect("UART interrupt");
    let console = CONSOLE.get().expect("console");
    console.clone().listen(irq);
    if pl031::probe(tree).is_none() {
        kwarn!("no clock, time starts in 1970");
    }
    virtio::probe(tree);
}

/// Called on every timer tick. All devices of this board have interrupts.
pub fn poll() {}

/// Only returns if the firmware refuses.
pub fn power(restart: bool) -> KResult<()> {
    const SYSTEM_OFF: u64 = 0x8400_0008;
    const SYSTEM_RESET: u64 = 0x8400_0009;
    let function = if restart { SYSTEM_RESET } else { SYSTEM_OFF };
    unsafe {
        match PSCI.get().ok_or(Errno::ENODEV)? {
            Conduit::Hypervisor => asm!("hvc #0", in("x0") function, clobber_abi("C")),
            Conduit::SecureMonitor => asm!("smc #0", in("x0") function, clobber_abi("C")),
        }
    }
    Err(Errno::EIO)
}
