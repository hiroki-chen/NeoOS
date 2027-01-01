//! Devices of Apple Silicon. The files named after a protocol only depend on
//! core, so that the tests in tools can run them on the host. The others
//! connect them to the registers and the rest of the kernel.
mod asc;
pub mod keyboard;
mod mtp;
mod n1;
mod rtkit;
mod smc;
pub mod wifi;

use crate::arch::interrupt::timer;

/// Milliseconds since boot.
fn now() -> u64 {
    timer::monotonic().as_millis() as u64
}

/// Called on every timer tick. Without an AIC driver there are no device
/// interrupts.
pub fn poll() {
    keyboard::poll();
    wifi::poll();
}
