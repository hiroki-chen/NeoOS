//! Devices of Apple Silicon. asc, keyboard, power, wifi and wlan access the
//! registers and the rest of the kernel. The other files only depend on core,
//! so that the tests in tools can run them on the host.
mod asc;
mod dart;
mod ipc;
pub mod keyboard;
mod loader;
mod mtp;
mod n1;
pub mod power;
mod radio;
mod rtkit;
mod shutdown;
mod smc;
pub mod wifi;
mod wlan;

use crate::arch::{interrupt::timer, mmio};
use core::time::Duration;

/// Milliseconds since boot.
fn now() -> u64 {
    timer::monotonic().as_millis() as u64
}

fn delay(microseconds: u64) {
    // The time starts when the last write has arrived.
    mmio::sync();
    let end = timer::monotonic() + Duration::from_micros(microseconds);
    while timer::monotonic() < end {
        core::hint::spin_loop();
    }
}

/// Called on every timer tick. Without an AIC driver there are no device
/// interrupts.
pub fn poll() {
    keyboard::poll();
}
