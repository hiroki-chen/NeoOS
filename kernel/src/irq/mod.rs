//! An IRQ is an interrupt request from a device. Currently they can come in over a pin, or over a packet.
//! Several devices may be connected to the same pin thus sharing an IRQ.
//! The generic interrupt handling layer is designed to provide a complete abstraction of interrupt handling for
//! device drivers. It is able to handle all the different types of interrupt controller hardware. Device drivers
//! use generic API functions to request, enable, disable and free interrupts. The drivers do not have to know
//! anything about interrupt hardware details, so they can be used on different platforms without code changes.
//!
//! In Rust, these 'generic' behaviors can be implemented by trait. Any devices must implement `Driver` and derive
//! traits! So we can manage the device tree conveniently.
//!

use atomic_enum::atomic_enum;

use crate::{arch::apic::enable_irq, drivers::Driver};

mod manager;
pub use manager::IrqManager;

pub static IRQ_TYPE: AtomicIrqType = AtomicIrqType::new(IrqType::Pic);

#[repr(u8)]
#[derive(Eq, PartialEq, PartialOrd, Ord)]
#[atomic_enum]
pub enum IrqType {
    Pic = 0,
    Apic = 1,
}
