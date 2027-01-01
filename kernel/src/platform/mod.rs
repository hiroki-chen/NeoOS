//! The boards that run the AArch64 kernel. Each one finds its devices in the
//! device tree and registers them with the shared drivers.
#[cfg(feature = "apple")]
mod apple;
#[cfg(feature = "apple")]
mod mtp;
#[cfg(feature = "apple")]
mod ramdisk;
#[cfg(feature = "apple")]
mod screen;
#[cfg(feature = "apple")]
pub(crate) use apple::*;

#[cfg(not(feature = "apple"))]
mod gic;
#[cfg(not(feature = "apple"))]
mod pl011;
#[cfg(not(feature = "apple"))]
mod pl031;
#[cfg(not(feature = "apple"))]
mod virt;
#[cfg(not(feature = "apple"))]
mod virtio;
#[cfg(not(feature = "apple"))]
pub(crate) use virt::*;

use crate::{
    arch::mm,
    drivers::{serial::SerialDriver, Driver, Type, DRIVERS, SERIAL_DRIVERS},
    fs::devfs::tty::TTY,
};
use alloc::{sync::Arc, vec::Vec};
use fdt::node::FdtNode;

/// Map the first register range of a device. Returns its address and size.
fn map_registers(node: FdtNode) -> Option<(usize, usize)> {
    let region = node.reg()?.next()?;
    let (addr, size) = (region.starting_address as usize, region.size?);
    Some((mm::map_device(addr, size)?, size))
}

/// The kernel log on the same port as the terminal. Its lines end with LF
/// only, while the terminal driver already expands them.
struct Log(Arc<dyn SerialDriver>);

impl Driver for Log {
    fn dispatch(&self, _irq: Option<u64>) -> bool {
        false
    }

    fn ty(&self) -> Type {
        Type::Serial
    }

    fn uuid(&self) -> &'static str {
        "a6ed477c-9fa5-4ed4-835c-af05ff9d2a0e"
    }
}

impl SerialDriver for Log {
    fn read(&self) -> u8 {
        self.0.read()
    }

    fn write(&self, bytes: &[u8]) {
        let mut text = Vec::with_capacity(bytes.len() + 2);
        for &byte in bytes {
            if byte == b'\n' {
                text.push(b'\r');
            }
            text.push(byte);
        }
        self.0.write(&text);
    }

    fn enable_irq(&self) {}
}

/// Use the only port of these machines for everything.
fn register_console(port: Arc<dyn SerialDriver>, rows: usize, columns: usize) {
    TTY.fix_size(rows as u16, columns as u16);
    DRIVERS.write().push(port.clone());
    *SERIAL_DRIVERS.write() = alloc::vec![port.clone(), Arc::new(Log(port))];
}
