//! The PL011 UART of the QEMU virt board.
use super::map_registers;
use crate::{
    arch::mmio,
    drivers::{serial::SerialDriver, Driver, Type, IRQ_MANAGER},
    fs::devfs::tty::TTY,
    sync::mutex::SpinLockNoInterrupt as Mutex,
};
use alloc::sync::Arc;
use fdt::Fdt;

// Register offsets.
const DATA: usize = 0;
const FLAGS: usize = 0x18;
const INTEGER_DIVISOR: usize = 0x24;
const FRACTIONAL_DIVISOR: usize = 0x28;
const LINE_CONTROL: usize = 0x2c;
const CONTROL: usize = 0x30;
const INTERRUPT_MASK: usize = 0x38;
const INTERRUPT_CLEAR: usize = 0x44;

const RX_EMPTY: u32 = 1 << 4;
const TX_FULL: u32 = 1 << 5;
/// Data arrived, or the line went idle with data in the FIFO.
const RECEIVE: u32 = 1 << 4 | 1 << 6;

pub struct Pl011 {
    base: Mutex<usize>,
}

pub fn probe(tree: &Fdt) -> Option<Arc<Pl011>> {
    let (base, _) = map_registers(tree.find_compatible(&["arm,pl011"])?)?;
    // 24 MHz, 115200 8N1. Keep FIFO mode at its reset value so switching
    // modes cannot discard a byte queued during boot.
    for (offset, value) in [
        (CONTROL, 0),
        (INTERRUPT_MASK, 0),
        (INTERRUPT_CLEAR, 0x7ff),
        (INTEGER_DIVISOR, 13),
        (FRACTIONAL_DIVISOR, 1),
        (LINE_CONTROL, 0x60),
        (CONTROL, 0x301),
    ] {
        // SAFETY: The registers were just mapped and have no other user.
        unsafe { mmio::write(base + offset, value) }
    }
    Some(Arc::new(Pl011 {
        base: Mutex::new(base),
    }))
}

impl Pl011 {
    /// Receive by interrupt from now on.
    pub fn listen(self: Arc<Self>, irq: u64) {
        self.enable_irq();
        IRQ_MANAGER.register_irq(irq, self.clone(), false);
        // A byte that arrived during boot raises no interrupt any more, and
        // the ones behind it cannot arrive until somebody takes it.
        self.dispatch(None);
    }
}

impl Driver for Pl011 {
    fn dispatch(&self, _irq: Option<u64>) -> bool {
        // Bound the work per interrupt even if the host keeps pasting. The
        // line stays active while data is left.
        let mut bytes = [0; 256];
        let mut count = 0;
        {
            let base = *self.base.lock();
            // SAFETY: probe() mapped the registers.
            unsafe {
                mmio::write(base + INTERRUPT_CLEAR, RECEIVE);
                while count < bytes.len() && mmio::read(base + FLAGS) & RX_EMPTY == 0 {
                    bytes[count] = mmio::read(base + DATA) as u8;
                    count += 1;
                }
            }
        }
        TTY.receive(&bytes[..count]);
        true
    }

    fn ty(&self) -> Type {
        Type::Serial
    }

    fn uuid(&self) -> &'static str {
        "bf2f00f5-c398-49b8-9170-0ad0c4c8c7c2"
    }
}

impl SerialDriver for Pl011 {
    fn read(&self) -> u8 {
        let base = self.base.lock();
        // SAFETY: probe() mapped the registers.
        unsafe {
            while mmio::read(*base + FLAGS) & RX_EMPTY != 0 {
                core::hint::spin_loop();
            }
            mmio::read(*base + DATA) as u8
        }
    }

    fn write(&self, bytes: &[u8]) {
        let base = self.base.lock();
        for &byte in bytes {
            // SAFETY: probe() mapped the registers.
            unsafe {
                while mmio::read(*base + FLAGS) & TX_FULL != 0 {
                    core::hint::spin_loop();
                }
                mmio::write(*base + DATA, byte as u32);
            }
        }
    }

    fn enable_irq(&self) {
        let base = self.base.lock();
        // SAFETY: probe() mapped the registers.
        unsafe { mmio::write(*base + INTERRUPT_MASK, RECEIVE) }
    }
}
