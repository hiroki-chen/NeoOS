//! The PL031 clock of the QEMU virt board. It counts Unix time in seconds.
use super::map_registers;
use crate::{
    arch::mmio,
    drivers::{rtc::ClockDriver, Driver, Type, RTC_DRIVERS},
};
use alloc::sync::Arc;
use core::time::Duration;
use fdt::Fdt;

struct Pl031(usize);

pub fn probe(tree: &Fdt) -> Option<()> {
    let (base, _) = map_registers(tree.find_compatible(&["arm,pl031"])?)?;
    RTC_DRIVERS.write().push(Arc::new(Pl031(base)));
    Some(())
}

impl Driver for Pl031 {
    fn dispatch(&self, _irq: Option<u64>) -> bool {
        false
    }

    fn ty(&self) -> Type {
        Type::Rtc
    }

    fn uuid(&self) -> &'static str {
        "c7cf5c42-7442-4722-8ae3-ac6dcde7d77a"
    }
}

impl ClockDriver for Pl031 {
    unsafe fn read_clock_raw(&self) -> u64 {
        mmio::read(self.0) as u64
    }

    fn read_clock(&self) -> Duration {
        // SAFETY: probe() mapped the registers.
        Duration::from_secs(unsafe { self.read_clock_raw() })
    }
}
