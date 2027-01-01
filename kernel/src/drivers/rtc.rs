//! The wall clock that the hardware keeps while the machine is off.
use core::time::Duration;

use crate::error::{Errno, KResult};

use super::{Driver, RTC_DRIVERS};

pub trait ClockDriver: Driver {
    /// Reads the timepoint from the hardware.
    unsafe fn read_clock_raw(&self) -> u64;

    /// Reads the timepoint and convert into `Duration`.
    fn read_clock(&self) -> Duration;
}

pub fn read_clock() -> KResult<Duration> {
    match RTC_DRIVERS.read().first() {
        Some(rtc) => Ok(rtc.read_clock()),
        None => Err(Errno::EEXIST),
    }
}

pub fn read_clock_raw() -> KResult<u64> {
    match RTC_DRIVERS.read().first() {
        Some(rtc) => Ok(unsafe { rtc.read_clock_raw() }),
        None => Err(Errno::EEXIST),
    }
}
