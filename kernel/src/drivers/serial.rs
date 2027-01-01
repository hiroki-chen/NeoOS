//! Serial ports. Port 0 is the terminal and port 1 takes the kernel log.
use super::Driver;

/// Driver for the serial ports. We use it to mainly print logs.
/// This trait should be driver-specific since some devices cannot be read / written.
pub trait SerialDriver: Driver {
    /// Reads a byte from the driver.
    fn read(&self) -> u8;

    /// Writes a byte array into the driver.
    fn write(&self, bytes: &[u8]);

    /// Enable the interrupt request.
    fn enable_irq(&self);
}
