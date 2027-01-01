#![no_std]
#![no_main]

// Negative test. Reusing the real driver's name proves failed starts do
// not leave a registered module or reserve the device name.
use neoos_next::{character_device, CharDevice, Error, Extension, Host, Result};

struct Reject;

impl Extension for Reject {
    fn start(_: Host) -> Result<Self> {
        Err(Error::Invalid)
    }
}

impl CharDevice for Reject {}
character_device!("next_echo", Reject);
