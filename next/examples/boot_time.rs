#![no_std]
#![no_main]

use neoos_next::{extension, Extension, Host, Result};

struct BootTime {
    _loaded_at_ns: u64,
}

impl Extension for BootTime {
    fn start(host: Host) -> Result<Self> {
        Ok(Self {
            _loaded_at_ns: host.monotonic_ns(),
        })
    }
}

extension!("boot_time", BootTime);
