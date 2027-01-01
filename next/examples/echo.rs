#![no_std]
#![no_main]

use neoos_next::{character_device, CharDevice, Error, Extension, Host, Result};

struct Echo {
    bytes: [u8; 512],
    len: usize,
}

impl Extension for Echo {
    fn start(_: Host) -> Result<Self> {
        let mut echo = Self {
            bytes: [0; 512],
            len: 0,
        };
        echo.write(0, b"Hello from Rust NeXT!\n")?;
        Ok(echo)
    }
}

impl CharDevice for Echo {
    fn read(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize> {
        let data = self
            .bytes
            .get(offset as usize..self.len)
            .unwrap_or_default();
        let n = data.len().min(dst.len());
        dst[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }

    fn write(&mut self, _: u64, src: &[u8]) -> Result<usize> {
        let dst = self.bytes.get_mut(..src.len()).ok_or(Error::NoSpace)?;
        dst.copy_from_slice(src);
        self.len = src.len();
        Ok(src.len())
    }
}

character_device!("next_echo", Echo);
