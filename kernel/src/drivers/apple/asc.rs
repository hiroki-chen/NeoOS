//! The registers that start a coprocessor and exchange messages with it.
use super::rtkit::Mailbox;
use crate::arch::mmio;

pub struct Asc {
    cpu: usize,
    mailbox: usize,
}

impl Asc {
    const CPU_CONTROL: usize = 0x44;
    const START: u32 = 1 << 4;

    const SEND_CONTROL: usize = 0x110;
    const SEND: usize = 0x800;
    const FULL: u32 = 1 << 16;
    const RECEIVE_CONTROL: usize = 0x114;
    const RECEIVE: usize = 0x830;
    const EMPTY: u32 = 1 << 17;

    /// # Safety
    /// Both must be mapped registers of one coprocessor without another user.
    pub unsafe fn new(cpu: usize, mailbox: usize) -> Self {
        Self { cpu, mailbox }
    }
}

// SAFETY of all accesses: new() requires mapped registers.
impl Mailbox for Asc {
    fn running(&self) -> bool {
        unsafe { mmio::read(self.cpu + Self::CPU_CONTROL) & Self::START != 0 }
    }

    fn start(&self) {
        let register = self.cpu + Self::CPU_CONTROL;
        unsafe { mmio::write(register, mmio::read(register) | Self::START) }
    }

    fn writable(&self) -> bool {
        unsafe { mmio::read(self.mailbox + Self::SEND_CONTROL) & Self::FULL == 0 }
    }

    fn send(&self, message: u64, endpoint: u8) {
        // The coprocessor may read its memory as soon as it has the message.
        mmio::sync();
        // The second word sends the message.
        unsafe {
            mmio::write64(self.mailbox + Self::SEND, message);
            mmio::write64(self.mailbox + Self::SEND + 8, endpoint as u64);
        }
    }

    fn receive(&self) -> Option<(u64, u8)> {
        unsafe {
            if mmio::read(self.mailbox + Self::RECEIVE_CONTROL) & Self::EMPTY != 0 {
                return None;
            }
            let message = mmio::read64(self.mailbox + Self::RECEIVE);
            let endpoint = mmio::read64(self.mailbox + Self::RECEIVE + 8) as u8;
            // The caller may now read what the message announces.
            mmio::sync();
            Some((message, endpoint))
        }
    }
}
