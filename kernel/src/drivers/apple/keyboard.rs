//! The built-in keyboard as an input of the terminal.
use super::{asc::Asc, mtp, now};
use crate::{
    arch::mmio, fs::devfs::tty::TTY, function, kinfo, sync::mutex::SpinLockNoInterrupt as Mutex,
};
use spin::Once;

static KEYBOARD: Once<Mutex<mtp::Keyboard<Mtp>>> = Once::new();

struct Mtp {
    asc: Asc,
    /// The data side of the FIFO.
    fifo: usize,
}

impl Mtp {
    const SEND: usize = 0x10;
    const SPACE: usize = 0x14;
    const RECEIVE: usize = 0x28;
    const COUNT: usize = 0x2c;
    /// Bytes in each direction.
    const SIZE: usize = 0x800;

    /// Words in the FIFO according to one of its counters. Ignore the upper
    /// bits, and a count that is impossible because nothing responds.
    fn count(&self, register: usize) -> usize {
        // SAFETY: init() requires mapped registers.
        let bytes = unsafe { mmio::read(self.fifo + register) } as usize;
        let bytes = bytes & (2 * Self::SIZE - 1);
        if bytes <= Self::SIZE {
            bytes / 4
        } else {
            0
        }
    }
}

// SAFETY of all accesses: init() requires mapped registers, and the only user
// of this type is behind a lock.
impl mtp::Host for Mtp {
    type Mailbox = Asc;

    fn mailbox(&self) -> &Asc {
        &self.asc
    }

    fn available(&self) -> usize {
        self.count(Self::COUNT)
    }

    fn pop(&self) -> u32 {
        unsafe { mmio::read(self.fifo + Self::RECEIVE) }
    }

    fn space(&self) -> usize {
        self.count(Self::SPACE)
    }

    fn push(&self, word: u32) {
        unsafe { mmio::write(self.fifo + Self::SEND, word) }
    }

    fn input(&self, bytes: &[u8]) {
        TTY.receive(bytes);
    }

    fn log(&self, text: &str) {
        kinfo!("keyboard: {text}");
    }
}

/// # Safety
/// These must be the mapped registers of the MTP: its CPU control, its mailbox
/// and the data side of its FIFO.
pub unsafe fn init([cpu, mailbox, fifo]: [usize; 3]) {
    // Print this first. A wrong address ends in an exception.
    kinfo!("keyboard: looking for the coprocessor");
    KEYBOARD.call_once(|| {
        let asc = Asc::new(cpu, mailbox);
        Mutex::new(mtp::Keyboard::new(Mtp { asc, fifo }, now()))
    });
}

pub(super) fn poll() {
    if let Some(keyboard) = KEYBOARD.get() {
        keyboard.lock().poll(now());
    }
}
