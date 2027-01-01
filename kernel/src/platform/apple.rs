//! Apple Silicon, started by a boot loader that prepares a Linux device tree.
//! Output goes to the boot framebuffer and, when /chosen/stdout-path names
//! one, an already configured debug UART. Input comes from the built-in
//! keyboard.
use super::{mtp, ramdisk, screen::Screen};
use crate::{
    arch::{
        interrupt::{
            controller::{self, Controller, Line, Source},
            timer,
        },
        mm, mmio,
    },
    drivers::{serial::SerialDriver, Driver, Type},
    error::{Errno, KResult},
    fs::devfs::tty::TTY,
    sync::mutex::SpinLockNoInterrupt as Mutex,
};
use alloc::{boxed::Box, sync::Arc};
use core::{
    arch::asm,
    ops::Range,
    sync::atomic::{AtomicU32, Ordering},
};
use fdt::{node::FdtNode, Fdt};
use spin::Once;

pub const NAME: &str = "Apple Silicon";

/// Either output is enough. A missing one must not hide the other.
struct Console {
    screen: Option<Mutex<Screen>>,
    uart: Option<usize>,
}

fn find_uart(tree: &Fdt) -> Option<usize> {
    let path = tree
        .find_node("/chosen")?
        .property("stdout-path")?
        .as_str()?;
    let node = tree.find_node(path.split(':').next()?)?;
    if !node.compatible()?.all().any(|s| s == "apple,s5l-uart") {
        return None;
    }
    let region = node.reg()?.next()?;
    if region.starting_address.is_null() || region.size? < 0x24 {
        return None;
    }
    Some(super::map_registers(node)?.0)
}

pub fn init_console(tree: &Fdt) {
    let screen = tree
        .find_compatible(&["simple-framebuffer"])
        .and_then(Screen::probe);
    let (rows, columns) = screen
        .as_ref()
        .map_or((24, 80), |screen| (screen.rows(), screen.columns()));
    let size = screen.as_ref().map(Screen::size);
    let console = Arc::new(Console {
        screen: screen.map(Mutex::new),
        uart: find_uart(tree),
    });
    super::register_console(console, rows, columns);
    if let Some((width, height)) = size {
        kinfo!("display: {width}x{height}, {columns} columns and {rows} rows");
    }
}

impl Driver for Console {
    fn dispatch(&self, _irq: Option<u64>) -> bool {
        false
    }

    fn ty(&self) -> Type {
        Type::Serial
    }

    fn uuid(&self) -> &'static str {
        "e2b6a4c7-13bc-43de-ae33-91f5604e0227"
    }
}

impl SerialDriver for Console {
    fn read(&self) -> u8 {
        0
    }

    fn write(&self, bytes: &[u8]) {
        // Draw first. The text stays visible if the UART does not respond.
        if let Some(screen) = &self.screen {
            screen.lock().write(bytes);
        }
        let Some(base) = self.uart else { return };
        for &byte in bytes {
            // Samsung-compatible UTRSTAT.TXBE and UTXH.
            // SAFETY: find_uart() mapped the registers.
            unsafe {
                while ((base + 0x10) as *const u32).read_volatile() & 2 == 0 {
                    core::hint::spin_loop();
                }
                ((base + 0x20) as *mut u32).write_volatile(byte as u32);
            }
        }
    }

    fn enable_irq(&self) {}
}

/// The part of a RAM range that the kernel may allocate from. Coprocessors
/// that the firmware started keep writing logs near the start of RAM, outside
/// of any reserved range. One GiB behind that is plenty.
pub fn usable(ram: Range<usize>) -> Range<usize> {
    const SKIP: usize = 512 << 20;
    const SIZE: usize = 1 << 30;
    let start = ram.start.saturating_add(SKIP).min(ram.end);
    start..start.saturating_add(SIZE).min(ram.end)
}

/// Turning the machine off needs an SMC driver.
pub fn power(_restart: bool) -> KResult<()> {
    kwarn!("hold the power button to turn off");
    Err(Errno::ENOSYS)
}

/// Timers bypass the AIC. Each core receives its own as a level-triggered
/// FIQ, and only the timer registers tell which one fired.
struct Fiq {
    /// Claims since the last timer interrupt that found nothing.
    idle: AtomicU32,
}

impl Controller for Fiq {
    fn enable(&self, source: Source) {
        assert!(source == Source::Timer, "no AIC driver for {source:?}");
    }

    fn claim(&self, line: Line) -> Option<Source> {
        if line == Line::Fiq && timer::firing() {
            self.idle.store(0, Ordering::Relaxed);
            return Some(Source::Timer);
        }
        // Every dispatch ends here once. Report a source that never goes
        // away instead of hanging without a message.
        let idle = self.idle.fetch_add(1, Ordering::Relaxed);
        assert!(idle < 1000, "unknown {line:?} source");
        None
    }

    fn complete(&self, _: Source) {}
}

/// Registers of the keyboard coprocessor: its CPU control, its mailbox and
/// the data side of its FIFO.
struct Mtp {
    cpu: usize,
    mailbox: usize,
    fifo: usize,
}

static KEYBOARD: Once<Mutex<mtp::Keyboard<Mtp>>> = Once::new();

impl Mtp {
    const CPU_CONTROL: usize = 0x44;
    const START: u32 = 1 << 4;

    const SEND_CONTROL: usize = 0x110;
    const SEND: usize = 0x800;
    const FULL: u32 = 1 << 16;
    const RECEIVE_CONTROL: usize = 0x114;
    const RECEIVE: usize = 0x830;
    const EMPTY: u32 = 1 << 17;

    const FIFO_SEND: usize = 0x10;
    const FIFO_SPACE: usize = 0x14;
    const FIFO_RECEIVE: usize = 0x28;
    const FIFO_COUNT: usize = 0x2c;
    /// Bytes in each direction.
    const FIFO_SIZE: usize = 0x800;

    fn probe(node: FdtNode) -> Option<Self> {
        let mut registers = node
            .reg()?
            .map(|region| mm::map_device(region.starting_address as usize, region.size?));
        Some(Self {
            cpu: registers.next()??,
            mailbox: registers.next()??,
            fifo: registers.next()??,
        })
    }

    /// Words in the FIFO according to one of its counters. Ignore the upper
    /// bits, and a count that is impossible because nothing responds.
    fn count(&self, register: usize) -> usize {
        // SAFETY: probe() mapped the registers.
        let bytes = unsafe { mmio::read(self.fifo + register) } as usize;
        let bytes = bytes & (2 * Self::FIFO_SIZE - 1);
        if bytes <= Self::FIFO_SIZE {
            bytes / 4
        } else {
            0
        }
    }
}

// SAFETY of all accesses: probe() mapped the registers, and the only user of
// this type is behind a lock.
impl mtp::Host for Mtp {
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

    fn send(&self, message: u64) {
        // The second word holds the endpoint and sends the message.
        unsafe {
            mmio::write64(self.mailbox + Self::SEND, message);
            mmio::write64(self.mailbox + Self::SEND + 8, 0);
        }
    }

    fn receive(&self) -> Option<(u64, u8)> {
        unsafe {
            if mmio::read(self.mailbox + Self::RECEIVE_CONTROL) & Self::EMPTY != 0 {
                return None;
            }
            let message = mmio::read64(self.mailbox + Self::RECEIVE);
            Some((
                message,
                mmio::read64(self.mailbox + Self::RECEIVE + 8) as u8,
            ))
        }
    }

    fn available(&self) -> usize {
        self.count(Self::FIFO_COUNT)
    }

    fn pop(&self) -> u32 {
        unsafe { mmio::read(self.fifo + Self::FIFO_RECEIVE) }
    }

    fn space(&self) -> usize {
        self.count(Self::FIFO_SPACE)
    }

    fn push(&self, word: u32) {
        unsafe { mmio::write(self.fifo + Self::FIFO_SEND, word) }
    }

    fn input(&self, bytes: &[u8]) {
        TTY.receive(bytes);
    }

    fn log(&self, text: &str) {
        kinfo!("keyboard: {text}");
    }
}

fn now() -> u64 {
    timer::monotonic().as_millis() as u64
}

/// Called on every timer tick. Without an AIC driver there are no device
/// interrupts, and a keyboard does not need them.
pub fn poll() {
    if let Some(keyboard) = KEYBOARD.get() {
        keyboard.lock().poll(now());
    }
}

pub fn init(tree: &Fdt) {
    if let Some(node) = tree.find_compatible(&["neoos,mtp-keyboard"]) {
        let mtp = Mtp::probe(node).expect("keyboard registers");
        // Print this first. A wrong address ends in an exception.
        kinfo!("keyboard: looking for the coprocessor");
        KEYBOARD.call_once(|| Mutex::new(mtp::Keyboard::new(mtp, now())));
    }
    // The loader may have used the other EL1 timer.
    unsafe { asm!("msr cntp_ctl_el0, xzr", "isb", options(nostack)) };
    controller::init(Box::new(Fiq {
        idle: AtomicU32::new(0),
    }));
    ramdisk::probe(tree).expect("no initial RAM disk");
}
