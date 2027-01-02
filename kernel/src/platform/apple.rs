//! Apple Silicon, started by a boot loader that prepares a Linux device tree.
//! Output goes to the boot framebuffer and, when /chosen/stdout-path names
//! one, an already configured debug UART. Input comes from the built-in
//! keyboard.
pub use crate::drivers::apple::{poll, power::control as power};

use super::{ramdisk, screen::Screen};
use crate::{
    arch::{
        interrupt::{
            controller::{self, Controller, Line, Source},
            timer,
        },
        mm,
    },
    drivers::{
        apple::{keyboard, power, wifi},
        serial::SerialDriver,
        Driver, Type,
    },
    sync::mutex::SpinLockNoInterrupt as Mutex,
};
use alloc::{boxed::Box, sync::Arc};
use core::{
    arch::asm,
    ops::Range,
    sync::atomic::{AtomicU32, Ordering},
};
use fdt::{node::FdtNode, Fdt};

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

/// Map all register ranges of a device. From the range number `pcie` on they
/// belong to a PCIe device and not to the Mac.
fn map_some<const N: usize>(node: FdtNode, pcie: usize) -> Option<[usize; N]> {
    let mut ranges = node.reg()?;
    let mut mapped = [0; N];
    for (index, address) in mapped.iter_mut().enumerate() {
        let range = ranges.next()?;
        let map = if index < pcie {
            mm::map_device
        } else {
            mm::map_pcie
        };
        *address = map(range.starting_address as usize, range.size?)?;
    }
    Some(mapped)
}

fn map_all<const N: usize>(node: FdtNode) -> Option<[usize; N]> {
    map_some(node, N)
}

// SAFETY of these: The device tree describes the ranges, and they are mapped.
fn init_smc(tree: &Fdt) -> Option<()> {
    let node = tree.find_compatible(&["neoos,smc"])?;
    let memory = node.reg()?.nth(2)?;
    let start = memory.starting_address as usize;
    let [cpu, mailbox, _] = map_all(node)?;
    unsafe { power::init_smc(cpu, mailbox, start..start + memory.size?) };
    Some(())
}

fn init_power(tree: &Fdt) -> Option<()> {
    unsafe { power::init(map_all(tree.find_compatible(&["neoos,power"])?)?) };
    Some(())
}

fn init_wifi(tree: &Fdt) -> Option<()> {
    let node = tree.find_compatible(&["neoos,n1"])?;
    // The device tree of an older build only has a part of these registers.
    if node.reg()?.nth(wifi::PCIE)?.size? < wifi::SIZE {
        return None;
    }
    // m1n1 gets it from the firmware.
    let address = node.property("local-mac-address");
    let address = address.and_then(|property| property.value.try_into().ok());
    unsafe { wifi::init(map_some(node, wifi::PCIE)?, address) };
    Some(())
}

pub fn init(tree: &Fdt) {
    if let Some(node) = tree.find_compatible(&["neoos,mtp-keyboard"]) {
        let registers = map_all(node).expect("keyboard registers");
        // SAFETY: The device tree describes them.
        unsafe { keyboard::init(registers) };
    }
    for (found, name) in [
        (init_smc(tree), "SMC"),
        (init_power(tree), "power control"),
        (init_wifi(tree), "N1"),
    ] {
        if found.is_none() {
            kwarn!("no {name} in the device tree");
        }
    }
    // The loader may have used the other EL1 timer.
    unsafe { asm!("msr cntp_ctl_el0, xzr", "isb", options(nostack)) };
    controller::init(Box::new(Fiq {
        idle: AtomicU32::new(0),
    }));
    ramdisk::probe(tree).expect("no initial RAM disk");
}
