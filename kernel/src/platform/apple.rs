//! Firmware-assisted bring-up. Expects a Linux FDT prepared by the loader.
//! Output goes to the boot framebuffer and, when /chosen/stdout-path names
//! one, an already configured debug UART.
use super::ramdisk::RamDisk;
use crate::arch::{
    halt,
    irq::{self, Controller, Line, Source},
    mm, print, timer,
};
use alloc::boxed::Box;
use core::{
    arch::asm,
    ptr::addr_of_mut,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
};
use fdt::{node::FdtNode, Fdt};
use font8x8::legacy::BASIC_LEGACY;

pub const NAME: &str = "Apple Silicon";
static UART: AtomicUsize = AtomicUsize::new(0);
// Only the boot CPU runs and interrupt handlers do not print.
static mut SCREEN: Option<Screen> = None;

/// Text on a 32-bit linear framebuffer. All ones is white and zero is black
/// in both pixel formats, so they need no separate conversion.
struct Screen {
    base: usize,
    width: usize,
    height: usize,
    stride: usize,
    scale: usize,
    column: usize,
    row: usize,
}

impl Screen {
    const GLYPH: usize = 8;
    const LINE: usize = 10;

    /// m1n1 fills in the geometry and enables the node. Without a display
    /// it leaves the template disabled with an empty register range.
    fn probe(node: FdtNode) -> Option<Self> {
        let text = |name| node.property(name).and_then(|p| p.as_str());
        let number = |name| node.property(name).and_then(|p| p.as_usize());
        if !matches!(text("status"), None | Some("okay" | "ok"))
            || !matches!(text("format"), Some("x8r8g8b8" | "x2r10g10b10"))
        {
            return None;
        }
        let region = node.reg()?.next()?;
        let addr = region.starting_address as usize;
        let mut screen = Self {
            base: 0,
            width: number("width")?,
            height: number("height")?,
            stride: number("stride")?,
            // Keep text readable on high-density panels.
            scale: (number("width")? / 960).max(1),
            column: 0,
            row: 0,
        };
        let valid = addr != 0
            && addr % 4 == 0
            && screen.stride % 4 == 0
            && screen.width.checked_mul(4)? <= screen.stride
            && screen.stride.checked_mul(screen.height)? <= region.size?
            && screen.columns() != 0
            && screen.rows() > 1;
        if !valid {
            return None;
        }
        screen.base = mm::map_framebuffer(addr, region.size?)?;
        Some(screen)
    }

    fn columns(&self) -> usize {
        self.width / (Self::GLYPH * self.scale)
    }

    fn rows(&self) -> usize {
        self.height / (Self::LINE * self.scale)
    }

    fn fill(&self, x: usize, y: usize, width: usize, height: usize, pixel: u32) {
        for y in y..y + height {
            let line = self.base + y * self.stride;
            for x in x..x + width {
                // SAFETY: probe() checked the geometry against the region.
                unsafe { ((line + x * 4) as *mut u32).write_volatile(pixel) }
            }
        }
    }

    fn clear_row(&self, row: usize) {
        let height = Self::LINE * self.scale;
        self.fill(0, row * height, self.width, height, 0);
    }

    /// Wrap to the top instead of scrolling. Reading back uncached pixels is
    /// slow. The blank row below the newest line marks the current position.
    fn newline(&mut self) {
        self.column = 0;
        self.row = (self.row + 1) % self.rows();
        self.clear_row(self.row);
        self.clear_row((self.row + 1) % self.rows());
    }

    fn put(&mut self, byte: u8) {
        match byte {
            b'\r' => return self.column = 0,
            b'\n' => return self.newline(),
            _ => (),
        }
        if self.column == self.columns() {
            self.newline();
        }
        let x = self.column * Self::GLYPH * self.scale;
        let y = self.row * Self::LINE * self.scale;
        let glyph = BASIC_LEGACY.get(byte as usize).unwrap_or(&BASIC_LEGACY[63]);
        for (dy, bits) in glyph.iter().enumerate() {
            for dx in 0..Self::GLYPH {
                let pixel = if bits >> dx & 1 != 0 { u32::MAX } else { 0 };
                let (x, y) = (x + dx * self.scale, y + dy * self.scale);
                self.fill(x, y, self.scale, self.scale, pixel);
            }
        }
        self.column += 1;
    }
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
    let base = region.starting_address as usize;
    if base == 0 || base % 4 != 0 || region.size? < 0x24 {
        return None;
    }
    mm::map_device(base, region.size?)
}

/// Either console is enough. A missing one must not hide the other.
pub fn init_console(tree: &Fdt) {
    let screen = tree
        .find_compatible(&["simple-framebuffer"])
        .and_then(Screen::probe);
    if let Some(screen) = &screen {
        screen.fill(0, 0, screen.width, screen.height, 0);
    }
    unsafe { *addr_of_mut!(SCREEN) = screen };
    UART.store(find_uart(tree).unwrap_or(0), Ordering::Relaxed);
}

pub fn put(byte: u8) {
    // Draw first. The character stays visible if the UART does not respond.
    if let Some(screen) = unsafe { &mut *addr_of_mut!(SCREEN) } {
        screen.put(byte);
    }
    let base = UART.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    // Samsung-compatible UTRSTAT.TXBE and UTXH.
    unsafe {
        while ((base + 0x10) as *const u32).read_volatile() & 2 == 0 {
            core::hint::spin_loop();
        }
        ((base + 0x20) as *mut u32).write_volatile(byte as u32);
    }
}

/// The built-in keyboard has no driver yet.
pub fn get() -> Option<u8> {
    None
}

/// Turning the machine off needs an SMC driver.
pub fn poweroff() -> ! {
    print(format_args!(
        "NeoOS: finished, hold the power button to turn off\n"
    ));
    halt()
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

pub fn boot(tree: &Fdt) -> ! {
    let (midr, mmfr0): (u64, u64);
    unsafe {
        asm!("mrs {}, midr_el1", "mrs {}, id_aa64mmfr0_el1",
             out(reg) midr, out(reg) mmfr0, options(nomem, nostack));
    }
    print(format_args!(
        "{}\nMIDR_EL1 {midr:#x}, ID_AA64MMFR0_EL1 {mmfr0:#x}, timer {} Hz\n",
        tree.root().model(),
        timer::frequency()
    ));
    // The loader may have used the other EL1 timer.
    unsafe { asm!("msr cntp_ctl_el0, xzr", "isb", options(nostack)) };
    irq::init(Box::new(Fiq {
        idle: AtomicU32::new(0),
    }));
    let Some(disk) = RamDisk::probe(tree) else {
        print(format_args!("NeoOS: no initial RAM disk\n"));
        halt()
    };
    print(format_args!("RAM disk: {} KiB\n", disk.len() >> 10));
    super::start(disk)
}
