//! Firmware-assisted bring-up. Expects a Linux FDT prepared by the loader.
//! Output goes to the boot framebuffer and, when /chosen/stdout-path names
//! one, an already configured debug UART. Registers and pixels are accessed
//! at their physical addresses with the MMU off, so RAM behaves as device
//! memory. Use aligned plain accesses only and no atomic read-modify-write.
use crate::arch::{halt, print};
use core::{
    arch::asm,
    ptr::addr_of_mut,
    sync::atomic::{AtomicUsize, Ordering},
};
use fdt::{node::FdtNode, Fdt};
use font8x8::legacy::BASIC_LEGACY;

pub const NAME: &str = "Apple Silicon";
static UART: AtomicUsize = AtomicUsize::new(0);
// Only the boot CPU runs and interrupts stay masked.
static mut SCREEN: Option<Screen> = None;

pub unsafe fn early_init(_dtb: usize) {}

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
        let screen = Self {
            base: region.starting_address as usize,
            width: number("width")?,
            height: number("height")?,
            stride: number("stride")?,
            // Keep text readable on high-density panels.
            scale: (number("width")? / 960).max(1),
            column: 0,
            row: 0,
        };
        let valid = screen.base != 0
            && screen.base % 4 == 0
            && screen.stride % 4 == 0
            && screen.width.checked_mul(4)? <= screen.stride
            && screen.stride.checked_mul(screen.height)? <= region.size?
            && screen.columns() != 0
            && screen.rows() > 1;
        valid.then_some(screen)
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
    (base != 0 && base % 4 == 0 && region.size? >= 0x24).then_some(base)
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

pub fn boot(tree: &Fdt) -> ! {
    let (midr, mmfr0): (u64, u64);
    unsafe {
        asm!("mrs {}, midr_el1", "mrs {}, id_aa64mmfr0_el1",
             out(reg) midr, out(reg) mmfr0, options(nomem, nostack));
    }
    // The later page table and interrupt work depends on these values.
    print(format_args!(
        "{}\nMIDR_EL1 {midr:#x}, ID_AA64MMFR0_EL1 {mmfr0:#x}\nApple early console ready\n",
        tree.root().model()
    ));
    halt()
}
