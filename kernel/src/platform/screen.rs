//! Text output on the framebuffer that the boot loader set up.
use crate::arch::mm;
use fdt::node::FdtNode;
use font8x8::legacy::BASIC_LEGACY;

/// Text on a 32-bit linear framebuffer. All ones is white and zero is black
/// in both pixel formats, so they need no separate conversion.
pub struct Screen {
    base: usize,
    width: usize,
    height: usize,
    stride: usize,
    scale: usize,
    column: usize,
    row: usize,
    parser: Parser,
}

/// Position in an escape sequence. Programs and the kernel log color their
/// output, which this screen ignores.
#[derive(Clone, Copy, PartialEq)]
enum Parser {
    Text,
    Escape,
    Sequence,
}

impl Screen {
    const GLYPH: usize = 8;
    const LINE: usize = 10;

    /// m1n1 fills in the geometry and enables the node. Without a display
    /// it leaves the template disabled with an empty register range.
    pub fn probe(node: FdtNode) -> Option<Self> {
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
            parser: Parser::Text,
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
        screen.fill(0, 0, screen.width, screen.height, 0);
        Some(screen)
    }

    pub fn columns(&self) -> usize {
        self.width / (Self::GLYPH * self.scale)
    }

    pub fn rows(&self) -> usize {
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

    /// Consume a byte of an escape sequence.
    fn escape(&mut self, byte: u8) {
        self.parser = match (self.parser, byte) {
            (Parser::Escape, b'[') => Parser::Sequence,
            (Parser::Sequence, 0x20..=0x3f) => return,
            (Parser::Sequence, b'J' | b'K') => {
                // The cursor is at the end of the output or in the line that
                // is being edited.
                let x = self.column * Self::GLYPH * self.scale;
                let height = Self::LINE * self.scale;
                self.fill(x, self.row * height, self.width - x, height, 0);
                Parser::Text
            }
            _ => Parser::Text,
        };
    }

    pub fn put(&mut self, byte: u8) {
        if self.parser != Parser::Text {
            return self.escape(byte);
        }
        match byte {
            0x1b => return self.parser = Parser::Escape,
            b'\r' => return self.column = 0,
            b'\n' => return self.newline(),
            0x08 => return self.column = self.column.saturating_sub(1),
            b'\t' => {
                let spaces = 8 - self.column % 8;
                return (0..spaces).for_each(|_| self.put(b' '));
            }
            0..=0x1f | 0x7f => return,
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
