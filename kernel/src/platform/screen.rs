//! Text output on the framebuffer that the boot loader set up.
use crate::arch::mm;
use alloc::{vec, vec::Vec};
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
    /// The text on the screen. Reading it back from the pixels is slow.
    cells: Vec<u8>,
    column: usize,
    row: usize,
    parser: Parser,
    /// The first two numbers in an escape sequence and the current one.
    numbers: [usize; 2],
    number: usize,
}

/// Position in an escape sequence. The screen can move the cursor and erase
/// text, which line editors need. It ignores colors.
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
            cells: Vec::new(),
            column: 0,
            row: 0,
            parser: Parser::Text,
            numbers: [0; 2],
            number: 0,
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
        screen.cells = vec![b' '; screen.rows() * screen.columns()];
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

    fn draw(&mut self, row: usize, column: usize, byte: u8) {
        let index = row * self.columns() + column;
        if core::mem::replace(&mut self.cells[index], byte) == byte {
            return;
        }
        let x = column * Self::GLYPH * self.scale;
        let y = row * Self::LINE * self.scale;
        let glyph = BASIC_LEGACY.get(byte as usize).unwrap_or(&BASIC_LEGACY[63]);
        for (dy, bits) in glyph.iter().enumerate() {
            for dx in 0..Self::GLYPH {
                let pixel = if bits >> dx & 1 != 0 { u32::MAX } else { 0 };
                let (x, y) = (x + dx * self.scale, y + dy * self.scale);
                self.fill(x, y, self.scale, self.scale, pixel);
            }
        }
    }

    /// Erase characters from one position up to another.
    fn erase(&mut self, start: (usize, usize), end: (usize, usize)) {
        let columns = self.columns();
        for index in start.0 * columns + start.1..end.0 * columns + end.1 {
            self.draw(index / columns, index % columns, b' ');
        }
    }

    /// Underline the next character, or remove the line again. It uses the
    /// space between the rows.
    fn cursor(&self, pixel: u32) {
        let x = self.column.min(self.columns() - 1) * Self::GLYPH * self.scale;
        let y = (self.row * Self::LINE + Self::GLYPH) * self.scale;
        let height = (Self::LINE - Self::GLYPH) * self.scale;
        self.fill(x, y, Self::GLYPH * self.scale, height, pixel);
    }

    fn newline(&mut self) {
        self.column = 0;
        self.row += 1;
        let (rows, columns) = (self.rows(), self.columns());
        if self.row < rows {
            return;
        }
        // Drawing takes a while, so make room for several lines at once.
        let lines = rows.div_ceil(4);
        for index in 0..rows * columns {
            let byte = self.cells.get(index + lines * columns);
            let byte = byte.copied().unwrap_or(b' ');
            self.draw(index / columns, index % columns, byte);
        }
        self.row -= lines;
    }

    /// Consume a byte of an escape sequence.
    fn escape(&mut self, byte: u8) {
        self.parser = match (self.parser, byte) {
            (Parser::Escape, b'[') => {
                self.numbers = [0; 2];
                self.number = 0;
                Parser::Sequence
            }
            (Parser::Escape, 0x20..=0x2f) => return,
            (Parser::Sequence, b'0'..=b'9') => {
                let number = &mut self.numbers[self.number];
                *number = (*number * 10 + (byte - b'0') as usize).min(9999);
                return;
            }
            (Parser::Sequence, b';') => return self.number = 1,
            (Parser::Sequence, 0x20..=0x3f) => return,
            (Parser::Sequence, _) => {
                self.control(byte);
                Parser::Text
            }
            _ => Parser::Text,
        };
    }

    fn control(&mut self, command: u8) {
        let (rows, columns) = (self.rows(), self.columns());
        let (row, column) = (self.row, self.column.min(columns - 1));
        let count = self.numbers[0].max(1);
        let here = (row, column);
        match (command, self.numbers[0]) {
            (b'A', _) => self.row = row.saturating_sub(count),
            (b'B', _) => self.row = (row + count).min(rows - 1),
            (b'C', _) => self.column = (column + count).min(columns - 1),
            (b'D', _) => self.column = column.saturating_sub(count),
            (b'G', _) => self.column = count.min(columns) - 1,
            (b'H' | b'f', _) => {
                self.row = count.min(rows) - 1;
                self.column = self.numbers[1].clamp(1, columns) - 1;
            }
            (b'J', 0) => self.erase(here, (rows, 0)),
            (b'J', 1) => self.erase((0, 0), (row, column + 1)),
            (b'J', _) => self.erase((0, 0), (rows, 0)),
            (b'K', 0) => self.erase(here, (row + 1, 0)),
            (b'K', 1) => self.erase((row, 0), (row, column + 1)),
            (b'K', _) => self.erase((row, 0), (row + 1, 0)),
            _ => (),
        }
    }

    pub fn write(&mut self, bytes: &[u8]) {
        self.cursor(0);
        bytes.iter().for_each(|&byte| self.put(byte));
        self.cursor(u32::MAX);
    }

    fn put(&mut self, byte: u8) {
        if self.parser != Parser::Text {
            return self.escape(byte);
        }
        match byte {
            0x1b => return self.parser = Parser::Escape,
            b'\r' => return self.column = 0,
            b'\n' => return self.newline(),
            0x08 => {
                // A full line leaves the cursor on its last character.
                let column = self.column.min(self.columns() - 1);
                return self.column = column.saturating_sub(1);
            }
            b'\t' => {
                let next = (self.column / 8 + 1) * 8;
                return self.column = next.min(self.columns() - 1);
            }
            0..=0x1f | 0x7f => return,
            _ => (),
        }
        if self.column == self.columns() {
            self.newline();
        }
        self.draw(self.row, self.column, byte);
        self.column += 1;
    }
}
