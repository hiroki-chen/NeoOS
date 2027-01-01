//! Text output on the framebuffer that the boot loader set up.
use crate::arch::mm;
use alloc::{vec, vec::Vec};
use fdt::node::FdtNode;
use noto_sans_mono_bitmap::{get_raster, get_raster_width, FontWeight, RasterHeight};

/// Text on a 32-bit linear framebuffer.
pub struct Screen {
    base: usize,
    width: usize,
    height: usize,
    stride: usize,
    /// Ten bits per color instead of eight.
    deep: bool,
    font: RasterHeight,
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
    const WEIGHT: FontWeight = FontWeight::Regular;

    /// m1n1 fills in the geometry and enables the node. Without a display
    /// it leaves the template disabled with an empty register range.
    pub fn probe(node: FdtNode) -> Option<Self> {
        let text = |name| node.property(name).and_then(|p| p.as_str());
        let number = |name| node.property(name).and_then(|p| p.as_usize());
        if !matches!(text("status"), None | Some("okay" | "ok")) {
            return None;
        }
        let deep = match text("format")? {
            "x8r8g8b8" => false,
            "x2r10g10b10" => true,
            _ => return None,
        };
        let region = node.reg()?.next()?;
        let addr = region.starting_address as usize;
        let mut screen = Self {
            base: 0,
            width: number("width")?,
            height: number("height")?,
            stride: number("stride")?,
            deep,
            font: Self::font(number("width")?, number("height")?),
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
        for y in 0..screen.height {
            (0..screen.width).for_each(|x| screen.set(x, y, 0));
        }
        screen.cells = vec![b' '; screen.rows() * screen.columns()];
        Some(screen)
    }

    /// The largest font that leaves enough room for text. The loader reports
    /// the resolution but not how large the panel is.
    fn font(width: usize, height: usize) -> RasterHeight {
        use RasterHeight::*;
        let fits = |font: &RasterHeight| {
            let columns = width / get_raster_width(Self::WEIGHT, *font);
            columns >= 80 && height / font.val() >= 50
        };
        [Size32, Size24, Size20]
            .into_iter()
            .find(fits)
            .unwrap_or(Size16)
    }

    pub fn size(&self) -> (usize, usize) {
        (self.width, self.height)
    }

    pub fn columns(&self) -> usize {
        self.width / get_raster_width(Self::WEIGHT, self.font)
    }

    pub fn rows(&self) -> usize {
        self.height / self.font.val()
    }

    /// Set a pixel to a shade of gray.
    fn set(&self, x: usize, y: usize, level: u8) {
        let level = level as u32;
        let pixel = if self.deep {
            (level << 2 | level >> 6) * 0x0010_0401
        } else {
            level * 0x0001_0101
        };
        let pointer = (self.base + y * self.stride + x * 4) as *mut u32;
        // SAFETY: probe() checked the geometry against the region.
        unsafe { pointer.write_volatile(pixel) }
    }

    /// Draw a cell, black on white under the cursor.
    fn paint(&self, row: usize, column: usize, cursor: bool) {
        let byte = self.cells[row * self.columns() + column];
        let raster = |byte| get_raster(byte as char, Self::WEIGHT, self.font);
        let glyph = raster(byte).or_else(|| raster(b'?')).unwrap();
        let (left, top) = (column * glyph.width(), row * glyph.height());
        for (y, line) in glyph.rows().enumerate() {
            for (x, &level) in line.iter().enumerate() {
                self.set(left + x, top + y, if cursor { !level } else { level });
            }
        }
    }

    fn draw(&mut self, row: usize, column: usize, byte: u8) {
        let index = row * self.columns() + column;
        if core::mem::replace(&mut self.cells[index], byte) != byte {
            self.paint(row, column, false);
        }
    }

    /// Erase characters from one position up to another.
    fn erase(&mut self, start: (usize, usize), end: (usize, usize)) {
        let columns = self.columns();
        for index in start.0 * columns + start.1..end.0 * columns + end.1 {
            self.draw(index / columns, index % columns, b' ');
        }
    }

    /// Mark the next character, or remove the mark again.
    fn cursor(&self, visible: bool) {
        self.paint(self.row, self.column.min(self.columns() - 1), visible);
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
        self.cursor(false);
        bytes.iter().for_each(|&byte| self.put(byte));
        self.cursor(true);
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
