//! Translation tables with 16 KiB pages, three levels and 47-bit addresses.
//! This file only depends on core so that tools/arm_tables.rs can test it on
//! the host. Barriers and TLB maintenance belong to the caller.

pub const PAGE: usize = 1 << 14;
/// Size of a level 2 block. Level 1 blocks do not exist with this granule.
pub const BLOCK: usize = 1 << 25;
pub const LIMIT: usize = 1 << 47;
pub const ENTRIES: usize = PAGE / 8;

pub const VALID: usize = 1;
pub const TABLE: usize = 3; // also marks a level 3 page
pub const ADDRESS: usize = LIMIT * 2 - PAGE;

pub const AF: usize = 1 << 10;
pub const INNER: usize = 3 << 8;
pub const USER: usize = 1 << 6;
pub const RO: usize = 1 << 7;
pub const PXN: usize = 1 << 53;
pub const UXN: usize = 1 << 54;

pub const fn memory_type(index: usize) -> usize {
    index << 2
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Error {
    /// Unaligned, empty or beyond the 47-bit range.
    Range,
    /// The tables are exhausted.
    Full,
    /// An existing mapping conflicts with the request.
    Mapped,
}

/// What to do with pages that are already mapped.
#[derive(Clone, Copy, PartialEq)]
pub enum Existing {
    Reject,
    /// Accept the same address and attributes. Registers can share a page.
    Same,
    /// Keep the old mapping, for example the kernel image inside RAM.
    Keep,
}

/// Hands out tables from a physical range. Tables are accessed at their
/// physical address plus `offset`, which is zero while the MMU is off.
pub struct Pool {
    next: usize,
    end: usize,
    offset: usize,
}

impl Pool {
    pub const fn new(next: usize, end: usize, offset: usize) -> Self {
        Self { next, end, offset }
    }

    pub fn next(&self) -> usize {
        self.next
    }

    fn entry(&self, table: usize, index: usize) -> *mut usize {
        (table.wrapping_add(self.offset) + index * 8) as *mut usize
    }

    unsafe fn read(&self, table: usize, index: usize) -> usize {
        self.entry(table, index).read_volatile()
    }

    /// Return the physical address of an empty table.
    ///
    /// # Safety
    /// The pool must own its range, accessible at `offset`.
    pub unsafe fn allocate(&mut self) -> Result<usize, Error> {
        let table = self.next;
        if table % PAGE != 0 || self.end.saturating_sub(table) < PAGE {
            return Err(Error::Full);
        }
        for i in 0..ENTRIES {
            self.entry(table, i).write_volatile(0);
        }
        self.next += PAGE;
        Ok(table)
    }

    unsafe fn descend(&mut self, table: usize, index: usize) -> Result<usize, Error> {
        let old = self.read(table, index);
        if old & TABLE == TABLE {
            return Ok(old & ADDRESS);
        }
        let next = self.allocate()?;
        self.entry(table, index).write_volatile(next | TABLE);
        Ok(next)
    }

    /// Map `len` bytes at `va` to `pa`. Only the low 47 bits of `va` select
    /// an entry, so both halves of the address space use the same walk.
    /// Entries only change from invalid to valid. On an error a prefix of
    /// the range can remain mapped.
    ///
    /// # Safety
    /// `root` must be a live level 1 table from this pool. The caller answers
    /// for what the new mapping makes accessible.
    pub unsafe fn map(
        &mut self,
        root: usize,
        va: usize,
        pa: usize,
        len: usize,
        attributes: usize,
        existing: Existing,
    ) -> Result<(), Error> {
        let va = va & (LIMIT - 1);
        if (va | pa | len) % PAGE != 0
            || len == 0
            || va.checked_add(len).is_none_or(|end| end > LIMIT)
            || pa.checked_add(len).is_none_or(|end| end > LIMIT)
        {
            return Err(Error::Range);
        }
        let mut done = 0;
        while done < len {
            let (va, pa, left) = (va + done, pa + done, len - done);
            let level2 = self.descend(root, va >> 36)?;
            let index = (va >> 25) % ENTRIES;
            let block = self.read(level2, index);
            // A block here either existed or is a good fit for the request.
            let (table, index, size) = if block & TABLE == VALID
                || (block == 0 && (va | pa) % BLOCK == 0 && left >= BLOCK)
            {
                (level2, index, BLOCK)
            } else {
                let level3 = self.descend(level2, index)?;
                (level3, (va >> 14) % ENTRIES, PAGE)
            };
            let skip = va % size;
            let kind = if size == BLOCK { VALID } else { TABLE };
            let new = pa.wrapping_sub(skip) | attributes | kind;
            let old = self.read(table, index);
            if old == 0 {
                self.entry(table, index).write_volatile(new);
            } else if existing == Existing::Reject || (existing == Existing::Same && old != new) {
                return Err(Error::Mapped);
            }
            done += (size - skip).min(left);
        }
        Ok(())
    }

    /// Look up one address. Returns its physical address and attributes.
    ///
    /// # Safety
    /// `root` must be a live level 1 table from this pool.
    pub unsafe fn translate(&self, root: usize, va: usize) -> Option<(usize, usize)> {
        let va = va & (LIMIT - 1);
        let level1 = self.read(root, va >> 36);
        if level1 & TABLE != TABLE {
            return None;
        }
        let level2 = self.read(level1 & ADDRESS, (va >> 25) % ENTRIES);
        let (entry, size) = match level2 & TABLE {
            TABLE => (self.read(level2 & ADDRESS, (va >> 14) % ENTRIES), PAGE),
            _ => (level2, BLOCK),
        };
        (entry & VALID != 0).then_some(((entry & ADDRESS) + va % size, entry & !ADDRESS & !TABLE))
    }
}
