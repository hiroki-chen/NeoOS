//! Data fork of one mounted inode. Unmodified bytes come from the volume's
//! extents. Keep a range index into the immutable boot archive and committed
//! records, so a large file does not need to fit in the kernel heap.

extern crate alloc;

use alloc::{collections::BTreeMap, vec::Vec};

pub const BLOCK_SIZE: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DataError {
    Invalid,
    Device,
    NoSpace,
}

type Result<T> = core::result::Result<T, DataError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Extent {
    pub logical: usize,
    pub physical_block: u64,
    pub len: usize,
}

#[derive(Debug, Clone, Copy)]
struct DiskRange {
    end: usize,
    physical: usize,
}

#[derive(Debug)]
pub(crate) struct FileData {
    extents: Vec<Extent>,
    /// Highest original byte (exclusive) still visible after truncation.
    base_len: usize,
    /// The last retained block has old bytes past the new EOF.
    trim_tail: bool,
    pub size: usize,
    /// Non-overlapping regions keyed by logical start, read before the base.
    ranges: BTreeMap<usize, DiskRange>,
    /// Volatile writes on plain media or to unlinked open files.
    pages: BTreeMap<usize, Vec<u8>>,
}

impl FileData {
    pub fn new(size: usize, extents: Vec<Extent>) -> Result<Self> {
        let mut end = 0;
        for extent in &extents {
            if extent.logical < end || extent.len == 0 {
                return Err(DataError::Invalid);
            }
            end = extent
                .logical
                .checked_add(extent.len)
                .ok_or(DataError::Invalid)?;
        }
        Ok(Self {
            size,
            base_len: size,
            trim_tail: false,
            extents,
            ranges: BTreeMap::new(),
            pages: BTreeMap::new(),
        })
    }

    /// Walk the original extents and the journal overlay once. Any byte
    /// changed by a record makes its entire block a CoW destination.
    /// A regrown partial block must be rebuilt to zero its old suffix.
    pub(super) fn unchanged_extents(&self) -> Vec<Extent> {
        let mut clean = Vec::new();
        if !self.pages.is_empty() {
            return clean;
        }
        let limit = if self.base_len == self.size && !self.trim_tail {
            self.size.div_ceil(BLOCK_SIZE)
        } else {
            self.base_len / BLOCK_SIZE
        };
        let mut dirty = self
            .ranges
            .iter()
            .map(|(&start, range)| start / BLOCK_SIZE..range.end.div_ceil(BLOCK_SIZE))
            .peekable();
        for extent in &self.extents {
            let first = extent.logical / BLOCK_SIZE;
            if first >= limit {
                break;
            }
            let end = limit.min(first + extent.len / BLOCK_SIZE);
            let mut keep = |start: usize, stop: usize| {
                if start < stop && extent.physical_block != 0 {
                    clean.push(Extent {
                        logical: start * BLOCK_SIZE,
                        physical_block: extent.physical_block + (start - first) as u64,
                        len: (stop - start) * BLOCK_SIZE,
                    });
                }
            };
            let mut pos = first;
            while let Some(range) = dirty.peek() {
                if range.start >= end {
                    break;
                }
                keep(pos, range.start);
                pos = pos.max(range.end);
                if pos > end {
                    break;
                }
                dirty.next();
            }
            keep(pos, end);
        }
        clean
    }

    /// Only after publishing the NXSB can we retire the journal overlay.
    pub(super) fn rebase(&mut self, extents: Vec<Extent>) {
        self.extents = extents;
        self.base_len = self.size;
        self.trim_tail = false;
        self.ranges.clear();
        self.pages.clear();
    }

    fn read_base(
        &self,
        mut pos: usize,
        mut buf: &mut [u8],
        read: &mut impl FnMut(usize, &mut [u8]) -> Result<()>,
    ) -> Result<()> {
        buf.fill(0);
        let end = self
            .base_len
            .min(pos.checked_add(buf.len()).ok_or(DataError::Invalid)?);
        let first = self.extents.partition_point(|e| e.logical + e.len <= pos);
        for extent in &self.extents[first..] {
            if extent.logical >= end || pos >= end {
                break;
            }
            let start = pos.max(extent.logical);
            let stop = end.min(extent.logical + extent.len);
            if extent.physical_block != 0 {
                let physical = usize::try_from(extent.physical_block)
                    .ok()
                    .and_then(|block| block.checked_mul(BLOCK_SIZE))
                    .and_then(|base| base.checked_add(start - extent.logical))
                    .ok_or(DataError::Invalid)?;
                physical
                    .checked_add(stop - start)
                    .ok_or(DataError::Invalid)?;
                read(physical, &mut buf[start - pos..stop - pos])?;
            }
            buf = &mut buf[stop - pos..];
            pos = stop;
        }
        Ok(())
    }

    pub fn read_at(
        &self,
        offset: usize,
        buf: &mut [u8],
        mut read: impl FnMut(usize, &mut [u8]) -> Result<()>,
    ) -> Result<usize> {
        let count = buf.len().min(self.size.saturating_sub(offset));
        let mut done = 0;
        while done < count {
            let pos = offset + done;
            if let Some((&start, range)) = self.ranges.range(..=pos).next_back() {
                if pos < range.end {
                    let n = (range.end - pos).min(count - done);
                    if let Err(err) = read(range.physical + (pos - start), &mut buf[done..done + n])
                    {
                        return if done == 0 { Err(err) } else { Ok(done) };
                    }
                    done += n;
                    continue;
                }
            }
            let within = pos % BLOCK_SIZE;
            let mut n = (BLOCK_SIZE - within).min(count - done);
            if let Some((&next, _)) = self.ranges.range(pos..).next() {
                n = n.min(next - pos);
            }
            let dst = &mut buf[done..done + n];
            if let Some(page) = self.pages.get(&(pos / BLOCK_SIZE)) {
                dst.copy_from_slice(&page[within..within + n]);
            } else if let Err(err) = self.read_base(pos, dst, &mut read) {
                return if done == 0 { Err(err) } else { Ok(done) };
            }
            done += n;
        }
        Ok(done)
    }

    /// Cut out the overwritten section while preserving both neighbours.
    fn discard_ranges(&mut self, start: usize, end: usize) {
        while let Some((&key, &range)) = self.ranges.range(..end).next_back() {
            if range.end <= start {
                break;
            }
            self.ranges.remove(&key);
            if range.end > end {
                self.ranges.insert(
                    end,
                    DiskRange {
                        end: range.end,
                        physical: range.physical + (end - key),
                    },
                );
            }
            if key < start {
                self.ranges.insert(
                    key,
                    DiskRange {
                        end: start,
                        ..range
                    },
                );
                break;
            }
        }
    }

    pub fn map_range(&mut self, offset: usize, physical: usize, len: usize) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let end = offset.checked_add(len).ok_or(DataError::Invalid)?;
        physical.checked_add(len).ok_or(DataError::Invalid)?;
        self.discard_ranges(offset, end);
        self.ranges.insert(offset, DiskRange { end, physical });
        self.size = self.size.max(end);
        Ok(())
    }

    fn load_page(
        &mut self,
        index: usize,
        preserve: bool,
        read: &mut impl FnMut(usize, &mut [u8]) -> Result<()>,
    ) -> Result<()> {
        if self.pages.contains_key(&index) {
            return Ok(());
        }
        let mut page = Vec::new();
        page.try_reserve_exact(BLOCK_SIZE)
            .map_err(|_| DataError::NoSpace)?;
        page.resize(BLOCK_SIZE, 0);
        let start = index * BLOCK_SIZE;
        if preserve && start < self.base_len {
            let n = (self.base_len - start).min(BLOCK_SIZE);
            self.read_base(start, &mut page[..n], read)?;
        }
        self.pages.insert(index, page);
        Ok(())
    }

    fn write_page(
        &mut self,
        pos: usize,
        src: &[u8],
        read: &mut impl FnMut(usize, &mut [u8]) -> Result<()>,
    ) -> Result<()> {
        let index = pos / BLOCK_SIZE;
        let within = pos % BLOCK_SIZE;
        self.load_page(index, src.len() < BLOCK_SIZE, read)?;
        self.discard_ranges(pos, pos + src.len());
        let page = self.pages.get_mut(&index).unwrap();
        page[within..within + src.len()].copy_from_slice(src);
        self.size = self.size.max(pos + src.len());
        Ok(())
    }

    pub fn write_at(
        &mut self,
        offset: usize,
        buf: &[u8],
        mut read: impl FnMut(usize, &mut [u8]) -> Result<()>,
    ) -> Result<usize> {
        offset.checked_add(buf.len()).ok_or(DataError::Invalid)?;
        let mut done = 0;
        while done < buf.len() {
            let pos = offset + done;
            let n = (BLOCK_SIZE - pos % BLOCK_SIZE).min(buf.len() - done);
            if let Err(err) = self.write_page(pos, &buf[done..done + n], &mut read) {
                return if done == 0 { Err(err) } else { Ok(done) };
            }
            done += n;
        }
        Ok(done)
    }

    pub fn resize(&mut self, size: usize) {
        if size < self.size {
            self.discard_ranges(size, self.size);
            if size < self.base_len {
                self.base_len = size;
                self.trim_tail = size % BLOCK_SIZE != 0;
            }
            let index = size / BLOCK_SIZE;
            let within = size % BLOCK_SIZE;
            if within != 0 {
                if let Some(page) = self.pages.get_mut(&index) {
                    page[within..].fill(0);
                }
            }
            self.pages.split_off(&(index + usize::from(within != 0)));
        }
        self.size = size;
    }
}

#[cfg(test)]
#[path = "data_tests.rs"]
mod tests;
