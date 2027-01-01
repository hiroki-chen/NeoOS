//! Data fork of one mounted inode. Unmodified bytes come from the volume's
//! extents. Keep a range index into the immutable boot archive and committed
//! records, so a large file does not need to fit in the kernel heap.

extern crate alloc;

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::ops::Range;
use spin::RwLock;

pub const BLOCK_SIZE: usize = 4096;

/// Space charged by statfs for linked files. Sparse file lengths can
/// collectively exceed usize even when every individual EOF fits in it.
/// This lock is always taken last, never across allocation or device I/O.
#[derive(Debug, Default)]
pub(super) struct LinkedBlocks(RwLock<u128>);

impl LinkedBlocks {
    pub(super) fn total(&self) -> usize {
        (*self.0.read()).min(usize::MAX as u128) as usize
    }

    pub(super) fn replace(&self, old: usize, new: usize) {
        if old != new {
            let mut total = self.0.write();
            *total = *total - old as u128 + new as u128;
        }
    }
}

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

/// Keep the smallest span covering edits to one page. The bytes between
/// edits come from the same up-to-date view as a read through this inode.
#[derive(Debug, Clone)]
pub(super) struct Page {
    pub bytes: Vec<u8>,
    pub dirty: core::ops::Range<usize>,
}

#[derive(Debug)]
pub(crate) struct FileData {
    /// Only the live, named fork contributes. All hard links share this fork.
    linked: Option<Arc<LinkedBlocks>>,
    extents: Vec<Extent>,
    /// Highest original byte (exclusive) still visible after truncation.
    base_len: usize,
    /// The last retained block has old bytes past the new EOF.
    trim_tail: bool,
    pub size: usize,
    /// Lowest EOF since the current snapshot. A truncate followed by
    /// regrowth must not expose bytes from the snapshot during rebase.
    snapshot_limit: usize,
    /// Non-overlapping regions keyed by logical start, read before the base.
    ranges: BTreeMap<usize, DiskRange>,
    /// Shared by all handles until writeback. Unlinked files and plain
    /// media keep these pages in memory for their entire lifetime.
    pub(super) pages: BTreeMap<usize, Page>,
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
            linked: None,
            size,
            base_len: size,
            snapshot_limit: size,
            trim_tail: false,
            extents,
            ranges: BTreeMap::new(),
            pages: BTreeMap::new(),
        })
    }

    pub(super) fn attach(&mut self, usage: Arc<LinkedBlocks>, on_disk: usize) {
        debug_assert!(self.linked.is_none());
        usage.replace(on_disk, self.size.div_ceil(BLOCK_SIZE));
        self.linked = Some(usage);
    }

    pub(super) fn native_blocks(&self) -> usize {
        self.extents.iter().map(|e| e.len / BLOCK_SIZE).sum()
    }

    pub(super) fn unlink(&mut self) {
        if let Some(usage) = self.linked.take() {
            usage.replace(self.size.div_ceil(BLOCK_SIZE), 0);
        }
    }

    fn set_size(&mut self, size: usize) {
        if size != self.size {
            if let Some(usage) = &self.linked {
                usage.replace(self.size.div_ceil(BLOCK_SIZE), size.div_ceil(BLOCK_SIZE));
            }
            self.size = size;
        }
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

    pub(super) fn freeze(&mut self) -> Self {
        self.snapshot_limit = self.size;
        Self {
            linked: None,
            extents: self.extents.clone(),
            base_len: self.base_len,
            trim_tail: self.trim_tail,
            size: self.size,
            snapshot_limit: self.snapshot_limit,
            ranges: self.ranges.clone(),
            pages: self.pages.clone(),
        }
    }

    /// A file with no remaining directory entries has no on-disk owner.
    /// Keep its native extents and any relocated log fragments out of the
    /// allocator until the final handle closes or the file is truncated.
    pub(super) fn pin_orphan(&self, container: u64, pins: &mut Vec<Range<u64>>) {
        for extent in &self.extents {
            let len = self.base_len.saturating_sub(extent.logical).min(extent.len);
            if extent.physical_block != 0 && len != 0 {
                pins.push(
                    extent.physical_block..extent.physical_block + len.div_ceil(BLOCK_SIZE) as u64,
                );
            }
        }
        for (&offset, patch) in &self.ranges {
            let block = (patch.physical / BLOCK_SIZE) as u64;
            if block < container {
                let end = patch.physical + (patch.end - offset);
                pins.push(block..end.div_ceil(BLOCK_SIZE) as u64);
            }
        }
    }

    /// Every range comes from a single immutable source. A record never
    /// crosses the journal cut, even after a partial overwrite splits it.
    pub(super) fn retiring_patches<'a>(
        &'a self,
        retiring: &'a [Range<usize>; 2],
    ) -> impl Iterator<Item = (usize, usize, usize)> + 'a {
        self.ranges.iter().filter_map(|(&offset, patch)| {
            retiring
                .iter()
                .any(|run| run.contains(&patch.physical))
                .then_some((offset, patch.physical, patch.end - offset))
        })
    }

    /// Change only the base. Patches appended after the cut are still
    /// authoritative, including split fragments of overlapping writes.
    pub(super) fn rebase_snapshot(
        &mut self,
        extents: Vec<Extent>,
        size: usize,
        suffix: &core::ops::Range<usize>,
    ) {
        if suffix.is_empty() {
            self.rebase(extents);
            return;
        }
        self.extents = extents;
        self.base_len = size.min(self.snapshot_limit);
        self.trim_tail = self.base_len < size && self.base_len % BLOCK_SIZE != 0;
        self.ranges
            .retain(|_, patch| suffix.contains(&patch.physical));
        self.pages.clear();
    }

    /// Only after publishing the NXSB can we retire the journal overlay.
    pub(super) fn rebase(&mut self, extents: Vec<Extent>) {
        self.extents = extents;
        self.base_len = self.size;
        self.trim_tail = false;
        self.ranges.clear();
        self.pages.clear();
    }

    /// Only full, unmodified blocks can be mapped directly. The ordinary
    /// read path assembles partial extents, holes, overlays and zero tails.
    pub(super) fn clean_block(&self, pos: usize) -> Option<usize> {
        let end = pos.checked_add(BLOCK_SIZE)?;
        if !pos.is_multiple_of(BLOCK_SIZE)
            || end > self.base_len.min(self.size)
            || self.pages.contains_key(&(pos / BLOCK_SIZE))
            || self
                .ranges
                .range(..end)
                .next_back()
                .is_some_and(|(_, r)| r.end > pos)
        {
            return None;
        }
        let i = self.extents.partition_point(|e| e.logical + e.len <= pos);
        let e = self.extents.get(i)?;
        if e.physical_block == 0 || pos < e.logical || e.logical + e.len < end {
            return None;
        }
        let offset = usize::try_from(e.physical_block)
            .ok()?
            .checked_mul(BLOCK_SIZE)?
            .checked_add(pos - e.logical)?;
        offset.is_multiple_of(BLOCK_SIZE).then_some(offset)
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
                dst.copy_from_slice(&page.bytes[within..within + n]);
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
        self.set_size(self.size.max(end));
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
        if preserve && start < self.size {
            let n = (self.size - start).min(BLOCK_SIZE);
            // Two disjoint edits can later become one log record. Include
            // older journal ranges and the boot archive in the gap.
            if self.read_at(start, &mut page[..n], read)? != n {
                return Err(DataError::Device);
            }
        }
        self.pages.insert(
            index,
            Page {
                bytes: page,
                dirty: BLOCK_SIZE..BLOCK_SIZE,
            },
        );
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
        page.bytes[within..within + src.len()].copy_from_slice(src);
        let end = within + src.len();
        if page.dirty.is_empty() {
            page.dirty = within..end;
        } else {
            page.dirty.start = page.dirty.start.min(within);
            page.dirty.end = page.dirty.end.max(end);
        }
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
                if done == 0 {
                    return Err(err);
                }
                break;
            }
            done += n;
        }
        // Only the first and last pages can be partial. A later page
        // never needs bytes added earlier in this write. Charge the
        // successful prefix once while the file is still locked.
        if done != 0 {
            self.set_size(self.size.max(offset + done));
        }
        Ok(done)
    }

    pub fn resize(&mut self, size: usize) {
        if size < self.size {
            self.snapshot_limit = self.snapshot_limit.min(size);
            self.discard_ranges(size, self.size);
            if size < self.base_len {
                self.base_len = size;
                self.trim_tail = size % BLOCK_SIZE != 0;
            }
            let index = size / BLOCK_SIZE;
            let within = size % BLOCK_SIZE;
            if within != 0 {
                if let Some(page) = self.pages.get_mut(&index) {
                    page.bytes[within..].fill(0);
                    if page.dirty.start >= within {
                        self.pages.remove(&index);
                    } else {
                        page.dirty.end = page.dirty.end.min(within);
                    }
                }
            }
            self.pages.split_off(&(index + usize::from(within != 0)));
        }
        self.set_size(size);
    }
}

#[cfg(test)]
#[path = "data_tests.rs"]
mod tests;
