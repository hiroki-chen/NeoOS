//! Buffered data occupies RAM and a space reservation, but no disk address.
//! The inode retains the authoritative pages until a complete WRITE has
//! been accepted by the journal. Metadata still uses the normal append path.
use super::{AppleFileSystem, Device, Journal, Phase, Record, HEADER, MAX_RECORD, SECTOR, WRITE};
use crate::fs::apfs::data::{FileData, BLOCK_SIZE};
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use rcore_fs::vfs::{FsError, Result as FsResult};
use spin::RwLock;

const PAGE_LIMIT: usize = 8 * 1024 * 1024 / BLOCK_SIZE;
// Leave enough room for one maximum-sized unaligned buffered write.
// Competing writers recheck the target after taking the transaction lock.
const PRESSURE_TARGET: usize = PAGE_LIMIT - (MAX_RECORD / BLOCK_SIZE + 1);

fn charge(bytes: usize) -> usize {
    (HEADER + bytes).next_multiple_of(SECTOR)
}

struct DirtyFile {
    data: Arc<RwLock<FileData>>,
    pages: usize,
    reserved: usize,
}

#[derive(Default)]
pub(super) struct Cache {
    files: BTreeMap<u64, DirtyFile>,
    pages: usize,
    pub(super) reserved: usize,
}

impl Cache {
    fn release(&mut self, id: u64) {
        if let Some(file) = self.files.remove(&id) {
            self.pages -= file.pages;
            self.reserved -= file.reserved;
        }
    }

    // Called after a truncate or a partially successful write. Regular
    // writes only visit the pages in the caller's byte range.
    fn reconcile(&mut self, id: u64, data: &FileData) {
        if data.pages.is_empty() {
            self.release(id);
        } else if let Some(file) = self.files.get_mut(&id) {
            let reserved = data
                .pages
                .values()
                .map(|p| charge(p.dirty.len()))
                .sum::<usize>();
            self.reserved = self.reserved - file.reserved + reserved;
            self.pages = self.pages - file.pages + data.pages.len();
            file.reserved = reserved;
            file.pages = data.pages.len();
        }
    }
}

impl Journal {
    /// Reserve before touching cached data. Charging a separate padded
    /// record per page always covers the actual coalesced representation.
    /// A false result asks the caller to drop its locks and drain the cache.
    pub(in super::super) fn reserve_write(
        &mut self,
        id: u64,
        handle: &Arc<RwLock<FileData>>,
        data: &FileData,
        start: usize,
        len: usize,
    ) -> FsResult<bool> {
        if self.phase == Phase::Failed {
            return Err(FsError::DeviceError);
        }
        let end = start + len;
        let mut pages = 0;
        let mut bytes = 0;
        for index in start / BLOCK_SIZE..end.div_ceil(BLOCK_SIZE) {
            let base = index * BLOCK_SIZE;
            let lo = start.saturating_sub(base);
            let hi = (end - base).min(BLOCK_SIZE);
            if let Some(page) = data.pages.get(&index) {
                let span = hi.max(page.dirty.end) - lo.min(page.dirty.start);
                bytes += charge(span) - charge(page.dirty.len());
            } else {
                pages += 1;
                bytes += charge(hi - lo);
            }
        }
        if self.cache.pages + pages > PAGE_LIMIT {
            return Ok(false);
        }
        if bytes > self.remaining() {
            return Err(FsError::NoDeviceSpace);
        }
        let file = self.cache.files.entry(id).or_insert_with(|| DirtyFile {
            data: handle.clone(),
            pages: 0,
            reserved: 0,
        });
        file.pages += pages;
        file.reserved += bytes;
        self.cache.pages += pages;
        self.cache.reserved += bytes;
        self.note_mutation();
        Ok(true)
    }

    /// The transaction write lock excludes inode -> journal callers.
    /// Do not hold an inode lock across entry to this routine. Never retire
    /// a page on a failed append, including a short device transfer.
    pub(super) fn drain_pages(&mut self, dev: &dyn Device) -> FsResult<()> {
        self.drain_to(dev, 0)
    }

    fn drain_to(&mut self, dev: &dyn Device, keep: usize) -> FsResult<()> {
        if self.phase == Phase::Failed {
            return Err(FsError::DeviceError);
        }
        while let Some((&id, file)) = self.cache.files.first_key_value() {
            let handle = file.data.clone();
            let mut data = handle.write();
            while let Some((&index, first)) = data.pages.first_key_value() {
                if self.cache.pages <= keep {
                    return Ok(());
                }
                let start = index * BLOCK_SIZE + first.dirty.start;
                let mut len = 0;
                let mut reserved = 0;
                let mut count = 0;
                for (&i, page) in &data.pages {
                    let n = page.dirty.len();
                    if i * BLOCK_SIZE + page.dirty.start != start + len || len + n > MAX_RECORD {
                        break;
                    }
                    len += n;
                    reserved += charge(n);
                    count += 1;
                }
                let mut payload = Vec::new();
                payload
                    .try_reserve_exact(len)
                    .map_err(|_| FsError::NoDeviceSpace)?;
                for page in data.pages.values().take(count) {
                    payload.extend_from_slice(&page.bytes[page.dirty.clone()]);
                }
                let record = Record::from_payload(WRITE, id, start as u64, payload);
                self.cache.reserved -= reserved;
                let physical = match self.append(dev, record) {
                    Ok(pos) => pos,
                    Err(err) => {
                        self.cache.reserved += reserved;
                        return Err(err);
                    }
                };
                // The write and journal bounds were checked before admission.
                data.map_range(start, physical, len)
                    .map_err(super::super::data_error)?;
                for _ in 0..count {
                    data.pages.pop_first();
                }
                let file = self.cache.files.get_mut(&id).unwrap();
                file.pages -= count;
                file.reserved -= reserved;
                self.cache.pages -= count;
            }
            self.cache.files.remove(&id);
        }
        Ok(())
    }
}

impl AppleFileSystem {
    pub(in super::super) fn stage_dirty_pages(&self) -> FsResult<()> {
        let _freeze = self.transaction.write();
        if let Some(log) = self.journal.write().as_mut() {
            log.drain_to(&*self.device, PRESSURE_TARGET)?;
        }
        Ok(())
    }

    pub(in super::super) fn reconcile_pages(&self, id: u64, data: &FileData) {
        if let Some(log) = self.journal.write().as_mut() {
            log.cache.reconcile(id, data);
        }
    }

    /// Keep an open descriptor's pages readable after the last unlink,
    /// but never emit data records for an inode that replay will remove.
    pub(in super::super) fn forget_pages(&self, id: u64) {
        if let Some(log) = self.journal.write().as_mut() {
            log.cache.release(id);
        }
    }
}
