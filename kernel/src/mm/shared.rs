//! Resident pages of files with MAP_SHARED mappings.
//!
//! All shared mappings of a file, in any process, use the same frames.
//! File I/O goes through `read`, `write` and `resize` below. They keep the
//! frames equal to the contents of the inode, except for stores through a
//! mapping that have not been written back. A frame lives as long as some
//! page table maps it.
use super::fault::Frame;
use crate::{
    arch::PAGE_SIZE,
    memory::phys_to_virt,
    sync::mutex::{SpinLock, SpinLockNoInterrupt as Mutex},
};
use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec,
};
use core::{
    ops::Range,
    sync::atomic::{fence, AtomicBool, AtomicUsize, Ordering},
};
use rcore_fs::vfs::{INode, Result};
use x86_64::PhysAddr;

pub struct SharedFile {
    key: usize,
    // This also keeps the key from being reused.
    inode: Arc<dyn INode>,
    writable: AtomicBool,
    pages: Mutex<Pages>,
}

#[derive(Default)]
struct Pages {
    resident: BTreeMap<usize, Page>,
    // Changes with the contents of the inode. A fault that read the inode
    // before such a change must not publish its page afterwards.
    version: u64,
}

struct Page {
    frame: Frame,
    maps: usize,
}

/// A pinned frame for a fault to publish in its page table.
pub(super) struct Pinned<'a> {
    file: &'a SharedFile,
    index: usize,
    frame: PhysAddr,
}

impl Pinned<'_> {
    /// The new translation inherits the pin. Unmapping it calls `release`.
    pub(super) fn publish(self) -> PhysAddr {
        let frame = self.frame;
        core::mem::forget(self);
        frame
    }
}

impl Drop for Pinned<'_> {
    fn drop(&mut self) {
        self.file.release(self.index);
    }
}

/// The caller holds the lock of the pages that own the frame, or a frame
/// that is not published yet.
unsafe fn bytes<'a>(frame: PhysAddr) -> &'a mut [u8] {
    core::slice::from_raw_parts_mut(phys_to_virt(frame.as_u64()) as *mut u8, PAGE_SIZE)
}

/// The part of a byte range within one page.
fn clip(index: usize, range: &Range<usize>) -> Range<usize> {
    let start = index * PAGE_SIZE;
    range.start.max(start) - start..(range.end - start).min(PAGE_SIZE)
}

impl SharedFile {
    /// Find the pages of a file for a new mapping. Other kinds of files
    /// have no identity to share them by, so each mapping has its own.
    pub(crate) fn open(inode: &Arc<dyn INode>, writable: bool) -> Option<Arc<Self>> {
        let key = crate::fs::identity(&**inode)?;
        let shard = shard(key);
        let mut files = shard.files.lock();
        let file = files.get(&key).and_then(Weak::upgrade).unwrap_or_else(|| {
            let file = Arc::new(Self {
                key,
                inode: inode.clone(),
                writable: AtomicBool::new(false),
                pages: Mutex::new(Pages::default()),
            });
            files.insert(key, Arc::downgrade(&file));
            shard.len.store(files.len(), Ordering::SeqCst);
            file
        });
        if writable {
            file.writable.store(true, Ordering::Release);
        }
        drop(files);
        // Either a writer finds this entry after changing the inode, or the
        // first fault reads the new contents.
        fence(Ordering::SeqCst);
        Some(file)
    }

    /// Pin the frame of a page, reading it from the inode if necessary.
    /// The caller may hold the I/O lock if a write faults on its buffer.
    pub(super) fn page(&self, index: usize) -> Option<Pinned<'_>> {
        loop {
            let pin = |pages: &mut Pages| {
                let page = pages.resident.get_mut(&index)?;
                page.maps += 1;
                let frame = page.frame.0;
                Some(Pinned {
                    file: self,
                    index,
                    frame,
                })
            };
            let version = {
                let mut pages = self.pages.lock();
                if let Some(page) = pin(&mut pages) {
                    return Some(page);
                }
                pages.version
            };
            let frame = Frame::zeroed()?;
            let offset = index.checked_mul(PAGE_SIZE)?;
            // The part beyond the end of the file stays zero.
            self.inode.read_at(offset, unsafe { bytes(frame.0) }).ok()?;
            let mut pages = self.pages.lock();
            if let Some(page) = pin(&mut pages) {
                return Some(page);
            }
            if pages.version == version {
                pages.resident.insert(index, Page { frame, maps: 0 });
                return pin(&mut pages);
            }
        }
    }

    /// Remove one translation. The caller has already flushed it.
    pub(super) fn release(&self, index: usize) {
        let mut pages = self.pages.lock();
        let page = pages.resident.get_mut(&index).expect("mapped file page");
        page.maps -= 1;
        if page.maps == 0 {
            pages.resident.remove(&index);
        }
    }

    /// Visit the resident pages that overlap a byte range, one at a time.
    /// The pages are unlocked between calls.
    fn resident(&self, range: &Range<usize>) -> impl Iterator<Item = usize> + '_ {
        let mut next = range.start / PAGE_SIZE;
        let end = range.end.div_ceil(PAGE_SIZE);
        core::iter::from_fn(move || {
            if next >= end {
                return None;
            }
            let pages = self.pages.lock();
            let (&index, _) = pages.resident.range(next..end).next()?;
            next = index + 1;
            Some(index)
        })
    }

    fn with_page(&self, index: usize, f: impl FnOnce(&mut [u8])) {
        if let Some(page) = self.pages.lock().resident.get(&index) {
            f(unsafe { bytes(page.frame.0) });
        }
    }

    /// The inode has new contents in this range. Copy them from there and
    /// not from the caller, which can change its buffer at any time.
    fn refresh(&self, range: Range<usize>) {
        self.pages.lock().version += 1;
        let mut buffer = vec![];
        for index in self.resident(&range) {
            buffer.resize(PAGE_SIZE, 0);
            let part = clip(index, &range);
            let offset = index * PAGE_SIZE + part.start;
            let Ok(n) = self.inode.read_at(offset, &mut buffer[..part.len()]) else {
                continue;
            };
            self.with_page(index, |page| {
                page[part.start..part.start + n].copy_from_slice(&buffer[..n])
            });
        }
    }

    /// The inode now ends before this range, or extended over it with
    /// zeros. Mapped pages beyond the end of a file read as zeros.
    fn clear(&self, range: Range<usize>) {
        self.pages.lock().version += 1;
        for index in self.resident(&range) {
            self.with_page(index, |page| page[clip(index, &range)].fill(0));
        }
    }

    /// Add stores through mappings to data read from the inode.
    fn overlay(&self, offset: usize, buf: &mut [u8]) {
        let range = offset..offset + buf.len();
        let mut buffer = vec![];
        for index in self.resident(&range) {
            buffer.resize(PAGE_SIZE, 0);
            let part = clip(index, &range);
            let mut found = false;
            self.with_page(index, |page| {
                buffer.copy_from_slice(page);
                found = true;
            });
            if found {
                // This can fault. The pages must not be locked here.
                let start = index * PAGE_SIZE + part.start - offset;
                buf[start..start + part.len()].copy_from_slice(&buffer[part]);
            }
        }
    }
}

impl Drop for SharedFile {
    fn drop(&mut self) {
        let shard = shard(self.key);
        let mut files = shard.files.lock();
        // A new mapping may have replaced this entry already.
        if files
            .get(&self.key)
            .is_some_and(|file| core::ptr::eq(file.as_ptr(), self))
        {
            files.remove(&self.key);
            shard.len.store(files.len(), Ordering::SeqCst);
        }
    }
}

// Most files have no shared mapping. Reads only look at the length, which
// changes with mmap and munmap, and stay free of writes to shared memory.
#[repr(align(64))]
struct Shard {
    len: AtomicUsize,
    files: Mutex<BTreeMap<usize, Weak<SharedFile>>>,
    // Serializes writes to a file with the writeback of its pages. Take it
    // before the locks of the filesystem and of an address space.
    io: SpinLock<()>,
}

static SHARDS: [Shard; 64] = [const {
    Shard {
        len: AtomicUsize::new(0),
        files: Mutex::new(BTreeMap::new()),
        io: SpinLock::new(()),
    }
}; 64];

fn shard(key: usize) -> &'static Shard {
    &SHARDS[(key >> 4).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58]
}

impl Shard {
    fn find(&self, key: usize) -> Option<Arc<SharedFile>> {
        if self.len.load(Ordering::SeqCst) == 0 {
            return None;
        }
        self.files.lock().get(&key)?.upgrade()
    }
}

/// Whether the inode may lag behind stores through a mapping.
pub(super) fn modified(inode: &dyn INode) -> bool {
    crate::fs::identity(inode)
        .and_then(|key| shard(key).find(key))
        .is_some_and(|file| file.writable.load(Ordering::Acquire))
}

/// Read a file with the given operation on its inode.
pub(crate) fn read(
    inode: &dyn INode,
    offset: usize,
    buf: &mut [u8],
    op: impl FnOnce(&mut [u8]) -> Result<usize>,
) -> Result<usize> {
    let n = op(buf)?;
    if let Some(file) = crate::fs::identity(inode).and_then(|key| shard(key).find(key)) {
        if file.writable.load(Ordering::Acquire) {
            file.overlay(offset, &mut buf[..n]);
        }
    }
    Ok(n)
}

/// Write to a file with the given operation on its inode.
pub(crate) fn write(
    inode: &dyn INode,
    offset: usize,
    op: impl FnOnce() -> Result<usize>,
) -> Result<usize> {
    let Some(key) = crate::fs::identity(inode) else {
        return op();
    };
    let shard = shard(key);
    let _io = shard.io.lock();
    let end = match shard.find(key) {
        Some(_) => inode.metadata()?.size,
        None => offset,
    };
    let n = op()?;
    fence(Ordering::SeqCst);
    if n != 0 {
        if let Some(file) = shard.find(key) {
            if end < offset {
                file.clear(end..offset);
            }
            file.refresh(offset..offset + n);
        }
    }
    Ok(n)
}

pub(crate) fn resize(inode: &dyn INode, size: usize) -> Result<()> {
    let Some(key) = crate::fs::identity(inode) else {
        return inode.resize(size);
    };
    let shard = shard(key);
    let _io = shard.io.lock();
    let end = inode.metadata()?.size;
    inode.resize(size)?;
    fence(Ordering::SeqCst);
    if let Some(file) = shard.find(key) {
        file.clear(end.min(size)..usize::MAX);
    }
    Ok(())
}

/// Exclude writes while copying a mapped page back to the inode.
pub(super) fn writeback<R>(inode: &dyn INode, f: impl FnOnce() -> R) -> R {
    let _io = crate::fs::identity(inode).map(|key| shard(key).io.lock());
    f()
}
