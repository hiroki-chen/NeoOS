//! Threads share a descriptor table. Fork copies its slots but the
//! descriptions behind dup/fork stay shared. Process bookkeeping (limits,
//! procfs and record locks) takes the process lock before the table lock.
//! Readers can pin a description without taking the process lock.
use crate::{
    error::{Errno, KResult},
    fs::file::FileObject,
};
use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::sync::atomic::{AtomicU64, Ordering};
use rcore_fs::vfs::INode;
use spin::{RwLock, RwLockReadGuard};

pub(crate) struct FdTable {
    slots: RwLock<BTreeMap<u64, FileObject>>,
    generation: AtomicU64,
}

impl FdTable {
    pub fn new(slots: BTreeMap<u64, FileObject>) -> Self {
        Self {
            slots: RwLock::new(slots),
            generation: AtomicU64::new(0),
        }
    }

    pub fn fork(&self) -> Self {
        Self::new(self.read().clone())
    }

    pub fn read(&self) -> RwLockReadGuard<'_, BTreeMap<u64, FileObject>> {
        self.slots.read()
    }

    pub fn try_read(&self) -> Option<RwLockReadGuard<'_, BTreeMap<u64, FileObject>>> {
        self.slots.try_read()
    }

    pub fn pin(&self, fd: u64) -> KResult<FileObject> {
        self.read().get(&fd).cloned().ok_or(Errno::EBADF)
    }

    pub fn update<T>(&self, fd: u64, f: impl FnOnce(&mut FileObject) -> KResult<T>) -> KResult<T> {
        let mut slots = self.slots.write();
        f(slots.get_mut(&fd).ok_or(Errno::EBADF)?)
    }

    pub fn update_range(
        &self,
        range: core::ops::RangeInclusive<u64>,
        mut f: impl FnMut(&mut FileObject),
    ) {
        for (_, file) in self.slots.write().range_mut(range) {
            f(file);
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    // Publish replacement and invalidate cached descriptors in the same
    // critical section. The caller drops the displaced file after unlocking.
    pub fn install(&self, fd: u64, file: FileObject) -> Option<FileObject> {
        let mut slots = self.slots.write();
        let old = slots.insert(fd, file);
        if old.is_some() {
            self.generation.fetch_add(1, Ordering::Release);
        }
        old
    }

    pub fn remove(&self, fd: u64) -> KResult<FileObject> {
        let mut slots = self.slots.write();
        let old = slots.remove(&fd).ok_or(Errno::EBADF)?;
        self.generation.fetch_add(1, Ordering::Release);
        Ok(old)
    }

    pub fn clear(&self) {
        let old = {
            let mut slots = self.slots.write();
            self.generation.fetch_add(1, Ordering::Release);
            core::mem::take(&mut *slots)
        };
        drop(old);
    }
}

/// Valid only for one continuous interval in Execution::user. Reads and
/// writes have separate entries because the buffer permissions differ.
#[derive(Default)]
pub(crate) struct IoCache {
    slots: [Option<Target>; 2],
}

struct Target {
    fd: u64,
    generation: u64,
    addr: u64,
    len: usize,
    // The cache itself must never postpone EOF or EPIPE.
    inode: Weak<dyn INode>,
}

impl IoCache {
    /// On a miss the caller must validate both the descriptor and the
    /// entire user buffer. Reuse at most that prefix at the same address.
    pub(crate) fn pin(
        &mut self,
        write: bool,
        fd: u64,
        addr: u64,
        len: usize,
        generation: impl FnOnce() -> u64,
        lookup: impl FnOnce() -> Option<Arc<dyn INode>>,
    ) -> Option<Arc<dyn INode>> {
        let slot = &mut self.slots[write as usize];
        if let Some(hit) = slot {
            if hit.fd == fd && hit.addr == addr && len <= hit.len {
                // Pin before checking for close/dup2. A subsequent close
                // cannot change the description used by this operation.
                let inode = hit.inode.upgrade()?;
                return (generation() == hit.generation).then_some(inode);
            }
        }
        // Sample before lookup. A concurrent replacement can only make
        // the next lookup miss, never validate a displaced endpoint.
        let generation = generation();
        let inode = lookup()?;
        *slot = Some(Target {
            fd,
            generation,
            addr,
            len,
            inode: Arc::downgrade(&inode),
        });
        Some(inode)
    }
}
