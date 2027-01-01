//! Anonymous event counters shared by dup and fork. libcurl uses one to
//! interrupt a poll when work is queued on a multi handle.
use core::sync::atomic::Ordering;
use rcore_fs::vfs::{self, FileType, FsError, INode, Metadata, PollStatus, Timespec};

use crate::{
    error::{Errno, KResult},
    process::scheduler::wait_for_interrupt,
    sync::mutex::SpinLockNoInterrupt as Mutex,
    sys::{poll_mask, PollEvents},
};

pub const DEVICE_ID: usize = 6;
pub const SEMAPHORE: u64 = 1;
// Linux reserves UINT64_MAX for an overflow signalled by the kernel.
const MAX: u64 = u64::MAX - 1;

struct Counter {
    value: u64,
    writes: u64,
    reads: u64,
}

impl Counter {
    fn take(&mut self, semaphore: bool) -> Option<u64> {
        if self.value == 0 {
            return None;
        }
        let n = if semaphore { 1 } else { self.value };
        self.value -= n;
        self.reads = self.reads.wrapping_add(1);
        Some(n)
    }

    fn add(&mut self, value: u64) -> Option<()> {
        if value > MAX - self.value {
            return None;
        }
        self.value += value;
        self.writes = self.writes.wrapping_add(1);
        Some(())
    }

    fn status(&self) -> PollStatus {
        PollStatus {
            read: self.value != 0,
            write: self.value < MAX,
            error: false,
        }
    }
}

pub struct EventFd {
    counter: Mutex<Counter>,
    semaphore: bool,
    inode: usize,
}

impl EventFd {
    pub fn new(initial: u32, semaphore: bool) -> Self {
        Self {
            counter: Mutex::new(Counter {
                value: initial.into(),
                writes: 0,
                reads: 0,
            }),
            semaphore,
            inode: super::INODE_COUNT.fetch_add(1, Ordering::Relaxed) as usize,
        }
    }

    /// Kernel buffer only. Failure cannot consume a count or an edge.
    pub(crate) fn try_ready(&self, write: bool, bytes: &mut [u8; 8]) -> Option<()> {
        let mut counter = self.counter.try_lock()?;
        if write {
            counter.add(u64::from_ne_bytes(*bytes))
        } else {
            *bytes = counter.take(self.semaphore)?.to_ne_bytes();
            Some(())
        }
    }

    pub async fn read(&self, buf: &mut [u8], nonblocking: bool) -> KResult<usize> {
        let dst = buf.first_chunk_mut::<8>().ok_or(Errno::EINVAL)?;
        loop {
            {
                let mut counter = self.counter.lock();
                if let Some(n) = counter.take(self.semaphore) {
                    drop(counter);
                    *dst = n.to_ne_bytes();
                    return Ok(8);
                }
            }
            if nonblocking {
                return Err(Errno::EAGAIN);
            }
            wait_for_interrupt().await;
        }
    }

    pub async fn write(&self, buf: &[u8], nonblocking: bool) -> KResult<usize> {
        let value = u64::from_ne_bytes(buf.try_into().map_err(|_| Errno::EINVAL)?);
        if value == u64::MAX {
            return Err(Errno::EINVAL);
        }
        loop {
            {
                let mut counter = self.counter.lock();
                if counter.add(value).is_some() {
                    return Ok(8);
                }
            }
            if nonblocking {
                return Err(Errno::EAGAIN);
            }
            wait_for_interrupt().await;
        }
    }
}

impl super::epoll::EdgeSource for EventFd {
    // Linux notifies readers on every successful write, even when the
    // counter was already readable. Reads likewise notify writers. Sample
    // readiness and the requested notifications together, including across fork.
    fn edge(&self, mask: u16) -> (u16, u64) {
        let counter = self.counter.lock();
        let mut sequence = 0;
        if mask & PollEvents::IN.bits() != 0 {
            sequence = counter.writes;
        }
        if mask & PollEvents::OUT.bits() != 0 {
            sequence = sequence.wrapping_add(counter.reads);
        }
        (poll_mask(mask, counter.status(), false), sequence)
    }
}

impl INode for EventFd {
    fn read_at(&self, _: usize, _: &mut [u8]) -> vfs::Result<usize> {
        Err(FsError::NotSupported)
    }

    fn write_at(&self, _: usize, _: &[u8]) -> vfs::Result<usize> {
        Err(FsError::NotSupported)
    }

    fn poll(&self) -> vfs::Result<PollStatus> {
        Ok(self.counter.lock().status())
    }

    fn as_any_ref(&self) -> &dyn core::any::Any {
        self
    }

    fn metadata(&self) -> vfs::Result<Metadata> {
        Ok(anonymous_metadata(self.inode))
    }
}

pub(super) fn anonymous_metadata(inode: usize) -> Metadata {
    let time = Timespec { sec: 0, nsec: 0 };
    Metadata {
        dev: DEVICE_ID,
        inode,
        size: 0,
        blk_size: crate::arch::PAGE_SIZE,
        blocks: 0,
        atime: time,
        mtime: time,
        ctime: time,
        type_: FileType::File,
        mode: 0o600,
        nlinks: 1,
        uid: 0,
        gid: 0,
        rdev: 0,
    }
}
