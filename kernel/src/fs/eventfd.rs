//! Anonymous event counters shared by dup and fork. libcurl uses one to
//! interrupt a poll when work is queued on a multi handle.
use core::sync::atomic::{AtomicU64, Ordering};
use rcore_fs::vfs::{self, FileType, FsError, INode, Metadata, PollStatus, Timespec};

use crate::{
    error::{Errno, KResult},
    process::scheduler::wait_for_interrupt,
};

pub const DEVICE_ID: usize = 6;
pub const SEMAPHORE: u64 = 1;
// Linux reserves UINT64_MAX for an overflow signalled by the kernel.
const MAX: u64 = u64::MAX - 1;

pub struct EventFd {
    counter: AtomicU64,
    semaphore: bool,
    inode: usize,
}

impl EventFd {
    pub fn new(initial: u32, semaphore: bool) -> Self {
        Self {
            counter: AtomicU64::new(initial.into()),
            semaphore,
            inode: super::INODE_COUNT.fetch_add(1, Ordering::Relaxed) as usize,
        }
    }

    pub async fn read(&self, buf: &mut [u8], nonblocking: bool) -> KResult<usize> {
        let dst = buf.first_chunk_mut::<8>().ok_or(Errno::EINVAL)?;
        loop {
            let previous = self
                .counter
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    if n == 0 {
                        None
                    } else {
                        Some(if self.semaphore { n - 1 } else { 0 })
                    }
                });
            if let Ok(n) = previous {
                *dst = if self.semaphore { 1 } else { n }.to_ne_bytes();
                return Ok(8);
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
            let result = self
                .counter
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    n.checked_add(value).filter(|&sum| sum <= MAX)
                });
            if result.is_ok() {
                return Ok(8);
            }
            if nonblocking {
                return Err(Errno::EAGAIN);
            }
            wait_for_interrupt().await;
        }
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
        let n = self.counter.load(Ordering::Acquire);
        Ok(PollStatus {
            read: n != 0,
            write: n < MAX,
            error: false,
        })
    }

    fn as_any_ref(&self) -> &dyn core::any::Any {
        self
    }

    fn metadata(&self) -> vfs::Result<Metadata> {
        let time = Timespec { sec: 0, nsec: 0 };
        Ok(Metadata {
            dev: DEVICE_ID,
            inode: self.inode,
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
        })
    }
}
