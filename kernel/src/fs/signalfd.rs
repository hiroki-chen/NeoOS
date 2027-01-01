//! A signalfd holds a subscription, not a private queue. A descriptor shared
//! through fork or dup consumes signals pending for the task doing the read.
use crate::{
    error::{Errno, KResult},
    process::{scheduler::wait_for_interrupt, thread::current, Process},
    signal::SigSet,
};
use core::sync::atomic::{AtomicUsize, Ordering};
use rcore_fs::vfs::{self, FsError, INode, Metadata};

pub struct SignalFd {
    mask: AtomicUsize,
    inode: usize,
}

impl SignalFd {
    pub fn new(mask: SigSet) -> Self {
        Self {
            mask: AtomicUsize::new(mask.0),
            inode: super::INODE_COUNT.fetch_add(1, Ordering::Relaxed) as usize,
        }
    }

    pub fn subscribe(&self, mask: SigSet) {
        self.mask.store(mask.0, Ordering::Release);
    }

    fn pending(&self, process: &Process, tid: u64) -> Option<usize> {
        let mask = SigSet(self.mask.load(Ordering::Acquire));
        process
            .sig_queue
            .iter()
            .enumerate()
            .filter(|(_, (info, dest))| {
                (*dest == -1 || *dest == tid as i64) && mask.contains(info.signo as usize)
            })
            .min_by_key(|(_, (info, dest))| (*dest == -1, info.signo))
            .map(|(index, _)| index)
    }

    pub fn readable(&self, process: &Process) -> bool {
        current().is_ok_and(|thread| self.pending(process, thread.id()).is_some())
    }

    pub async fn read(&self, buf: &mut [u8], nonblocking: bool) -> KResult<usize> {
        const SIZE: usize = 128;
        if buf.len() < SIZE {
            return Err(Errno::EINVAL);
        }
        let thread = current()?;
        let mut n = 0;
        loop {
            let info = {
                let mut process = thread.parent.lock();
                self.pending(&process, thread.id())
                    .map(|index| process.dequeue_signal(index))
            };
            if let Some(info) = info {
                info.write_signalfd(&mut buf[n..n + SIZE]);
                n += SIZE;
                if buf.len() - n < SIZE {
                    return Ok(n);
                }
            } else if n != 0 {
                return Ok(n);
            } else if nonblocking {
                return Err(Errno::EAGAIN);
            } else {
                wait_for_interrupt().await;
            }
        }
    }
}

impl INode for SignalFd {
    fn read_at(&self, _: usize, _: &mut [u8]) -> vfs::Result<usize> {
        Err(FsError::NotSupported)
    }

    fn write_at(&self, _: usize, _: &[u8]) -> vfs::Result<usize> {
        Err(FsError::NotSupported)
    }

    fn poll(&self) -> vfs::Result<vfs::PollStatus> {
        // poll/select/epoll already hold this lock and use readable() directly.
        let thread = current().map_err(|_| FsError::NotSupported)?;
        let read = self.readable(&thread.parent.lock());
        Ok(vfs::PollStatus {
            read,
            write: false,
            error: false,
        })
    }

    fn as_any_ref(&self) -> &dyn core::any::Any {
        self
    }

    fn metadata(&self) -> vfs::Result<Metadata> {
        Ok(super::eventfd::anonymous_metadata(self.inode))
    }
}
