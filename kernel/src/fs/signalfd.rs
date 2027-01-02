//! A signalfd holds a subscription, not a private queue. A descriptor shared
//! through fork or dup consumes signals pending for the task doing the read.
use crate::{
    error::{Errno, KResult},
    process::{scheduler::wait_for_interrupt, thread::current, Process},
    signal::SigSet,
};
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct SignalFd {
    mask: AtomicUsize,
}

impl SignalFd {
    pub fn new(mask: SigSet) -> Self {
        Self {
            mask: AtomicUsize::new(mask.0),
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
