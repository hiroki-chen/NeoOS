//! Anonymous byte-stream pipes. A descriptor clone holds the same endpoint
//! alive, so only the last close on each side changes peer readiness.
use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    vec,
};
use core::{
    future::poll_fn,
    mem,
    task::{Poll, Waker},
};
use rcore_fs::vfs::{self, FileType, FsError, INode, Metadata, PollStatus, Timespec};

use crate::{
    error::{Errno, KResult},
    sync::mutex::SpinLock as Mutex,
};

pub const DEVICE_ID: usize = 4;
pub const CAPACITY: usize = 65536;
const PIPE_BUF: usize = 4096;

type Waiters = BTreeMap<u64, Waker>;

#[derive(Default)]
struct State {
    data: VecDeque<u8>,
    // Once either end is dropped, only its peer can observe this bit.
    closed: bool,
    readers: Waiters,
    writers: Waiters,
    next_id: u64,
}

pub struct PipeEnd {
    state: Arc<Mutex<State>>,
    writer: bool,
    inode: usize,
}

impl PipeEnd {
    pub fn pair(inode: usize) -> (Arc<Self>, Arc<Self>) {
        let state = Arc::new(Mutex::new(State::default()));
        let end = |writer| {
            Arc::new(Self {
                state: state.clone(),
                writer,
                inode,
            })
        };
        (end(false), end(true))
    }

    pub fn available(&self) -> usize {
        self.state.lock().data.len()
    }

    pub fn readiness(&self) -> (PollStatus, bool) {
        let state = self.state.lock();
        (
            PollStatus {
                read: !self.writer && !state.data.is_empty(),
                write: self.writer && state.data.len() < CAPACITY,
                error: self.writer && state.closed,
            },
            !self.writer && state.closed,
        )
    }

    pub async fn read(&self, buf: &mut [u8], nonblocking: bool) -> KResult<usize> {
        if self.writer {
            return Err(Errno::EBADF);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        // User memory may fault. Copy to it only after unlocking the pipe.
        let mut tmp = vec![0; buf.len().min(CAPACITY)];
        let n = self
            .transfer(nonblocking, |state| {
                if state.data.is_empty() {
                    return if state.closed {
                        Ok(0)
                    } else {
                        Err(Errno::EAGAIN)
                    };
                }
                let n = state.data.len().min(tmp.len());
                let (front, back) = state.data.as_slices();
                let split = n.min(front.len());
                tmp[..split].copy_from_slice(&front[..split]);
                tmp[split..n].copy_from_slice(&back[..n - split]);
                state.data.drain(..n);
                Ok(n)
            })
            .await?;
        buf[..n].copy_from_slice(&tmp[..n]);
        Ok(n)
    }

    /// Transfer one chunk. Small writes must fit in their entirety.
    pub async fn write(&self, buf: &[u8], nonblocking: bool) -> KResult<usize> {
        if !self.writer {
            return Err(Errno::EBADF);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let bytes = buf[..buf.len().min(CAPACITY)].to_vec();
        self.transfer(nonblocking, |state| {
            if state.closed {
                return Err(Errno::EPIPE);
            }
            let n = bytes.len().min(CAPACITY - state.data.len());
            if n == 0 || (bytes.len() <= PIPE_BUF && n < bytes.len()) {
                return Err(Errno::EAGAIN);
            }
            state.data.try_reserve(n).map_err(|_| Errno::ENOMEM)?;
            state.data.extend(&bytes[..n]);
            Ok(n)
        })
        .await
    }

    async fn transfer(
        &self,
        nonblocking: bool,
        mut attempt: impl FnMut(&mut State) -> KResult<usize>,
    ) -> KResult<usize> {
        let mut registration = Registration {
            end: self,
            id: None,
        };
        poll_fn(|cx| {
            let mut state = self.state.lock();
            match attempt(&mut state) {
                Err(Errno::EAGAIN) if !nonblocking => {
                    // Check readiness and enqueue under the same lock.
                    let id = *registration.id.get_or_insert_with(|| {
                        state.next_id = state.next_id.wrapping_add(1);
                        state.next_id
                    });
                    state.waiters(self.writer).insert(id, cx.waker().clone());
                    Poll::Pending
                }
                Ok(n) if n > 0 => {
                    let wake = mem::take(state.waiters(!self.writer));
                    drop(state);
                    wake_all(wake);
                    Poll::Ready(Ok(n))
                }
                result => Poll::Ready(result),
            }
        })
        .await
    }
}

impl State {
    fn waiters(&mut self, writers: bool) -> &mut Waiters {
        if writers {
            &mut self.writers
        } else {
            &mut self.readers
        }
    }
}

fn wake_all(waiters: Waiters) {
    for waker in waiters.into_values() {
        waker.wake();
    }
}

/// An interrupted syscall drops its future without polling it again.
struct Registration<'a> {
    end: &'a PipeEnd,
    id: Option<u64>,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.end.state.lock().waiters(self.end.writer).remove(&id);
        }
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        let mut state = self.state.lock();
        state.closed = true;
        let wake = mem::take(state.waiters(!self.writer));
        drop(state);
        wake_all(wake);
    }
}

impl INode for PipeEnd {
    fn read_at(&self, _: usize, _: &mut [u8]) -> vfs::Result<usize> {
        Err(FsError::NotSupported)
    }

    fn write_at(&self, _: usize, _: &[u8]) -> vfs::Result<usize> {
        Err(FsError::NotSupported)
    }

    fn poll(&self) -> vfs::Result<PollStatus> {
        Ok(self.readiness().0)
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
            blk_size: PIPE_BUF,
            blocks: 0,
            atime: time,
            mtime: time,
            ctime: time,
            type_: FileType::NamedPipe,
            mode: 0o600,
            nlinks: 1,
            uid: 0,
            gid: 0,
            rdev: 0,
        })
    }
}
