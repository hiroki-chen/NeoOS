//! Anonymous pipes and named FIFOs. A descriptor clone holds the same endpoint
//! alive, so only the last close on each side changes peer readiness.
use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Weak},
    vec,
};
use core::{
    future::poll_fn,
    mem,
    task::{Poll, Waker},
};
use rcore_fs::vfs::{self, FileType, FsError, INode, Metadata, PollStatus, Timespec};

use crate::{
    error::{fserror_to_kerror, Errno, KResult},
    process::poller::{Poller, Pollers},
    sync::mutex::SpinLock as Mutex,
    sys::{poll_mask, PollEvents},
};

pub const DEVICE_ID: usize = 4;
pub const CAPACITY: usize = 65536;
const PIPE_BUF: usize = 4096;

// A request/response pipe normally has a single sleeper on each side.
// Keep that waker inline, and only allocate a map node under contention.
#[derive(Default)]
struct Waiters {
    first: Option<(u64, Waker)>,
    others: BTreeMap<u64, Waker>,
}

impl Waiters {
    fn insert(&mut self, id: u64, waker: Waker) {
        if self.first.as_ref().is_some_and(|(key, _)| *key == id)
            || (self.first.is_none() && self.others.is_empty())
        {
            self.first = Some((id, waker));
        } else {
            self.others.insert(id, waker);
        }
    }

    fn remove(&mut self, id: u64) {
        if self.first.as_ref().is_some_and(|(key, _)| *key == id) {
            self.first = None;
        } else {
            self.others.remove(&id);
        }
    }
}

#[derive(Default)]
struct State {
    data: VecDeque<u8>,
    read_ends: usize,
    write_ends: usize,
    // An opening peer may have closed again by the time we run.
    read_epoch: u64,
    write_epoch: u64,
    writes: u64,
    space_events: u64,
    readers: Waiters,
    writers: Waiters,
    pollers: Pollers,
    next_id: u64,
    owner: Owner,
}

/// Both ends of a pipe share one inode. A FIFO uses that of its file.
#[derive(Clone, Copy, Default)]
pub struct Owner {
    pub uid: usize,
    pub gid: usize,
    pub mode: u16,
}

// Only open descriptions keep a FIFO's contents alive. Renames and
// unlinks do not affect existing endpoints.
type FifoTable = BTreeMap<(usize, usize), Weak<Mutex<State>>>;
static FIFOS: Mutex<FifoTable> = Mutex::new(BTreeMap::new());

pub struct PipeEnd {
    backing: Option<Arc<dyn INode>>,
    reader: bool,
    initial_writers: Option<u64>,
    state: Arc<Mutex<State>>,
    writer: bool,
    inode: usize,
}

impl PipeEnd {
    pub fn pair(inode: usize, owner: Owner) -> (Arc<Self>, Arc<Self>) {
        let state = Arc::new(Mutex::new(State {
            read_ends: 1,
            write_ends: 1,
            owner,
            ..State::default()
        }));
        let end = |writer: bool| {
            Arc::new(Self {
                backing: None,
                reader: !writer,
                initial_writers: None,
                state: state.clone(),
                writer,
                inode,
            })
        };
        (end(false), end(true))
    }

    pub async fn open_fifo(
        node: Arc<dyn INode>,
        reader: bool,
        writer: bool,
        nonblocking: bool,
    ) -> KResult<Arc<Self>> {
        let meta = node.metadata().map_err(fserror_to_kerror)?;
        let state = {
            let mut table = FIFOS.lock();
            table.retain(|_, state| state.strong_count() != 0);
            let slot = table.entry((meta.dev, meta.inode)).or_default();
            slot.upgrade().unwrap_or_else(|| {
                let state = Arc::new(Mutex::new(State::default()));
                *slot = Arc::downgrade(&state);
                state
            })
        };
        let (wait, initial_writers, wake_readers, wake_writers, polled) = {
            let mut s = state.lock();
            if nonblocking && writer && !reader && s.read_ends == 0 {
                return Err(Errno::ENXIO);
            }
            let mut wake_readers = Waiters::default();
            let mut wake_writers = Waiters::default();
            if reader {
                s.read_ends += 1;
                s.read_epoch = s.read_epoch.wrapping_add(1);
                wake_writers = mem::take(&mut s.writers);
            }
            if writer {
                s.write_ends += 1;
                s.write_epoch = s.write_epoch.wrapping_add(1);
                wake_readers = mem::take(&mut s.readers);
            }
            let missing_writer = (s.write_ends == 0).then_some(s.write_epoch);
            let wait = if writer {
                (s.read_ends == 0).then_some(s.read_epoch)
            } else {
                missing_writer
            };
            let polled = s.pollers.take(PollEvents::HUP);
            (wait, missing_writer, wake_readers, wake_writers, polled)
        };
        let end = Arc::new(Self {
            state,
            reader,
            writer,
            inode: meta.inode,
            backing: Some(node),
            initial_writers,
        });
        wake_all(wake_readers);
        wake_all(wake_writers);
        drop(polled);
        if let Some(epoch) = wait.filter(|_| !nonblocking) {
            end.transfer(writer, false, |s| {
                let current = if writer { s.read_epoch } else { s.write_epoch };
                if current == epoch {
                    Err(Errno::EAGAIN)
                } else {
                    Ok(0)
                }
            })
            .await?;
        }
        Ok(end)
    }

    pub fn backing(&self) -> Option<&Arc<dyn INode>> {
        self.backing.as_ref()
    }

    pub fn available(&self) -> usize {
        self.state.lock().data.len()
    }

    pub fn readiness(&self) -> (PollStatus, bool) {
        self.status(&self.state.lock())
    }

    fn status(&self, state: &State) -> (PollStatus, bool) {
        (
            PollStatus {
                read: self.reader && !state.data.is_empty(),
                // A nonblocking atomic write can still get EAGAIN when
                // only a few bytes are free. Reserve a full PIPE_BUF.
                write: self.writer && state.writable(),
                error: self.writer && state.read_ends == 0,
            },
            self.reader && state.write_ends == 0 && self.initial_writers != Some(state.write_epoch),
        )
    }

    pub async fn read(&self, buf: &mut [u8], nonblocking: bool) -> KResult<usize> {
        if !self.reader {
            return Err(Errno::EBADF);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        // User memory may fault. Copy to it only after unlocking the pipe.
        let mut local = [0; 32];
        let mut large;
        let tmp = if buf.len() <= local.len() {
            &mut local[..buf.len()]
        } else {
            large = vec![0; buf.len().min(CAPACITY)];
            large.as_mut_slice()
        };
        let n = self.consume(tmp.len(), nonblocking, Some(tmp)).await?;
        buf[..n].copy_from_slice(&tmp[..n]);
        Ok(n)
    }

    /// Splicing into /dev/null consumes bytes without staging a read buffer.
    pub async fn discard(&self, len: usize, nonblocking: bool) -> KResult<usize> {
        if !self.reader {
            return Err(Errno::EBADF);
        }
        if len == 0 {
            return Ok(0);
        }
        self.consume(len, nonblocking, None).await
    }

    async fn consume(
        &self,
        len: usize,
        nonblocking: bool,
        mut dst: Option<&mut [u8]>,
    ) -> KResult<usize> {
        self.transfer(false, nonblocking, |state| {
            state.consume(len, dst.as_deref_mut())
        })
        .await
    }

    /// Transfer one chunk. Small writes must fit in their entirety.
    pub async fn write(&self, buf: &[u8], nonblocking: bool) -> KResult<usize> {
        if !self.writer {
            return Err(Errno::EBADF);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let mut local = [0; 32];
        let large;
        let bytes = if buf.len() <= local.len() {
            local[..buf.len()].copy_from_slice(buf);
            &local[..buf.len()]
        } else {
            large = buf[..buf.len().min(CAPACITY)].to_vec();
            large.as_slice()
        };
        self.transfer(true, nonblocking, |state| state.write(bytes))
            .await
    }

    /// Complete one ready transfer without allocating or queuing the caller.
    /// The buffer is kernel memory. Wake at most one peer after unlocking
    /// the descriptor table. An unsuccessful attempt has no side effects.
    pub(crate) fn try_ready(&self, write: bool, buf: &mut [u8]) -> Option<(usize, Option<Waker>)> {
        if self.backing.is_some() || self.writer != write || buf.is_empty() || buf.len() > PIPE_BUF
        {
            return None;
        }
        let mut state = self.state.try_lock()?;
        // Only the ordinary path can wake several tasks.
        let events = if write {
            PollEvents::IN
        } else {
            PollEvents::OUT
        };
        if !state.waiters(!write).others.is_empty() || state.pollers.waiting(events) {
            return None;
        }
        let n = if write {
            if state.data.capacity() - state.data.len() < buf.len() {
                return None;
            }
            state.write(buf).ok()?
        } else {
            if state.data.is_empty() {
                return None;
            }
            state.consume(buf.len(), Some(buf)).ok()?
        };
        let peer = state.waiters(!write).first.take().map(|(_, w)| w);
        Some((n, peer))
    }

    async fn transfer(
        &self,
        writer: bool,
        nonblocking: bool,
        mut attempt: impl FnMut(&mut State) -> KResult<usize>,
    ) -> KResult<usize> {
        let mut registration = Registration {
            end: self,
            writer,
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
                    state.waiters(writer).insert(id, cx.waker().clone());
                    if !writer && state.readers.others.is_empty() {
                        drop(state);
                        crate::process::thread::pipe_wait();
                    }
                    Poll::Pending
                }
                Ok(n) if n > 0 => {
                    let wake = mem::take(state.waiters(!writer));
                    let polled = if writer {
                        state.pollers.take(PollEvents::IN)
                    } else if state.writable() {
                        state.pollers.take(PollEvents::OUT)
                    } else {
                        Default::default()
                    };
                    drop(state);
                    wake_all(wake);
                    drop(polled);
                    Poll::Ready(Ok(n))
                }
                result => Poll::Ready(result),
            }
        })
        .await
    }
}

impl State {
    // Pipes publish edge notifications through these sequence counters.
    // The active and blocking paths must update them identically.
    fn consume(&mut self, len: usize, dst: Option<&mut [u8]>) -> KResult<usize> {
        if self.data.is_empty() && self.write_ends != 0 {
            return Err(Errno::EAGAIN);
        }
        let n = self.data.len().min(len);
        if let Some(tmp) = dst {
            let (front, back) = self.data.as_slices();
            let split = n.min(front.len());
            tmp[..split].copy_from_slice(&front[..split]);
            tmp[split..n].copy_from_slice(&back[..n - split]);
        }
        let was_writable = self.writable();
        self.data.drain(..n);
        if !was_writable && self.writable() {
            self.space_events = self.space_events.wrapping_add(1);
        }
        Ok(n)
    }

    fn write(&mut self, bytes: &[u8]) -> KResult<usize> {
        if self.read_ends == 0 {
            return Err(Errno::EPIPE);
        }
        let n = bytes.len().min(CAPACITY - self.data.len());
        if n == 0 || (bytes.len() <= PIPE_BUF && n < bytes.len()) {
            return Err(Errno::EAGAIN);
        }
        self.data.try_reserve(n).map_err(|_| Errno::ENOMEM)?;
        self.data.extend(&bytes[..n]);
        self.writes = self.writes.wrapping_add(1);
        Ok(n)
    }

    fn writable(&self) -> bool {
        CAPACITY - self.data.len() >= PIPE_BUF
    }

    fn waiters(&mut self, writers: bool) -> &mut Waiters {
        if writers {
            &mut self.writers
        } else {
            &mut self.readers
        }
    }
}

impl super::epoll::EdgeSource for PipeEnd {
    fn edge(&self, mask: u16) -> (u16, u64) {
        let state = self.state.lock();
        let (status, hup) = self.status(&state);
        let mut sequence = state.read_epoch.wrapping_add(state.write_epoch);
        if self.reader && mask & PollEvents::IN.bits() != 0 {
            sequence = sequence.wrapping_add(state.writes);
        }
        if self.writer && mask & PollEvents::OUT.bits() != 0 {
            sequence = sequence.wrapping_add(state.space_events);
        }
        (poll_mask(mask, status, hup), sequence)
    }

    fn subscribe(&self, events: u16, poller: &Poller) {
        self.state.lock().pollers.add(poller, events);
    }
}

fn wake_all(waiters: Waiters) {
    if let Some((_, waker)) = waiters.first {
        waker.wake();
    }
    for waker in waiters.others.into_values() {
        waker.wake();
    }
}

/// An interrupted syscall drops its future without polling it again.
struct Registration<'a> {
    end: &'a PipeEnd,
    writer: bool,
    id: Option<u64>,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.end.state.lock().waiters(self.writer).remove(id);
        }
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        let mut state = self.state.lock();
        let mut readers = Waiters::default();
        let mut writers = Waiters::default();
        let mut hung_up = false;
        if self.reader {
            state.read_ends -= 1;
            if state.read_ends == 0 {
                writers = mem::take(&mut state.writers);
                hung_up = true;
            }
        }
        if self.writer {
            state.write_ends -= 1;
            if state.write_ends == 0 {
                readers = mem::take(&mut state.readers);
                hung_up = true;
            }
        }
        let polled = if hung_up {
            state.pollers.take(PollEvents::HUP)
        } else {
            Default::default()
        };
        drop(state);
        wake_all(readers);
        wake_all(writers);
        drop(polled);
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

    fn set_metadata(&self, metadata: &Metadata) -> vfs::Result<()> {
        if let Some(node) = &self.backing {
            return node.set_metadata(metadata);
        }
        self.state.lock().owner = Owner {
            uid: metadata.uid,
            gid: metadata.gid,
            mode: metadata.mode & 0o7777,
        };
        Ok(())
    }

    fn metadata(&self) -> vfs::Result<Metadata> {
        if let Some(node) = &self.backing {
            return node.metadata();
        }
        let time = Timespec { sec: 0, nsec: 0 };
        let Owner { uid, gid, mode } = self.state.lock().owner;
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
            mode,
            nlinks: 1,
            uid,
            gid,
            rdev: 0,
        })
    }
}
