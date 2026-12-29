//! Epoll instance related structs.

use crate::{
    error::{Errno, KResult},
    sync::mutex::SpinLockNoInterrupt as Mutex,
    sys::{EpollEvent, EpollOp},
};
use alloc::{collections::BTreeMap, sync::Arc};

/// An epoll instance is an object created by a process to manage its set of file descriptors for event notification.
/// The process can register multiple file descriptors with the epoll instance using the epoll_ctl system call, and
/// specify which events it is interested in monitoring (such as read, write, or error events).
#[derive(Clone)]
pub struct EpollInstance {
    pub(crate) events: Arc<Mutex<BTreeMap<u64, EpollEvent>>>,
    /// Close this descriptor on exec.
    pub(crate) epoll_cloexec: bool,
}

impl EpollInstance {
    pub fn new(epoll_cloexec: bool) -> Self {
        Self {
            events: Arc::new(Mutex::new(BTreeMap::new())),
            epoll_cloexec,
        }
    }

    pub fn epoll_ctl(&mut self, fd: u64, op: EpollOp, event: EpollEvent) -> KResult<usize> {
        let mut events = self.events.lock();
        match op {
            EpollOp::EpollCtlAdd => {
                if events.contains_key(&fd) {
                    return Err(Errno::EEXIST);
                }
                events.insert(fd, event);
            }
            EpollOp::EpollCtlDel => {
                events.remove(&fd).ok_or(Errno::ENOENT)?;
            }
            EpollOp::EpollCtlMod => match events.get_mut(&fd) {
                Some(epoll_event) => {
                    *epoll_event = event;
                }
                None => return Err(Errno::ENOENT),
            },
        }

        Ok(0)
    }
}
