//! Linux epoll interest lists. Keep only weak references: a watch must not
//! prevent the last close of a pipe, socket or another epoll instance.
use super::{devfs::tty::Pty, eventfd::EventFd, file::FileObject, pipe::PipeEnd};
use crate::{
    error::{Errno, KResult},
    process::{
        poller::{Poller, Pollers},
        thread::Thread,
        Process,
    },
    sync::mutex::SpinLockNoInterrupt as Mutex,
    sys::{EpollEvent, EpollFlags as Flags, EpollOp, PollEvents},
};
use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    sync::atomic::{AtomicBool, AtomicU16, Ordering},
};

pub type Description = Weak<dyn Send + Sync>;
type Key = (u64, usize);
type Set = Arc<Mutex<Interests>>;
static LINKS: Mutex<()> = Mutex::new(());
// Reverse index for drains between waits. An I/O completion only needs to
// visit the edge-triggered watches of the affected open description.
type EdgeIndex = BTreeMap<usize, Vec<Weak<AtomicU16>>>;
static EDGES: Mutex<EdgeIndex> = Mutex::new(BTreeMap::new());
static HAS_EDGES: AtomicBool = AtomicBool::new(false);

fn description(file: &FileObject) -> Description {
    match file {
        FileObject::File(f) => Arc::downgrade(&f.file_option) as Description,
        FileObject::Socket(s) => s.description(),
        FileObject::Epoll(e) => Arc::downgrade(&e.set) as Description,
    }
}

fn identity(target: &Description) -> usize {
    target.as_ptr() as *const () as usize
}

/// Sample readiness and the sequence of peer notifications together. A
/// drain and refill can both finish before after_io observes the queue.
pub trait EdgeSource: Send + Sync {
    fn edge(&self, mask: u16) -> (u16, u64);
    /// Wake the poller on any change to the results of `edge`.
    fn subscribe(&self, events: u16, poller: &Poller);
}

// After fork the last descriptor may belong to a different process.
fn edge_source(file: &FileObject) -> Option<Weak<dyn EdgeSource>> {
    match file {
        FileObject::File(f) => {
            // The console and PTY slaves share the input line discipline.
            // A PTY master reads the opposite queue.
            if let Some((tty, false)) = f.terminal() {
                return Some(Arc::downgrade(tty) as Weak<dyn EdgeSource>);
            }
            let inode: Arc<dyn Any + Send + Sync> = f.inode.clone();
            let inode = match inode.downcast::<EventFd>() {
                Ok(counter) => return Some(Arc::downgrade(&counter) as Weak<dyn EdgeSource>),
                Err(inode) => inode,
            };
            let inode = match inode.downcast::<Pty>() {
                Ok(master) => return Some(Arc::downgrade(&master) as Weak<dyn EdgeSource>),
                Err(inode) => inode,
            };
            Some(Arc::downgrade(&inode.downcast::<PipeEnd>().ok()?) as Weak<dyn EdgeSource>)
        }
        FileObject::Socket(s) => s.edge_source(),
        FileObject::Epoll(_) => None,
    }
}

enum Trigger {
    Level,
    Edge(Arc<AtomicU16>),
    // Each watch consumes notifications independently. None is a new watch.
    Notified {
        source: Weak<dyn EdgeSource>,
        last: Option<(u16, u64)>,
    },
}

struct Watch {
    target: Description,
    nested: Option<Weak<Mutex<Interests>>>,
    event: EpollEvent,
    disabled: bool,
    trigger: Trigger,
}

impl Drop for Watch {
    fn drop(&mut self) {
        let Trigger::Edge(last) = &self.trigger else {
            return;
        };
        let id = identity(&self.target);
        let mut index = EDGES.lock();
        if let Some(entries) = index.get_mut(&id) {
            entries.retain(|entry| entry.as_ptr() != Arc::as_ptr(last));
            if entries.is_empty() {
                index.remove(&id);
            }
        }
        HAS_EDGES.store(!index.is_empty(), Ordering::Release);
    }
}

#[derive(Default)]
struct Interests {
    watches: BTreeMap<Key, Watch>,
    next: Key,
    // Calls waiting for this set. They must also watch new descriptors.
    pollers: Pollers,
}

#[derive(Clone)]
pub struct EpollInstance {
    set: Set,
    pub(crate) epoll_cloexec: bool,
}

// Only additions can introduce cycles. Serialize their check and insertion,
// never acquire a parent while holding a child during the search.
fn check_link(parent: &Set, child: &Set, depth: usize) -> KResult<()> {
    if Arc::ptr_eq(parent, child) || depth > 4 {
        return Err(Errno::ELOOP);
    }
    let children: Vec<_> = child
        .lock()
        .watches
        .values()
        .filter_map(|w| w.nested.as_ref()?.upgrade())
        .collect();
    for c in children {
        check_link(parent, &c, depth + 1)?;
    }
    Ok(())
}

impl EpollInstance {
    pub fn new(epoll_cloexec: bool) -> Self {
        Self {
            set: Arc::new(Mutex::new(Interests::default())),
            epoll_cloexec,
        }
    }

    pub fn epoll_ctl(
        &self,
        fd: u64,
        file: &FileObject,
        op: EpollOp,
        event: EpollEvent,
    ) -> KResult<usize> {
        use EpollOp::*;
        let flags = event.events;
        if flags.contains(Flags::EPOLLEXCLUSIVE)
            && (op != EpollCtlAdd
                || matches!(file, FileObject::Epoll(_))
                || !(flags
                    & !(Flags::EPOLLEXCLUSIVE
                        | Flags::EPOLLIN
                        | Flags::EPOLLOUT
                        | Flags::EPOLLWAKEUP
                        | Flags::EPOLLET
                        | Flags::EPOLLERR
                        | Flags::EPOLLHUP))
                    .is_empty())
        {
            return Err(Errno::EINVAL);
        }
        let _guard = if op == EpollCtlAdd && matches!(file, FileObject::Epoll(_)) {
            Some(LINKS.lock())
        } else {
            None
        };
        let nested = match file {
            FileObject::Epoll(e) => {
                if Arc::ptr_eq(&self.set, &e.set) {
                    return Err(Errno::EINVAL);
                }
                if op == EpollCtlAdd {
                    check_link(&self.set, &e.set, 1)?;
                }
                Some(Arc::downgrade(&e.set))
            }
            FileObject::File(f) if !f.ty.is_stream() && f.terminal().is_none() => {
                return Err(Errno::EPERM)
            }
            _ => None,
        };
        let target = description(file);
        let key = (fd, identity(&target));
        let mut set = self.set.lock();
        match op {
            EpollCtlAdd => {
                if set.watches.contains_key(&key) {
                    return Err(Errno::EEXIST);
                }
            }
            EpollCtlDel => {
                set.watches.remove(&key).ok_or(Errno::ENOENT)?;
                return Ok(0);
            }
            EpollCtlMod => {
                let old = set.watches.get(&key).ok_or(Errno::ENOENT)?.event.events;
                if old.contains(Flags::EPOLLEXCLUSIVE) {
                    return Err(Errno::EINVAL);
                }
            }
        }
        let trigger = if !flags.contains(Flags::EPOLLET) {
            Trigger::Level
        } else if let Some(source) = edge_source(file) {
            Trigger::Notified { source, last: None }
        } else {
            let last = Arc::new(AtomicU16::new(0));
            let mut index = EDGES.lock();
            index.entry(key.1).or_default().push(Arc::downgrade(&last));
            HAS_EDGES.store(true, Ordering::Release);
            Trigger::Edge(last)
        };
        set.watches.insert(
            key,
            Watch {
                target,
                nested,
                event,
                disabled: false,
                trigger,
            },
        );
        let waiting = set.pollers.take(PollEvents::IN);
        drop(set);
        drop(waiting);
        Ok(0)
    }

    pub fn prune(&self) {
        self.set
            .lock()
            .watches
            .retain(|_, w| w.target.strong_count() != 0);
    }

    pub fn collect(&self, p: &Process, max: usize) -> Vec<EpollEvent> {
        let mut out = Vec::new();
        scan(&self.set, p, &mut out, max, 0);
        out
    }

    pub fn readable(&self, p: &Process) -> bool {
        scan(&self.set, p, &mut Vec::new(), 0, 0)
    }

    /// Register with every watched object, then `collect` or `readable`.
    pub(crate) fn subscribe(&self, p: &Process, poller: &Poller) {
        subscribe(&self.set, p, poller, 0);
    }
}

// After fork or dup the description may be open under another number.
fn watched<'a>(files: &'a BTreeMap<u64, FileObject>, key: &Key) -> Option<&'a FileObject> {
    let matches = |file: &&FileObject| identity(&description(file)) == key.1;
    files
        .get(&key.0)
        .filter(matches)
        .or_else(|| files.values().find(matches))
}

fn subscribe(set: &Set, p: &Process, poller: &Poller, depth: usize) {
    if depth > 4 {
        return;
    }
    let mut set = set.lock();
    set.pollers.add(poller, PollEvents::IN.bits());
    for (key, w) in &set.watches {
        if w.disabled || w.target.strong_count() == 0 {
            continue;
        }
        let flags = w.event.events;
        let mask = flags.bits() as u16;
        if let Trigger::Notified { source, .. } = &w.trigger {
            if let Some(source) = source.upgrade() {
                source.subscribe(mask, poller);
            }
            continue;
        }
        if matches!(w.trigger, Trigger::Edge(_)) {
            // after_io can rearm this watch without an event from the object.
            poller.tick();
        }
        if let Some(child) = &w.nested {
            if let Some(child) = child.upgrade() {
                subscribe(&child, p, poller, depth + 1);
            }
            continue;
        }
        match watched(&p.files.read(), key) {
            Some(file) => crate::syscall::subscribe(p, file, mask, poller),
            // A received or duplicated descriptor can make it visible.
            None => poller.tick(),
        }
    }
}

// max == 0 probes readability for nested epoll and poll/select without
// consuming an edge or disabling a one-shot watch.
fn scan(set: &Set, p: &Process, out: &mut Vec<EpollEvent>, max: usize, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    let mut set = set.lock();
    let start = set.next;
    let mut next = start;
    for range in [(start, (u64::MAX, usize::MAX)), ((0, 0), start)] {
        for (&key, w) in set.watches.range_mut(range.0..range.1) {
            if w.disabled || w.target.strong_count() == 0 {
                continue;
            }
            let flags = w.event.events;
            let mask = flags.bits() as u16;
            let ready = if let Trigger::Notified { source, last } = &mut w.trigger {
                let Some(source) = source.upgrade() else {
                    continue;
                };
                let (ready, sequence) = source.edge(mask);
                // A hangup or error can arrive without a data notification.
                if ready == 0
                    || last.is_some_and(|(bits, seq)| seq == sequence && ready & !bits == 0)
                {
                    continue;
                }
                if max != 0 {
                    *last = Some((ready, sequence));
                }
                ready
            } else if let Some(ref child) = w.nested {
                if child
                    .upgrade()
                    .is_some_and(|c| scan(&c, p, out, 0, depth + 1))
                {
                    mask & PollEvents::IN.bits()
                } else {
                    0
                }
            } else {
                let files = p.files.read();
                let Some(file) = watched(&files, &key) else {
                    continue;
                };
                crate::syscall::readiness(p, file, mask)
            };
            let bits = match &w.trigger {
                Trigger::Edge(last) => ready & !last.fetch_and(ready, Ordering::Relaxed),
                _ => ready,
            };
            if bits == 0 {
                continue;
            }
            if max == 0 {
                return true;
            }
            out.push(EpollEvent {
                events: Flags::from_bits_truncate(ready as u32),
                data: w.event.data,
            });
            w.disabled = flags.contains(Flags::EPOLLONESHOT);
            if let Trigger::Edge(last) = &w.trigger {
                last.store(ready, Ordering::Relaxed);
            }
            next = (key.0, key.1 + 1);
            if out.len() == max {
                set.next = next;
                return true;
            }
        }
    }
    set.next = next;
    max != 0 && !out.is_empty()
}

// A drain followed immediately by a refill must produce a new edge, even
// if userspace never waited while the descriptor was empty.
pub fn after_io(thread: &Thread, fd: u64) {
    if !HAS_EDGES.load(Ordering::Acquire) {
        return;
    }
    let p = thread.parent.lock();
    let files = thread.files.read();
    let Some(file) = files.get(&fd) else {
        return;
    };
    if matches!(file, FileObject::Epoll(_)) {
        return;
    }
    let id = identity(&description(file));
    let index = EDGES.lock();
    if let Some(watches) = index.get(&id) {
        let ready = crate::syscall::readiness(&p, file, u16::MAX);
        for watch in watches.iter().filter_map(Weak::upgrade) {
            watch.fetch_and(ready, Ordering::Relaxed);
        }
    }
}
