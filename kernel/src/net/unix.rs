//! Local sockets. Pathnames resolve through the VFS, abstract addresses are
//! length-delimited byte strings. Only live bound endpoints own names.
use super::{Mutex, Shutdown, Socket, SocketType};
use crate::{
    error::{Errno, KResult},
    fs::{epoll::EdgeSource, file::FileObject},
    process::poller::{Poller, Pollers},
    sys::{poll_mask, PollEvents, SocketOptions, AF_UNIX},
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{any::Any, net::SocketAddr, time::Duration};
use rcore_fs::vfs::{INode, PollStatus};

pub const CAPACITY: usize = 65536;
const MAX_RECORDS: usize = 1024;
const DGRAM: u32 = 2;
const STREAM: u32 = 1;
const MAX_BACKLOG: usize = 128;

#[derive(Clone, Ord, PartialOrd, Eq, PartialEq)]
pub enum Key {
    Abstract(u64, u32, Vec<u8>),
    Path(usize, usize),
}

static NAMES: Mutex<BTreeMap<Key, Weak<Endpoint>>> = Mutex::new(BTreeMap::new());
// Only connect needs to lock the state of two endpoints simultaneously.
static CONNECT: Mutex<()> = Mutex::new(());

type Address = Arc<[u8]>;

pub type Rights = Arc<[FileObject]>;
// Positions are stream bytes or record numbers (including empty datagrams).
// A control message marks a boundary for recvmsg.
struct Control {
    start: u64,
    end: u64,
    files: Rights,
}

#[derive(Default)]
struct Inbox {
    cursor: u64,
    writes: u64,
    controls: VecDeque<Control>,
    queued_fds: usize,
    data: VecDeque<u8>,
    records: VecDeque<(usize, Option<Address>)>,
    closed: bool,
    eof: bool,
    only_from: Option<usize>,
    // The owner waits here for input and connections, senders for space,
    // and blocked clients for a place in the backlog. HUP also announces
    // a new peer, whose inbox the owner then has to watch.
    pollers: Pollers,
}

impl Inbox {
    fn readable(&self) -> bool {
        self.closed || self.eof || !self.data.is_empty() || !self.records.is_empty()
    }
}

// Peers retain only the receive queue, never the other endpoint. This keeps
// close observable even with two mutually connected or self-connected sockets.
#[derive(Clone)]
struct Peer {
    inbox: Arc<Mutex<Inbox>>,
    address: Address,
    inode: usize,
}

#[derive(Default)]
struct State {
    listener_cred: Option<[u32; 3]>,
    peer_cred: Option<[u32; 3]>,
    address: Option<Address>,
    key: Option<Key>,
    node: Option<Arc<dyn INode>>,
    backlog: Option<usize>,
    connections: u64,
    pending: VecDeque<UnixSocket>,
    peer: Option<Peer>,
    reuse_addr: bool,
    write_closed: bool,
    nonblocking: bool,
    rx_timeout: Option<Duration>,
    tx_timeout: Option<Duration>,
}

struct Endpoint {
    state: Mutex<State>,
    inbox: Arc<Mutex<Inbox>>,
    kind: u32,
    inode: usize,
}

impl Endpoint {
    fn shutdown(&self, how: Shutdown) {
        let mut state = self.state.lock();
        let woken = {
            let mut inbox = self.inbox.lock();
            if how != Shutdown::Write {
                inbox.closed = true;
                inbox.data.clear();
                inbox.records.clear();
                inbox.controls.clear();
                inbox.queued_fds = 0;
            }
            inbox.pollers.take(PollEvents::HUP)
        };
        if how != Shutdown::Read {
            state.write_closed = true;
        }
        let peer = state.peer.as_ref().map(|peer| {
            let mut inbox = peer.inbox.lock();
            if how != Shutdown::Read && self.kind != DGRAM {
                inbox.eof = true;
            }
            inbox.pollers.take(PollEvents::HUP)
        });
        drop(state);
        drop((woken, peer));
    }

    fn peer(&self, state: &State) -> Peer {
        Peer {
            inbox: self.inbox.clone(),
            address: state
                .address
                .clone()
                .unwrap_or_else(|| Address::from((AF_UNIX as u16).to_ne_bytes())),
            inode: self.inode,
        }
    }

    fn status(&self, mask: u16) -> (PollStatus, u64) {
        let state = self.state.lock();
        if state.backlog.is_some() {
            let status = PollStatus {
                read: !state.pending.is_empty(),
                write: false,
                error: false,
            };
            return (status, state.connections);
        }
        // Never hold both inbox locks. A datagram can target our own inbox.
        let mut sequence = 0u64;
        let read = {
            let inbox = self.inbox.lock();
            if mask & PollEvents::IN.bits() != 0 {
                sequence = inbox
                    .writes
                    .wrapping_add(u64::from(inbox.eof || inbox.closed));
            }
            inbox.readable()
        };
        let write = state.write_closed
            || state.peer.as_ref().is_none_or(|p| {
                let peer = p.inbox.lock();
                if mask & PollEvents::OUT.bits() != 0 {
                    sequence = sequence.wrapping_add(peer.cursor);
                }
                peer.closed || (peer.data.len() < CAPACITY && peer.records.len() < MAX_RECORDS)
            });
        (
            PollStatus {
                read,
                write,
                error: false,
            },
            sequence,
        )
    }

    fn read_shutdown(&self) -> bool {
        let inbox = self.inbox.lock();
        inbox.closed || inbox.eof
    }

    fn hangup(&self) -> bool {
        let state = self.state.lock();
        self.read_shutdown()
            && (state.write_closed || state.peer.as_ref().is_some_and(|p| p.inbox.lock().closed))
    }
}

impl EdgeSource for Endpoint {
    fn edge(&self, mask: u16) -> (u16, u64) {
        let (status, sequence) = self.status(mask);
        let mut ready = poll_mask(mask, status, self.hangup());
        if mask & PollEvents::RDHUP.bits() != 0 && self.read_shutdown() {
            ready |= PollEvents::RDHUP.bits();
        }
        (ready, sequence)
    }

    fn subscribe(&self, events: u16, poller: &Poller) {
        let state = self.state.lock();
        let output = PollEvents::OUT.bits();
        self.inbox.lock().pollers.add(poller, events & !output);
        if let Some(peer) = &state.peer {
            peer.inbox.lock().pollers.add(poller, events & output);
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.shutdown(Shutdown::Both);
        if let Some(key) = self.state.lock().key.take() {
            let mut names = NAMES.lock();
            if names
                .get(&key)
                .is_some_and(|weak| core::ptr::eq(weak.as_ptr(), self))
            {
                names.remove(&key);
            }
        }
    }
}

// Never keep a full listener or datagram queue open across a blocked
// connect/sendto. On retry, a closed peer must fail even if the name was reused.
pub struct Target(Weak<Endpoint>);

impl Target {
    fn upgrade(&self) -> KResult<Arc<Endpoint>> {
        self.0.upgrade().ok_or(Errno::ECONNREFUSED)
    }

    /// Wait for space in the queue or backlog of the target.
    pub(crate) fn subscribe(&self, poller: &Poller) {
        if let Some(end) = self.0.upgrade() {
            let mut inbox = end.inbox.lock();
            inbox.pollers.add(poller, PollEvents::OUT.bits());
        }
    }
}

#[derive(Clone)]
pub struct UnixSocket {
    pub(crate) net_id: u64,
    end: Arc<Endpoint>,
    fd: u64,
    cloexec: bool,
}

// Capture Linux ucred at connect/listen/socketpair time. The caller at
// getsockopt time may have forked or changed identity since then.
fn credentials() -> KResult<[u32; 3]> {
    let thread = crate::process::thread::current()?;
    let p = thread.parent.lock();
    Ok([
        p.process_id as u32,
        p.creds.uid.effective,
        p.creds.gid.effective,
    ])
}

impl UnixSocket {
    pub fn peer_credentials(&self) -> [u32; 3] {
        self.end
            .state
            .lock()
            .peer_cred
            .unwrap_or([0, u32::MAX, u32::MAX])
    }

    fn with_inode(kind: u32, inode: usize, net_id: u64) -> Self {
        Self {
            net_id,
            end: Arc::new(Endpoint {
                state: Mutex::new(State::default()),
                inbox: Arc::new(Mutex::new(Inbox::default())),
                kind,
                inode,
            }),
            fd: 0,
            cloexec: false,
        }
    }
    pub fn new(kind: u32, net_id: u64) -> Self {
        let inode = crate::fs::INODE_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Self::with_inode(kind, inode as usize, net_id)
    }
    pub fn pair(kind: u32, nonblocking: bool, cloexec: bool, inode: usize) -> KResult<[Self; 2]> {
        let cred = credentials()?;
        let net_id = crate::process::thread::current()?
            .parent
            .lock()
            .creds
            .net_ns
            .id();
        let mut ends = [
            Self::with_inode(kind, inode, net_id),
            Self::with_inode(kind, inode + 1, net_id),
        ];
        for i in 0..2 {
            ends[i].cloexec = cloexec;
            let peer = ends[1 - i].as_peer();
            let mut state = ends[i].end.state.lock();
            state.nonblocking = nonblocking;
            state.peer_cred = Some(cred);
            state.peer = Some(peer);
        }
        Ok(ends)
    }
    fn as_peer(&self) -> Peer {
        self.end.peer(&self.end.state.lock())
    }
    pub fn inode(&self) -> usize {
        self.end.inode
    }
    pub fn available(&self) -> usize {
        let inbox = self.end.inbox.lock();
        inbox.records.front().map_or(inbox.data.len(), |r| r.0)
    }
    pub fn name(&self, peer: bool) -> KResult<Address> {
        if peer {
            return self
                .end
                .state
                .lock()
                .peer
                .as_ref()
                .map(|p| p.address.clone())
                .ok_or(Errno::ENOTCONN);
        }
        Ok(self.as_peer().address)
    }
    pub fn bind_name(
        &self,
        addr: Vec<u8>,
        create: impl FnOnce() -> KResult<(Key, Option<Arc<dyn INode>>)>,
    ) -> KResult<()> {
        let mut state = self.end.state.lock();
        if state.address.is_some() {
            return Err(Errno::EINVAL);
        }
        let (key, node) = create()?;
        let mut names = NAMES.lock();
        if names
            .get(&key)
            .is_some_and(|entry| entry.strong_count() != 0)
        {
            return Err(Errno::EADDRINUSE);
        }
        state.address = Some(addr.into());
        state.node = node;
        state.key = Some(key.clone());
        names.insert(key, Arc::downgrade(&self.end));
        Ok(())
    }
    pub fn lookup(&self, key: &Key) -> KResult<Target> {
        let weak = NAMES.lock().get(key).cloned().ok_or(Errno::ECONNREFUSED)?;
        let target = Target(weak);
        if target.upgrade()?.kind != self.kind() {
            return Err(Errno::EPROTOTYPE);
        }
        Ok(target)
    }

    pub fn connect_to(&self, target: &Target) -> KResult<()> {
        let other = target.upgrade()?;
        let cred = credentials()?;
        let _guard = CONNECT.lock();
        if self.kind() == DGRAM {
            let peer = other.peer(&other.state.lock());
            let mut state = self.end.state.lock();
            let woken = {
                let mut inbox = self.end.inbox.lock();
                inbox.only_from = Some(peer.inode);
                inbox.pollers.take(PollEvents::HUP)
            };
            state.peer = Some(peer);
            drop(state);
            drop(woken);
            return Ok(());
        }
        if Arc::ptr_eq(&self.end, &other) {
            return Err(Errno::EINVAL);
        }
        let mut client = self.end.state.lock();
        if client.peer.is_some() {
            return Err(Errno::EISCONN);
        }
        if client.backlog.is_some() {
            return Err(Errno::EINVAL);
        }
        let mut server = other.state.lock();
        if server.pending.len() >= server.backlog.ok_or(Errno::ECONNREFUSED)? {
            return Err(Errno::EAGAIN);
        }
        let child = Self::new(self.kind(), self.net_id);
        {
            let mut state = child.end.state.lock();
            state.peer_cred = Some(cred);
            client.peer_cred = server.listener_cred;
            state.address = server.address.clone();
            state.reuse_addr = server.reuse_addr;
            state.rx_timeout = server.rx_timeout;
            state.tx_timeout = server.tx_timeout;
            state.peer = Some(self.end.peer(&client));
            client.peer = Some(child.end.peer(&state));
        }
        server.pending.push_back(child);
        server.connections = server.connections.wrapping_add(1);
        let connected = self.end.inbox.lock().pollers.take(PollEvents::HUP);
        let accepting = other.inbox.lock().pollers.take(PollEvents::IN);
        drop((client, server));
        drop((connected, accepting));
        Ok(())
    }
    pub fn accept(&self) -> KResult<Box<dyn Socket>> {
        let mut state = self.end.state.lock();
        state.backlog.ok_or(Errno::EINVAL)?;
        let child = state.pending.pop_front().ok_or(Errno::EAGAIN)?;
        let woken = self.end.inbox.lock().pollers.take(PollEvents::OUT);
        drop(state);
        drop(woken);
        Ok(Box::new(child))
    }

    pub fn receive(&self, buf: &mut [u8], flags: u64) -> KResult<(usize, Option<Address>)> {
        self.receive_msg(buf, flags).map(|(n, a, _)| (n, a))
    }

    pub fn receive_msg(
        &self,
        buf: &mut [u8],
        flags: u64,
    ) -> KResult<(usize, Option<Address>, Option<Rights>)> {
        let state = self.end.state.lock();
        if self.kind() != DGRAM && state.peer.is_none() {
            return Err(Errno::ENOTCONN);
        }
        let mut inbox = self.end.inbox.lock();
        if inbox.closed || (buf.is_empty() && self.kind() == STREAM) {
            return Ok((0, None, None));
        }
        if inbox.records.is_empty() && inbox.data.is_empty() {
            return if inbox.eof {
                Ok((0, None, None))
            } else {
                Err(Errno::EAGAIN)
            };
        }
        let (len, addr) = inbox
            .records
            .front()
            .cloned()
            .unwrap_or((inbox.data.len(), None));
        let mut n = len.min(buf.len());
        if self.kind() == STREAM {
            if let Some(c) = inbox.controls.front() {
                n = n.min((c.end - inbox.cursor) as usize);
            }
        }
        let end = inbox.cursor + if self.kind() == STREAM { n as u64 } else { 1 };
        let rights = inbox
            .controls
            .front()
            .filter(|c| c.start < end)
            .map(|c| c.files.clone());
        let (a, b) = inbox.data.as_slices();
        let first = n.min(a.len());
        buf[..first].copy_from_slice(&a[..first]);
        buf[first..n].copy_from_slice(&b[..n - first]);
        let mut woken = Default::default();
        if flags & 2 == 0 {
            let drain = if self.kind() == STREAM { n } else { len };
            inbox.data.drain(..drain);
            inbox.records.pop_front();
            inbox.cursor = end;
            if let Some(files) = &rights {
                inbox.controls.pop_front();
                inbox.queued_fds -= files.len();
            }
            woken = inbox.pollers.take(PollEvents::OUT);
        }
        drop((inbox, state));
        drop(woken);
        let size = if flags & 0x20 != 0 && self.kind() != STREAM {
            len
        } else {
            n
        };
        Ok((size, addr, rights))
    }
    pub fn send_to(&self, buf: &[u8], dst: Option<&Target>) -> KResult<usize> {
        self.send_msg(buf, dst, None)
    }
    pub fn send_msg(
        &self,
        buf: &[u8],
        dst: Option<&Target>,
        rights: Option<&Rights>,
    ) -> KResult<usize> {
        if dst.is_some() && self.kind() != DGRAM {
            return Err(Errno::EISCONN);
        }
        let dst = dst.map(Target::upgrade).transpose()?;
        let state = self.end.state.lock();
        if state.write_closed {
            return Err(Errno::EPIPE);
        }
        let target = match &dst {
            Some(other) => &other.inbox,
            None => {
                &state
                    .peer
                    .as_ref()
                    .ok_or(if self.kind() == DGRAM {
                        Errno::EDESTADDRREQ
                    } else {
                        Errno::ENOTCONN
                    })?
                    .inbox
            }
        };
        let mut peer = target.lock();
        if peer.closed {
            return Err(if self.kind() == DGRAM {
                Errno::ECONNREFUSED
            } else {
                Errno::EPIPE
            });
        }
        if peer.only_from.is_some_and(|inode| inode != self.inode()) {
            return Err(Errno::EPERM);
        }
        let space = CAPACITY - peer.data.len();
        let n = buf.len().min(space);
        let record = self.kind() != STREAM;
        if record && buf.len() > CAPACITY {
            return Err(Errno::EMSGSIZE);
        }
        if (record && (n < buf.len() || peer.records.len() >= MAX_RECORDS))
            || (n == 0 && !buf.is_empty())
        {
            return Err(Errno::EAGAIN);
        }
        peer.data.try_reserve(n).map_err(|_| Errno::ENOMEM)?;
        if record {
            peer.records.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        }
        if let Some(files) = rights.filter(|_| record || n != 0) {
            if peer.queued_fds + files.len() > MAX_RECORDS {
                return Err(Errno::EAGAIN);
            }
            peer.controls.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
            let start = peer.cursor
                + (if record {
                    peer.records.len()
                } else {
                    peer.data.len()
                }) as u64;
            let end = start + if record { 1 } else { n as u64 };
            peer.controls.push_back(Control {
                start,
                end,
                files: files.clone(),
            });
            peer.queued_fds += files.len();
        }
        if record {
            peer.records.push_back((n, state.address.clone()));
        }
        peer.data.extend(&buf[..n]);
        if n != 0 || record {
            peer.writes = peer.writes.wrapping_add(1);
        }
        let woken = peer.pollers.take(PollEvents::IN);
        drop(peer);
        drop(state);
        drop(woken);
        Ok(n)
    }
}

impl Socket for UnixSocket {
    fn kind(&self) -> u32 {
        self.end.kind
    }
    fn queued(&self, output: bool) -> KResult<usize> {
        if output {
            let state = self.end.state.lock();
            return Ok(state.peer.as_ref().map_or(0, |p| p.inbox.lock().data.len()));
        }
        Ok(self.available())
    }
    fn clone_as_box(&self) -> Box<dyn Socket> {
        Box::new(self.clone())
    }
    fn cloexec(&self) -> bool {
        self.cloexec
    }
    fn set_cloexec(&mut self, enabled: bool) {
        self.cloexec = enabled
    }
    fn set_fd(&mut self, fd: u64) {
        self.fd = fd
    }
    fn as_raw_fd(&self) -> KResult<u64> {
        Ok(self.fd)
    }
    fn nonblocking(&self) -> bool {
        self.end.state.lock().nonblocking
    }
    fn set_nonblocking(&mut self, value: bool) -> KResult<()> {
        self.end.state.lock().nonblocking = value;
        Ok(())
    }
    fn read_shutdown(&self) -> bool {
        self.end.read_shutdown()
    }
    fn hangup(&self) -> bool {
        self.end.hangup()
    }
    fn poll(&self) -> KResult<PollStatus> {
        Ok(self.end.status(0).0)
    }
    fn subscribe(&self, events: u16, poller: &Poller) {
        self.end.subscribe(events, poller);
    }
    fn read(&self, buf: &mut [u8]) -> KResult<(usize, Option<SocketAddr>)> {
        self.receive(buf, 0).map(|(n, _)| (n, None))
    }
    fn write(&self, buf: &[u8], dst: Option<SocketAddr>) -> KResult<usize> {
        if dst.is_some() {
            return Err(Errno::EISCONN);
        }
        self.send_to(buf, None)
    }
    fn shutdown(&mut self, how: Shutdown) -> KResult<()> {
        if self.end.state.lock().peer.is_none() {
            return Err(Errno::ENOTCONN);
        }
        self.end.shutdown(how);
        Ok(())
    }
    fn bind(&mut self, _: SocketAddr) -> KResult<()> {
        Err(Errno::EINVAL)
    }
    fn listen(&mut self, backlog: usize) -> KResult<()> {
        if self.kind() == DGRAM {
            return Err(Errno::EOPNOTSUPP);
        }
        let cred = credentials()?;
        let mut state = self.end.state.lock();
        if state.address.is_none() || state.peer.is_some() {
            return Err(Errno::EINVAL);
        }
        state.listener_cred = Some(cred);
        state.backlog = Some(backlog.clamp(1, MAX_BACKLOG));
        Ok(())
    }
    fn connect(&mut self, _: SocketAddr) -> KResult<()> {
        Err(Errno::EINVAL)
    }
    fn setsockopt(&mut self, key: SocketOptions, value: Vec<u8>) -> KResult<()> {
        let mut state = self.end.state.lock();
        match key {
            // SO_REUSEADDR does not override an existing Unix pathname.
            SocketOptions::SoReuseAddr => {
                state.reuse_addr =
                    i32::from_ne_bytes(value.get(..4).ok_or(Errno::EINVAL)?.try_into().unwrap())
                        != 0
            }
            SocketOptions::SoRcvTimeo => state.rx_timeout = super::socket_timeout(&value)?,
            SocketOptions::SoSndTimeo => state.tx_timeout = super::socket_timeout(&value)?,
            _ => return Err(Errno::ENOPROTOOPT),
        }
        Ok(())
    }
    fn getsockopt(&self, key: SocketOptions) -> KResult<Vec<u8>> {
        let t = match key {
            SocketOptions::SoReuseAddr => {
                return Ok(i32::from(self.end.state.lock().reuse_addr)
                    .to_ne_bytes()
                    .to_vec())
            }
            SocketOptions::SoError => return Ok(0u32.to_ne_bytes().to_vec()),
            SocketOptions::SoRcvTimeo => self.timeout(),
            SocketOptions::SoSndTimeo => self.write_timeout(),
            _ => return Err(Errno::ENOPROTOOPT),
        }
        .unwrap_or_default();
        let mut bytes = t.as_secs().to_ne_bytes().to_vec();
        bytes.extend_from_slice(&(t.subsec_micros() as u64).to_ne_bytes());
        Ok(bytes)
    }
    fn timeout(&self) -> Option<Duration> {
        self.end.state.lock().rx_timeout
    }
    fn write_timeout(&self) -> Option<Duration> {
        self.end.state.lock().tx_timeout
    }
    fn set_timeout(&mut self, timeout: Duration) {
        self.end.state.lock().rx_timeout = Some(timeout);
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn addr(&self) -> Option<SocketAddr> {
        None
    }
    fn description(&self) -> crate::fs::epoll::Description {
        alloc::sync::Arc::downgrade(&self.end) as crate::fs::epoll::Description
    }
    fn edge_source(&self) -> Option<Weak<dyn EdgeSource>> {
        Some(Arc::downgrade(&self.end) as Weak<dyn EdgeSource>)
    }
    fn as_any_ref(&self) -> &dyn Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    fn ty(&self) -> SocketType {
        SocketType::Unix
    }
}
