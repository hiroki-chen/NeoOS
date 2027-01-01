//! TCP operations make one attempt. The syscall layer waits without owning
//! the process, interface or socket-set lock.
use super::{
    convert_addr, Direction, Handle, NetNamespace, Network, Shutdown, Socket as SocketTrait,
    SocketSets, SocketType,
};
use crate::{
    arch::interrupt::timer::tick_microsecond,
    error::{Errno, KResult},
    fs::epoll::EdgeSource,
    process::poller::Poller,
    sync::mutex::SpinLock as Mutex,
    sys::{poll_mask, PollEvents, SocketOptions},
};
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::{
    any::Any,
    net::{Ipv4Addr, SocketAddr},
    task::Waker,
    time::Duration,
};

use rcore_fs::vfs::PollStatus;
use smoltcp::{
    socket::tcp::{Socket, SocketBuffer, State},
    wire::{IpEndpoint, IpListenEndpoint},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BACKLOG: usize = 64;
// A 4 KiB receive window admits only two full segments before the peer
// has to wait for a window update. Keep room for a burst between polls.
const LISTEN_RX_BYTES: usize = 64 * 1024;
// An active downloader can receive another full, unscaled TCP window
// while userspace drains the previous one. This also avoids sending a
// separate window update for each small read on connections with slirp.
const CONNECT_RX_BYTES: usize = 128 * 1024;
const TCP_TX_BYTES: usize = 32 * 1024;

pub(super) fn reap(ns: &NetNamespace) {
    let mut set = ns.sets().lock();
    let now = tick_microsecond();
    ns.closing().lock().retain(|&(h, end)| {
        if now >= end || set.get::<Socket>(h).state() == State::Closed {
            set.remove(h);
            false
        } else {
            true
        }
    });
}

fn socket(rx_bytes: usize) -> KResult<Socket<'static>> {
    // Each pending listener also owns a pair of buffers. Report allocation
    // failure to the caller if a large backlog exhausts available memory.
    fn buffer(size: usize) -> KResult<SocketBuffer<'static>> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(|_| Errno::ENOMEM)?;
        bytes.resize(size, 0);
        Ok(SocketBuffer::new(bytes))
    }
    Ok(Socket::new(buffer(rx_bytes)?, buffer(TCP_TX_BYTES)?))
}

fn endpoint(addr: SocketAddr) -> KResult<IpListenEndpoint> {
    let SocketAddr::V4(v4) = addr else {
        return Err(Errno::EINVAL);
    };
    Ok(IpListenEndpoint {
        addr: (!v4.ip().is_unspecified()).then(|| convert_addr(&v4)),
        port: v4.port(),
    })
}

fn address(ep: IpEndpoint) -> SocketAddr {
    let ip = ep.addr.as_bytes();
    SocketAddr::from(([ip[0], ip[1], ip[2], ip[3]], ep.port))
}

// Calls that already wait on other listeners of the backlog do not
// register with a new one. Install the waker right away.
fn listener(addr: SocketAddr, net: Network, waker: &Waker) -> KResult<Socket<'static>> {
    let mut s = socket(LISTEN_RX_BYTES)?;
    if net == Network::Loopback {
        s.set_ack_delay(None);
    }
    s.listen(endpoint(addr)?).map_err(|_| Errno::EINVAL)?;
    s.set_timeout(Some(smoltcp::time::Duration::from_secs(
        HANDSHAKE_TIMEOUT.as_secs(),
    )));
    s.register_recv_waker(waker);
    Ok(s)
}

#[derive(Default)]
enum Phase {
    #[default]
    New,
    Listening(Vec<Handle>),
    Connecting(Handle, Duration),
    Connected(Handle),
    Failed(Errno),
}

#[derive(Default)]
struct Inner {
    ns: NetNamespace,
    recv: Direction,
    send: Direction,
    phase: Phase,
    // Completed connection attempts, including failed ones.
    connects: u64,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    owns_port: bool,
    nonblocking: bool,
    read_closed: bool,
    write_closed: bool,
    error: Option<Errno>,
    rx_timeout: Option<Duration>,
    tx_timeout: Option<Duration>,
    options: BTreeMap<SocketOptions, Vec<u8>>,
}

impl Inner {
    fn bind(&mut self, mut addr: SocketAddr) -> KResult<()> {
        if self.local.is_some() || !addr.is_ipv4() {
            return Err(Errno::EINVAL);
        }
        if self.ns.isolated() && !addr.ip().is_unspecified() && !addr.ip().is_loopback() {
            return Err(Errno::EADDRNOTAVAIL);
        }
        let mut ports = self.ns.ports().lock();
        if addr.port() == 0 {
            // Rotate through the ephemeral range to avoid immediately reusing
            // a recently closed connection's four-tuple.
            use core::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let first = NEXT.fetch_add(1, Ordering::Relaxed) & 0x3fff;
            let port = (0..16384)
                .map(|i| 49152 + ((first + i) & 0x3fff) as u16)
                .find(|p| !ports.contains(p))
                .ok_or(Errno::EADDRNOTAVAIL)?;
            addr.set_port(port);
        }
        if !ports.insert(addr.port()) {
            return Err(Errno::EADDRINUSE);
        }
        self.local = Some(addr);
        self.owns_port = true;
        Ok(())
    }

    fn local(&mut self) -> KResult<SocketAddr> {
        if self.local.is_none() {
            self.bind((Ipv4Addr::UNSPECIFIED, 0).into())?;
        }
        self.local.ok_or(Errno::EADDRNOTAVAIL)
    }

    fn connected(&mut self, set: &mut SocketSets) -> KResult<Handle> {
        let (h, end) = match self.phase {
            Phase::Connected(h) => return Ok(h),
            Phase::Connecting(h, end) => (h, end),
            Phase::Failed(err) => return Err(err),
            _ => return Err(Errno::ENOTCONN),
        };
        let s = set.get_mut::<Socket>(h);
        let err = match s.state() {
            State::Established | State::CloseWait => {
                self.local = s.local_endpoint().map(address);
                self.peer = s.remote_endpoint().map(address);
                self.phase = Phase::Connected(h);
                self.connects += 1;
                return Ok(h);
            }
            State::SynSent | State::SynReceived if tick_microsecond() < end => {
                return Err(Errno::EAGAIN)
            }
            State::SynSent | State::SynReceived => Errno::ETIMEDOUT,
            _ => Errno::ECONNREFUSED,
        };
        set.remove(h);
        self.connects += 1;
        self.phase = Phase::Failed(err);
        self.error = Some(err);
        Err(err)
    }

    fn ready(&self, set: &mut SocketSets) -> KResult<Option<usize>> {
        let Phase::Listening(handles) = &self.phase else {
            return Err(Errno::EINVAL);
        };
        let mut ready = None;
        for (idx, &h) in handles.iter().enumerate() {
            let s = set.get_mut::<Socket>(h);
            match s.state() {
                State::Established | State::CloseWait => {
                    s.set_timeout(None);
                    ready.get_or_insert(idx);
                }
                State::Closed => {
                    let local = self.local.ok_or(Errno::EINVAL)?;
                    *s = listener(local, h.net, &self.recv.waker)?;
                }
                _ => {}
            }
        }
        Ok(ready)
    }

    fn subscribe(&mut self, set: &mut SocketSets, events: u16, poller: &Poller) {
        // This may replace closed listeners. Register with the new ones.
        if matches!(self.phase, Phase::Listening(_)) && self.ready(set).is_err() {
            return poller.tick();
        }
        let handles = match &self.phase {
            Phase::Listening(handles) => handles.as_slice(),
            Phase::Connecting(h, end) => {
                poller.wake_at(*end);
                core::slice::from_ref(h)
            }
            Phase::Connected(h) => core::slice::from_ref(h),
            // Both are always ready.
            Phase::New | Phase::Failed(_) => return poller.tick(),
        };
        // State changes, including a reset, wake both directions.
        let recv = self.recv.subscribe(poller);
        let send = (events & PollEvents::OUT.bits() != 0).then(|| self.send.subscribe(poller));
        for &h in handles {
            let s = set.get_mut::<Socket>(h);
            s.register_recv_waker(recv);
            if let Some(send) = send {
                s.register_send_waker(send);
            }
        }
    }

    fn status(&mut self, set: &mut SocketSets) -> KResult<PollStatus> {
        let mut status = PollStatus::default();
        if matches!(self.phase, Phase::Listening(_)) {
            status.read = self.ready(set)?.is_some();
            return Ok(status);
        }
        match self.connected(set) {
            Ok(h) => {
                let s = set.get::<Socket>(h);
                status.read = self.read_closed || s.can_recv() || !s.may_recv();
                status.write = !self.write_closed && s.can_send();
            }
            Err(Errno::EAGAIN) => {}
            Err(_) => {
                status.error = self.error.is_some();
                status.read = true;
                status.write = true;
            }
        }
        Ok(status)
    }

    fn read_shutdown(&self, set: &SocketSets) -> bool {
        let Phase::Connected(h) = self.phase else {
            return false;
        };
        self.read_closed
            || matches!(
                set.get::<Socket>(h).state(),
                State::CloseWait
                    | State::Closing
                    | State::LastAck
                    | State::TimeWait
                    | State::Closed
            )
    }

    fn hangup(&self, set: &SocketSets) -> bool {
        match self.phase {
            Phase::Connected(h) => {
                let s = set.get::<Socket>(h);
                !s.may_send() && !s.may_recv()
            }
            Phase::Failed(_) | Phase::New => true,
            _ => false,
        }
    }
}

impl EdgeSource for Mutex<Inner> {
    fn edge(&self, mask: u16) -> (u16, u64) {
        let mut inner = self.lock();
        let ns = inner.ns.clone();
        let mut set = ns.sets().lock();
        // This may replace closed listeners, or finish a connection.
        let status = inner.status(&mut set);
        let handles = match &inner.phase {
            Phase::Listening(handles) => handles.as_slice(),
            Phase::Connecting(h, _) | Phase::Connected(h) => core::slice::from_ref(h),
            Phase::New | Phase::Failed(_) => &[],
        };
        for &h in handles {
            set.get_mut::<Socket>(h)
                .register_recv_waker(&inner.recv.waker);
        }
        let mut ready = match status {
            Ok(status) => poll_mask(mask, status, inner.hangup(&set)),
            Err(_) => PollEvents::ERR.bits(),
        };
        if mask & PollEvents::RDHUP.bits() != 0 && inner.read_shutdown(&set) {
            ready |= PollEvents::RDHUP.bits();
        }
        let mut sequence = inner.connects;
        if mask & PollEvents::IN.bits() != 0 {
            sequence += inner.recv.events();
        }
        if mask & PollEvents::OUT.bits() != 0 {
            let writable = ready & PollEvents::OUT.bits() != 0;
            sequence += inner.send.freed(writable);
        }
        (ready, sequence)
    }

    fn subscribe(&self, events: u16, poller: &Poller) {
        let mut inner = self.lock();
        let ns = inner.ns.clone();
        let mut set = ns.sets().lock();
        inner.subscribe(&mut set, events, poller);
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if !self.owns_port && matches!(self.phase, Phase::New | Phase::Failed(_)) {
            return;
        }
        let mut set = self.ns.sets().lock();
        match &self.phase {
            Phase::Listening(handles) => {
                for &h in handles {
                    set.remove(h);
                }
            }
            Phase::Connecting(h, _) => {
                set.remove(*h);
            }
            Phase::Connected(h) => {
                let s = set.get_mut::<Socket>(*h);
                s.close();
                super::request_poll();
                if s.state() == State::Closed {
                    set.remove(*h);
                } else {
                    self.ns
                        .closing()
                        .lock()
                        .push((*h, tick_microsecond() + Duration::from_secs(60)));
                }
            }
            _ => {}
        }
        drop(set);
        if self.owns_port {
            if let Some(addr) = self.local {
                self.ns.ports().lock().remove(&addr.port());
            }
        }
    }
}

#[derive(Clone)]
pub struct TcpStream {
    ns: NetNamespace,
    inner: Arc<Mutex<Inner>>,
    fd: Option<u64>,
    cloexec: bool,
}

impl TcpStream {
    pub fn new(ns: NetNamespace) -> Self {
        let mut inner = Inner::default();
        inner.ns = ns.clone();
        Self {
            ns: ns.clone(),
            inner: Arc::new(Mutex::new(inner)),
            fd: None,
            cloexec: false,
        }
    }

    pub fn finish_connect(&self) -> KResult<()> {
        self.inner
            .lock()
            .connected(&mut self.ns.sets().lock())
            .map(|_| ())
    }

    pub fn accept(&self) -> KResult<Box<dyn SocketTrait>> {
        let mut inner = self.inner.lock();
        let mut set = self.ns.sets().lock();
        let idx = inner.ready(&mut set)?.ok_or(Errno::EAGAIN)?;
        let local = inner.local.ok_or(Errno::EINVAL)?;
        let inner = &mut *inner;
        let Phase::Listening(handles) = &mut inner.phase else {
            return Err(Errno::EINVAL);
        };
        let h = handles[idx];
        handles[idx] = set.add(h.net, listener(local, h.net, &inner.recv.waker)?);
        let s = set.get::<Socket>(h);
        let (local, peer) = (
            s.local_endpoint().map(address),
            s.remote_endpoint().map(address),
        );
        drop(set);
        let child = Inner {
            ns: self.ns.clone(),
            recv: Direction::default(),
            send: Direction::default(),
            phase: Phase::Connected(h),
            local,
            peer,
            rx_timeout: inner.rx_timeout,
            tx_timeout: inner.tx_timeout,
            options: inner.options.clone(),
            ..Inner::default()
        };
        Ok(Box::new(Self {
            ns: self.ns.clone(),
            inner: Arc::new(Mutex::new(child)),
            fd: None,
            cloexec: false,
        }))
    }
}

impl SocketTrait for TcpStream {
    fn poll(&self) -> KResult<PollStatus> {
        self.inner.lock().status(&mut self.ns.sets().lock())
    }

    fn subscribe(&self, events: u16, poller: &Poller) {
        self.inner.subscribe(events, poller);
    }

    fn read_shutdown(&self) -> bool {
        self.inner.lock().read_shutdown(&self.ns.sets().lock())
    }

    fn hangup(&self) -> bool {
        self.inner.lock().hangup(&self.ns.sets().lock())
    }

    fn read(&self, buf: &mut [u8]) -> KResult<(usize, Option<SocketAddr>)> {
        let mut inner = self.inner.lock();
        if buf.is_empty() || inner.read_closed {
            return Ok((0, inner.peer));
        }
        let mut set = self.ns.sets().lock();
        let h = inner.connected(&mut set)?;
        let s = set.get_mut::<Socket>(h);
        if !s.can_recv() {
            return if s.may_recv() {
                Err(Errno::EAGAIN)
            } else {
                Ok((0, inner.peer))
            };
        }
        let n = s.recv_slice(buf).map_err(|_| Errno::ECONNRESET)?;
        if n != 0 {
            super::request_poll();
        }
        Ok((n, inner.peer))
    }

    fn write(&self, buf: &[u8], _: Option<SocketAddr>) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut polled = false;
        loop {
            let mut inner = self.inner.lock();
            let mut set = self.ns.sets().lock();
            let h = inner.connected(&mut set)?;
            let s = set.get_mut::<Socket>(h);
            if inner.write_closed || !s.may_send() {
                return Err(Errno::EPIPE);
            }
            if s.can_send() {
                let n = s.send_slice(buf).map_err(|_| Errno::EPIPE)?;
                if !s.can_send() {
                    s.register_send_waker(inner.send.fill());
                }
                if n != 0 {
                    super::request_poll();
                }
                return Ok(n);
            }
            // Loopback can deliver queued bytes and their ACKs locally.
            // Avoid a scheduler round trip for each 32 KiB TX ring while the
            // peer still has receive space. Retry once, never spin on a full
            // receive window. Polling acquires the interface before the set.
            if polled || h.net != Network::Loopback {
                s.register_send_waker(inner.send.fill());
                return Err(Errno::EAGAIN);
            }
            drop(set);
            drop(inner);
            self.ns.driver(h.net)?.poll();
            polled = true;
        }
    }

    fn bind(&mut self, addr: SocketAddr) -> KResult<()> {
        self.inner.lock().bind(addr)
    }

    fn listen(&mut self, backlog: usize) -> KResult<()> {
        let mut inner = self.inner.lock();
        let local = inner.local()?;
        if matches!(inner.phase, Phase::New) {
            inner.phase = Phase::Listening(Vec::new());
        }
        let inner = &mut *inner;
        let Phase::Listening(handles) = &mut inner.phase else {
            return Err(Errno::EINVAL);
        };
        let mut set = self.ns.sets().lock();
        for net in Network::ALL
            .into_iter()
            .filter(|net| net.matches(local) && (!self.ns.isolated() || *net == Network::Loopback))
        {
            let count = handles.iter().filter(|h| h.net == net).count();
            for _ in count..backlog.clamp(1, MAX_BACKLOG) {
                handles.push(set.add(net, listener(local, net, &inner.recv.waker)?));
            }
        }
        // Calls already waiting have to register with the new listeners.
        inner.recv.waker.wake_by_ref();
        Ok(())
    }

    fn connect(&mut self, addr: SocketAddr) -> KResult<()> {
        let mut inner = self.inner.lock();
        match inner.phase {
            Phase::Connecting(..) => {
                return match inner.connected(&mut self.ns.sets().lock()) {
                    Err(Errno::EAGAIN) => Err(Errno::EALREADY),
                    result => result.map(|_| ()),
                }
            }
            Phase::New | Phase::Failed(_) => {}
            _ => return Err(Errno::EISCONN),
        }
        // A wildcard is a bind address. Linux treats it as the local host
        // when used as the destination of an IPv4 connection.
        let mut addr = addr;
        if addr.ip().is_unspecified() {
            addr.set_ip(Ipv4Addr::LOCALHOST.into());
        }
        let SocketAddr::V4(remote) = addr else {
            return Err(Errno::EINVAL);
        };
        let net = Network::route(addr.ip());
        let driver = self.ns.driver(net)?;
        let local = inner.local()?;
        if !net.matches(local) {
            return Err(Errno::EADDRNOTAVAIL);
        }
        let local = endpoint(local)?;
        let mut stream = socket(CONNECT_RX_BYTES)?;
        if net == Network::Loopback {
            stream.set_ack_delay(None);
        }
        let h = self.ns.sets().lock().add(net, stream);
        let dst = IpEndpoint::new(convert_addr(&remote), remote.port());
        if let Err(e) = driver.connect(dst, local, h.id) {
            self.ns.sets().lock().remove(h);
            return Err(e);
        }
        let timeout = inner
            .tx_timeout
            .unwrap_or(HANDSHAKE_TIMEOUT)
            .min(HANDSHAKE_TIMEOUT);
        inner.phase = Phase::Connecting(h, tick_microsecond() + timeout);
        super::request_poll();
        inner.error = None;
        Err(Errno::EINPROGRESS)
    }

    fn shutdown(&mut self, how: Shutdown) -> KResult<()> {
        let mut inner = self.inner.lock();
        let mut set = self.ns.sets().lock();
        let h = inner.connected(&mut set)?;
        if how != Shutdown::Write {
            inner.read_closed = true;
            inner.recv.waker.wake_by_ref();
        }
        if how != Shutdown::Read {
            inner.write_closed = true;
            set.get_mut::<Socket>(h).close();
            super::request_poll();
        }
        Ok(())
    }

    fn setsockopt(&mut self, key: SocketOptions, value: Vec<u8>) -> KResult<()> {
        let mut inner = self.inner.lock();
        if matches!(key, SocketOptions::SoRcvTimeo | SocketOptions::SoSndTimeo) {
            let t = super::socket_timeout(&value)?;
            if key == SocketOptions::SoRcvTimeo {
                inner.rx_timeout = t;
            } else {
                inner.tx_timeout = t;
            }
        }
        inner.options.insert(key, value);
        Ok(())
    }

    fn getsockopt(&self, key: SocketOptions) -> KResult<Vec<u8>> {
        let mut inner = self.inner.lock();
        if key == SocketOptions::SoError {
            let _ = inner.connected(&mut self.ns.sets().lock());
            return Ok(inner
                .error
                .take()
                .map_or(0, |e| e as i32)
                .to_ne_bytes()
                .to_vec());
        }
        let len = if matches!(key, SocketOptions::SoRcvTimeo | SocketOptions::SoSndTimeo) {
            16
        } else {
            4
        };
        Ok(inner
            .options
            .get(&key)
            .cloned()
            .unwrap_or_else(|| vec![0; len]))
    }

    fn cloexec(&self) -> bool {
        self.cloexec
    }
    fn set_cloexec(&mut self, enabled: bool) {
        self.cloexec = enabled;
    }
    fn set_fd(&mut self, fd: u64) {
        self.fd = Some(fd);
    }
    fn as_raw_fd(&self) -> KResult<u64> {
        self.fd.ok_or(Errno::EBADF)
    }
    fn addr(&self) -> Option<SocketAddr> {
        self.inner.lock().local
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.lock().peer
    }
    fn timeout(&self) -> Option<Duration> {
        self.inner.lock().rx_timeout
    }
    fn write_timeout(&self) -> Option<Duration> {
        self.inner.lock().tx_timeout
    }
    fn set_timeout(&mut self, timeout: Duration) {
        self.inner.lock().rx_timeout = Some(timeout);
    }
    fn nonblocking(&self) -> bool {
        self.inner.lock().nonblocking
    }
    fn set_nonblocking(&mut self, enabled: bool) -> KResult<()> {
        self.inner.lock().nonblocking = enabled;
        Ok(())
    }
    fn description(&self) -> crate::fs::epoll::Description {
        alloc::sync::Arc::downgrade(&self.inner) as crate::fs::epoll::Description
    }
    fn edge_source(&self) -> Option<Weak<dyn EdgeSource>> {
        Some(Arc::downgrade(&self.inner) as Weak<dyn EdgeSource>)
    }
    fn as_any_ref(&self) -> &dyn Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    fn kind(&self) -> u32 {
        crate::sys::SocketType::SockStream as u32
    }
    fn ty(&self) -> SocketType {
        SocketType::Tcp
    }
    fn queued(&self, output: bool) -> KResult<usize> {
        let inner = self.inner.lock();
        let h = match inner.phase {
            Phase::Listening(_) => return Err(Errno::EINVAL),
            Phase::Connected(h) | Phase::Connecting(h, _) => h,
            _ => return Ok(0),
        };
        let set = self.ns.sets().lock();
        let s = set.get::<Socket>(h);
        Ok(if output {
            s.send_queue()
        } else if inner.read_closed {
            0
        } else {
            s.recv_queue()
        })
    }
    fn clone_as_box(&self) -> Box<dyn SocketTrait> {
        Box::new(self.clone())
    }
}
