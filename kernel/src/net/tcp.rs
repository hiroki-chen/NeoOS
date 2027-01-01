//! TCP operations make one attempt. The syscall layer waits without owning
//! the process, interface or socket-set lock.
use super::{
    convert_addr, Handle, NetNamespace, Network, Shutdown, Socket as SocketTrait, SocketSets,
    SocketType,
};
use crate::{
    arch::interrupt::timer::tick_microsecond,
    error::{Errno, KResult},
    sync::mutex::SpinLock as Mutex,
    sys::SocketOptions,
};
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
    task::Wake,
    vec,
    vec::Vec,
};
use core::{
    any::Any,
    future::{poll_fn, Future},
    net::{Ipv4Addr, SocketAddr},
    task::{Poll, Waker},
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

fn listener(addr: SocketAddr, net: Network) -> KResult<Socket<'static>> {
    let mut s = socket(LISTEN_RX_BYTES)?;
    if net == Network::Loopback {
        s.set_ack_delay(None);
    }
    s.listen(endpoint(addr)?).map_err(|_| Errno::EINVAL)?;
    s.set_timeout(Some(smoltcp::time::Duration::from_secs(
        HANDSHAKE_TIMEOUT.as_secs(),
    )));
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

// smoltcp has a single receive waker per socket. Fan it out to all
// blocked readers, including other processes sharing this description.
// Weak registrations cannot keep a cancelled syscall or task alive.
struct Readers(Mutex<Vec<Weak<Waker>>>);
impl Wake for Readers {
    fn wake(self: Arc<Self>) {
        let pending = core::mem::take(&mut *self.0.lock());
        for reader in pending.into_iter().filter_map(|r| r.upgrade()) {
            reader.wake_by_ref();
        }
    }
}

#[derive(Default)]
struct Inner {
    ns: NetNamespace,
    readers: Option<Arc<Readers>>,
    phase: Phase,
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
                return Ok(h);
            }
            State::SynSent | State::SynReceived if tick_microsecond() < end => {
                return Err(Errno::EAGAIN)
            }
            State::SynSent | State::SynReceived => Errno::ETIMEDOUT,
            _ => Errno::ECONNREFUSED,
        };
        set.remove(h);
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
                State::Closed => *s = listener(self.local.ok_or(Errno::EINVAL)?, h.net)?,
                _ => {}
            }
        }
        Ok(ready)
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

    pub(super) async fn wait_receive(&self, timed: bool) {
        let mut registration = None;
        let mut timer = core::pin::pin!(crate::process::scheduler::wait_for_interrupt());
        poll_fn(|cx| {
            if registration.is_some() {
                return Poll::Ready(());
            }
            let mut inner = self.inner.lock();
            let Phase::Connected(h) = inner.phase else {
                // accept and the handshake still need scheduler timer ticks.
                return timer.as_mut().poll(cx);
            };
            let mut sets = self.ns.sets().lock();
            let socket = sets.get_mut::<Socket>(h);
            // Check again under the poll lock so FIN cannot arrive between
            // the unsuccessful read and registration.
            if inner.read_closed || socket.can_recv() || !socket.may_recv() {
                return Poll::Ready(());
            }
            let readers = inner
                .readers
                .get_or_insert_with(|| Arc::new(Readers(Mutex::new(Vec::new()))));
            let waiter = Arc::new(cx.waker().clone());
            {
                let mut list = readers.0.lock();
                list.retain(|w| w.strong_count() != 0);
                list.push(Arc::downgrade(&waiter));
            }
            registration = Some(waiter);
            socket.register_recv_waker(&readers.clone().into());
            if timed {
                return timer.as_mut().poll(cx);
            }
            Poll::Pending
        })
        .await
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
        let Phase::Listening(handles) = &mut inner.phase else {
            return Err(Errno::EINVAL);
        };
        let h = handles[idx];
        handles[idx] = set.add(h.net, listener(local, h.net)?);
        let s = set.get::<Socket>(h);
        let (local, peer) = (
            s.local_endpoint().map(address),
            s.remote_endpoint().map(address),
        );
        drop(set);
        let child = Inner {
            ns: self.ns.clone(),
            readers: None,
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
        let mut inner = self.inner.lock();
        let mut set = self.ns.sets().lock();
        let mut status = PollStatus {
            read: false,
            write: false,
            error: false,
        };
        if matches!(inner.phase, Phase::Listening(_)) {
            status.read = inner.ready(&mut set)?.is_some();
        } else {
            match inner.connected(&mut set) {
                Ok(h) => {
                    let s = set.get::<Socket>(h);
                    status.read = inner.read_closed || s.can_recv() || !s.may_recv();
                    status.write = !inner.write_closed && s.can_send();
                }
                Err(Errno::EAGAIN) => {}
                Err(_) => {
                    status.error = inner.error.is_some();
                    status.read = true;
                    status.write = true;
                }
            }
        }
        Ok(status)
    }

    fn read_shutdown(&self) -> bool {
        let inner = self.inner.lock();
        let Phase::Connected(h) = inner.phase else {
            return false;
        };
        inner.read_closed
            || matches!(
                self.ns.sets().lock().get::<Socket>(h).state(),
                State::CloseWait
                    | State::Closing
                    | State::LastAck
                    | State::TimeWait
                    | State::Closed
            )
    }

    fn hangup(&self) -> bool {
        let inner = self.inner.lock();
        match inner.phase {
            Phase::Connected(h) => {
                let set = self.ns.sets().lock();
                let s = set.get::<Socket>(h);
                !s.may_send() && !s.may_recv()
            }
            Phase::Failed(_) | Phase::New => true,
            _ => false,
        }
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
                handles.push(set.add(net, listener(local, net)?));
            }
        }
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
            if let Some(readers) = inner.readers.take() {
                readers.wake();
            }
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
