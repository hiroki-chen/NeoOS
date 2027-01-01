//! Datagram state belongs to the open socket, not to a particular fd. In
//! particular sendto() and recvfrom() operate on temporary descriptor clones.
use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::{
    any::Any,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use rcore_fs::vfs::PollStatus;
use smoltcp::{
    socket::{
        udp::{PacketBuffer, PacketMetadata, SendError, Socket},
        Socket as AnySocket,
    },
    wire::{IpEndpoint, IpListenEndpoint},
};

use crate::{
    error::{Errno, KResult},
    fs::epoll::EdgeSource,
    process::poller::Poller,
    sync::mutex::SpinLock as Mutex,
    sys::{poll_mask, PollEvents, SocketOptions},
};

use super::{
    convert_addr, Direction, NetNamespace, Network, Shutdown, Socket as SocketTrait, SocketSets,
    SocketType, SocketWrapper, RECVBUF_LEN, SENDBUF_LEN,
};

const UDP_META_LEN: usize = 32;

struct Inner {
    ns: NetNamespace,
    sockets: [SocketWrapper; 2],
    recv: Direction,
    send: Direction,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    nonblocking: bool,
    rx_timeout: Option<Duration>,
    tx_timeout: Option<Duration>,
}

impl Inner {
    fn bind(&mut self, addr: SocketAddr) -> KResult<()> {
        let SocketAddr::V4(mut local) = addr else {
            return Err(Errno::EAFNOSUPPORT);
        };
        if self.local.is_some() {
            return Err(Errno::EINVAL);
        }
        if self.ns.isolated() && !local.ip().is_unspecified() && !local.ip().is_loopback() {
            return Err(Errno::EADDRNOTAVAIL);
        }
        let ip = (!local.ip().is_unspecified()).then(|| convert_addr(&local));
        let mut set = self.ns.sets().lock();
        // Reserve the port and install the smoltcp filter under the same
        // lock. Closing the final descriptor removes the filter and port.
        let taken = |port| {
            set.0.iter().flat_map(|stack| stack.iter()).any(|(_, s)| {
                let AnySocket::Udp(udp) = s else { return false };
                let ep = udp.endpoint();
                ep.port == port && (ip.is_none() || ep.addr.is_none() || ip == ep.addr)
            })
        };
        if local.port() == 0 {
            let start = crate::random::next_u64() as u16;
            let port = (0..16384)
                .map(|n| 49152 + (start.wrapping_add(n) & 0x3fff))
                .find(|&p| !taken(p))
                .ok_or(Errno::EADDRNOTAVAIL)?;
            local.set_port(port);
        } else if taken(local.port()) {
            return Err(Errno::EADDRINUSE);
        }
        for socket in &self.sockets {
            if !socket.0.net.matches(SocketAddr::V4(local)) {
                continue;
            }
            set.get_mut::<Socket>(socket.0)
                .bind(IpListenEndpoint {
                    addr: ip,
                    port: local.port(),
                })
                .map_err(|_| Errno::EINVAL)?;
        }
        self.local = Some(SocketAddr::V4(local));
        Ok(())
    }

    fn autobind(&mut self, net: Network) -> KResult<()> {
        self.ns.driver(net)?;
        if self.local.is_some_and(|addr| !net.matches(addr)) {
            return Err(Errno::EADDRNOTAVAIL);
        }
        if self.local.is_none() {
            self.bind((Ipv4Addr::UNSPECIFIED, 0).into())?;
        }
        Ok(())
    }

    /// smoltcp filters by local port only. A connected UDP socket must
    /// discard other peers before reporting readiness or returning data.
    fn readable(&self, socket: &mut Socket) -> bool {
        while let Ok((_, from)) = socket.peek() {
            if self.peer.is_none_or(|peer| peer == address(*from)) {
                return true;
            }
            let _ = socket.recv();
        }
        false
    }

    fn status(&self, set: &mut SocketSets) -> PollStatus {
        let mut status = PollStatus::default();
        for socket in &self.sockets {
            if self
                .peer
                .or(self.local)
                .is_some_and(|addr| !socket.0.net.matches(addr))
            {
                continue;
            }
            let s = set.get_mut::<Socket>(socket.0);
            status.read |= self.readable(s);
            status.write |= s.can_send();
        }
        status
    }
}

impl EdgeSource for Mutex<Inner> {
    fn edge(&self, mask: u16) -> (u16, u64) {
        let mut inner = self.lock();
        let ns = inner.ns.clone();
        let mut set = ns.sets().lock();
        for socket in &inner.sockets {
            set.get_mut::<Socket>(socket.0)
                .register_recv_waker(&inner.recv.waker);
        }
        let status = inner.status(&mut set);
        let mut sequence = 0;
        if mask & PollEvents::IN.bits() != 0 {
            sequence = inner.recv.events();
        }
        if mask & PollEvents::OUT.bits() != 0 {
            sequence += inner.send.freed(status.write);
        }
        (poll_mask(mask, status, false), sequence)
    }

    fn subscribe(&self, events: u16, poller: &Poller) {
        let inner = self.lock();
        let recv = inner.recv.subscribe(poller);
        let send = (events & PollEvents::OUT.bits() != 0).then(|| inner.send.subscribe(poller));
        let mut set = inner.ns.sets().lock();
        for socket in &inner.sockets {
            let s = set.get_mut::<Socket>(socket.0);
            s.register_recv_waker(recv);
            if let Some(send) = send {
                s.register_send_waker(send);
            }
        }
    }
}

fn address(ep: IpEndpoint) -> SocketAddr {
    let ip = ep.addr.as_bytes();
    ([ip[0], ip[1], ip[2], ip[3]], ep.port).into()
}

#[derive(Clone)]
pub struct UdpStream {
    inner: Arc<Mutex<Inner>>,
    fd: Option<u64>,
    cloexec: bool,
}

impl UdpStream {
    pub fn new(ns: NetNamespace) -> Self {
        let sockets = Network::ALL.map(|net| {
            let socket = Socket::new(
                PacketBuffer::new(
                    vec![PacketMetadata::EMPTY; UDP_META_LEN],
                    vec![0u8; RECVBUF_LEN],
                ),
                PacketBuffer::new(
                    vec![PacketMetadata::EMPTY; UDP_META_LEN],
                    vec![0u8; SENDBUF_LEN],
                ),
            );
            SocketWrapper(ns.sets().lock().add(net, socket), ns.clone())
        });
        Self {
            inner: Arc::new(Mutex::new(Inner {
                ns,
                sockets,
                recv: Direction::default(),
                send: Direction::default(),
                local: None,
                peer: None,
                nonblocking: false,
                rx_timeout: None,
                tx_timeout: None,
            })),
            fd: None,
            cloexec: false,
        }
    }
}

impl SocketTrait for UdpStream {
    fn poll(&self) -> KResult<PollStatus> {
        let inner = self.inner.lock();
        let mut set = inner.ns.sets().lock();
        Ok(inner.status(&mut set))
    }

    fn subscribe(&self, events: u16, poller: &Poller) {
        self.inner.subscribe(events, poller);
    }

    fn read(&self, buf: &mut [u8]) -> KResult<(usize, Option<SocketAddr>)> {
        let inner = self.inner.lock();
        let mut set = inner.ns.sets().lock();
        for handle in &inner.sockets {
            let socket = set.get_mut::<Socket>(handle.0);
            if inner.readable(socket) {
                let (n, from) = socket.recv_slice(buf).map_err(|_| Errno::EAGAIN)?;
                return Ok((n, Some(address(from))));
            }
        }
        Err(Errno::EAGAIN)
    }

    fn write(&self, buf: &[u8], dst: Option<SocketAddr>) -> KResult<usize> {
        let mut inner = self.inner.lock();
        let SocketAddr::V4(to) = dst.or(inner.peer).ok_or(Errno::EDESTADDRREQ)? else {
            return Err(Errno::EAFNOSUPPORT);
        };
        // The NIC path does not implement IPv4 fragmentation.
        if buf.len() > super::IP_MTU - super::IPV4_HDR_LEN - 8 {
            return Err(Errno::EMSGSIZE);
        }
        let net = Network::route((*to.ip()).into());
        inner.autobind(net)?;
        let inner = &mut *inner;
        let mut set = inner.ns.sets().lock();
        let socket = set.get_mut::<Socket>(inner.sockets[net as usize].0);
        socket
            .send_slice(buf, IpEndpoint::new(convert_addr(&to), to.port()))
            .map_err(|err| match err {
                SendError::Unaddressable => Errno::EADDRNOTAVAIL,
                SendError::BufferFull => {
                    socket.register_send_waker(inner.send.fill());
                    Errno::EAGAIN
                }
            })?;
        super::request_poll();
        Ok(buf.len())
    }

    fn bind(&mut self, addr: SocketAddr) -> KResult<()> {
        self.inner.lock().bind(addr)
    }

    fn listen(&mut self, _backlog: usize) -> KResult<()> {
        Err(Errno::EOPNOTSUPP)
    }

    fn connect(&mut self, addr: SocketAddr) -> KResult<()> {
        if !addr.is_ipv4() {
            return Err(Errno::EAFNOSUPPORT);
        }
        let mut inner = self.inner.lock();
        inner.autobind(Network::route(addr.ip()))?;
        inner.peer = Some(addr);
        Ok(())
    }

    fn setsockopt(&mut self, key: SocketOptions, value: Vec<u8>) -> KResult<()> {
        let mut inner = self.inner.lock();
        match key {
            SocketOptions::SoRcvTimeo => inner.rx_timeout = super::socket_timeout(&value)?,
            SocketOptions::SoSndTimeo => inner.tx_timeout = super::socket_timeout(&value)?,
            _ => return Err(Errno::ENOPROTOOPT),
        }
        Ok(())
    }

    fn getsockopt(&self, key: SocketOptions) -> KResult<Vec<u8>> {
        let t = match key {
            SocketOptions::SoError => return Ok(vec![0; 4]),
            SocketOptions::SoRcvTimeo => self.timeout(),
            SocketOptions::SoSndTimeo => self.write_timeout(),
            _ => return Err(Errno::ENOPROTOOPT),
        }
        .unwrap_or_default();
        Ok([
            t.as_secs().to_ne_bytes(),
            (t.subsec_micros() as u64).to_ne_bytes(),
        ]
        .concat())
    }

    fn timeout(&self) -> Option<Duration> {
        self.inner.lock().rx_timeout
    }

    fn write_timeout(&self) -> Option<Duration> {
        self.inner.lock().tx_timeout
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.lock().peer
    }

    fn addr(&self) -> Option<SocketAddr> {
        let inner = self.inner.lock();
        let mut local = inner.local?;
        if local.ip().is_unspecified() {
            if let Some(peer) = inner.peer {
                let nic = inner.ns.driver(Network::route(peer.ip())).ok()?;
                local.set_ip(nic.ipv4_addr()?.0.into());
            }
        }
        Some(local)
    }

    fn set_timeout(&mut self, timeout: Duration) {
        self.inner.lock().rx_timeout = Some(timeout);
    }

    fn shutdown(&mut self, _how: Shutdown) -> KResult<()> {
        Err(Errno::EOPNOTSUPP)
    }

    fn as_raw_fd(&self) -> KResult<u64> {
        self.fd.ok_or(Errno::EBADF)
    }

    fn set_nonblocking(&mut self, enabled: bool) -> KResult<()> {
        self.inner.lock().nonblocking = enabled;
        Ok(())
    }

    fn nonblocking(&self) -> bool {
        self.inner.lock().nonblocking
    }

    fn cloexec(&self) -> bool {
        self.cloexec
    }

    fn set_cloexec(&mut self, enabled: bool) {
        self.cloexec = enabled;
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
        crate::sys::SocketType::SockDgram as u32
    }
    fn ty(&self) -> SocketType {
        SocketType::Udp
    }

    fn set_fd(&mut self, fd: u64) {
        self.fd = Some(fd);
    }

    fn queued(&self, output: bool) -> KResult<usize> {
        if output {
            return Err(Errno::ENOTTY);
        }
        let inner = self.inner.lock();
        let mut set = inner.ns.sets().lock();
        for handle in &inner.sockets {
            let socket = set.get_mut::<Socket>(handle.0);
            if inner.readable(socket) {
                return Ok(socket.peek().map_or(0, |(bytes, _)| bytes.len()));
            }
        }
        Ok(0)
    }
    fn clone_as_box(&self) -> Box<dyn SocketTrait> {
        Box::new(self.clone())
    }
}
