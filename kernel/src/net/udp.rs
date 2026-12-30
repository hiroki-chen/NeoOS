//! Datagram state belongs to the open socket, not to a particular fd. In
//! particular sendto() and recvfrom() operate on temporary descriptor clones.
use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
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
    drivers::NETWORK_DRIVERS,
    error::{Errno, KResult},
    sync::mutex::SpinLock as Mutex,
    sys::SocketOptions,
};

use super::{
    convert_addr, Shutdown, Socket as SocketTrait, SocketType, SocketWrapper, RECVBUF_LEN,
    SENDBUF_LEN, SOCKET_SET,
};

const UDP_META_LEN: usize = 32;

struct Inner {
    socket: SocketWrapper,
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
        let ip = (!local.ip().is_unspecified()).then(|| convert_addr(&local));
        let mut set = SOCKET_SET.lock();
        // Reserve the port and install the smoltcp filter under the same
        // lock. Closing the final descriptor removes the filter and port.
        let taken = |port| {
            set.iter().any(|(_, s)| {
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
        set.get_mut::<Socket>(self.socket.0)
            .bind(IpListenEndpoint {
                addr: ip,
                port: local.port(),
            })
            .map_err(|_| Errno::EINVAL)?;
        self.local = Some(SocketAddr::V4(local));
        Ok(())
    }

    fn autobind(&mut self) -> KResult<()> {
        if NETWORK_DRIVERS.read().is_empty() {
            return Err(Errno::ENETUNREACH);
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
    pub fn new() -> Self {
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
        let handle = SOCKET_SET.lock().add(socket);
        Self {
            inner: Arc::new(Mutex::new(Inner {
                socket: SocketWrapper(handle),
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
        let mut set = SOCKET_SET.lock();
        let s = set.get_mut::<Socket>(inner.socket.0);
        Ok(PollStatus {
            read: inner.readable(s),
            write: s.can_send(),
            error: false,
        })
    }

    fn read(&self, buf: &mut [u8]) -> KResult<(usize, Option<SocketAddr>)> {
        let inner = self.inner.lock();
        let mut set = SOCKET_SET.lock();
        let socket = set.get_mut::<Socket>(inner.socket.0);
        if !inner.readable(socket) {
            return Err(Errno::EAGAIN);
        }
        let (n, from) = socket.recv_slice(buf).map_err(|_| Errno::EAGAIN)?;
        Ok((n, Some(address(from))))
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
        inner.autobind()?;
        SOCKET_SET
            .lock()
            .get_mut::<Socket>(inner.socket.0)
            .send_slice(buf, IpEndpoint::new(convert_addr(&to), to.port()))
            .map_err(|err| match err {
                SendError::Unaddressable => Errno::EADDRNOTAVAIL,
                SendError::BufferFull => Errno::EAGAIN,
            })?;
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
        inner.autobind()?;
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
        self.inner.lock().local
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

    fn as_any_ref(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn ty(&self) -> SocketType {
        SocketType::Udp
    }

    fn set_fd(&mut self, fd: u64) {
        self.fd = Some(fd);
    }

    fn clone_as_box(&self) -> Box<dyn SocketTrait> {
        Box::new(self.clone())
    }
}
