//! A socket for sending and receiving raw packets.

use core::{
    any::Any,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec, vec::Vec};
use smoltcp::{
    socket::raw::{PacketBuffer, PacketMetadata, Socket},
    wire::{IpProtocol, IpVersion, Ipv4Address, Ipv4Packet},
};

use super::echo::Echo;
use crate::sync::mutex::SpinLock as Mutex;
use crate::{
    error::{Errno, KResult},
    sys::SocketOptions,
};
use rcore_fs::vfs::PollStatus;

use super::{
    NetNamespace, Network, Shutdown, Socket as SocketTrait, SocketType, SocketWrapper,
    IPV4_HDR_LEN, RECVBUF_LEN, SENDBUF_LEN,
};

/// Represents a L3-layer raw socket that can be used to examine the IP header and construct the corresponding network
/// protocols like ICMP, ARP, etc.
#[derive(Clone)]
pub struct RawSocket {
    ns: NetNamespace,
    sockets: Arc<[SocketWrapper; 2]>,
    /// Raw file descriptor.
    raw_fd: Option<u64>,
    /// The address this socket binds to.
    addr: Option<SocketAddr>,
    /// Socket options.
    socket_options: BTreeMap<SocketOptions, Vec<u8>>,
    /// protocol type.
    protocol: IpProtocol,
    echo: Option<Arc<Mutex<Echo>>>,
    nonblocking: Arc<core::sync::atomic::AtomicBool>,
    cloexec: bool,
    ttl: u8,
    timeout: Option<Duration>,
}

impl RawSocket {
    pub fn new(protocol_type: IpProtocol, ns: NetNamespace) -> Self {
        // Prepare a raw socket.
        let sockets = Network::ALL.map(|net| {
            let socket = Socket::new(
                IpVersion::Ipv4,
                protocol_type,
                PacketBuffer::new(vec![PacketMetadata::EMPTY; 64], vec![0u8; RECVBUF_LEN]),
                PacketBuffer::new(vec![PacketMetadata::EMPTY; 64], vec![0u8; SENDBUF_LEN]),
            );

            SocketWrapper(ns.sets().lock().add(net, socket), ns.clone())
        });
        Self {
            ns,
            sockets: Arc::new(sockets),
            raw_fd: None,
            addr: None,
            socket_options: BTreeMap::new(),
            protocol: protocol_type,
            echo: None,
            nonblocking: Default::default(),
            cloexec: false,
            ttl: 64,
            timeout: None,
        }
    }

    pub fn echo(with_header: bool, ns: NetNamespace) -> KResult<Self> {
        let mut socket = Self::new(IpProtocol::Icmp, ns);
        socket.echo = Some(Arc::new(Mutex::new(Echo::new(with_header)?)));
        Ok(socket)
    }

    pub fn set_ttl(&mut self, value: &[u8]) -> KResult<()> {
        let ttl = i32::from_ne_bytes(value.try_into().map_err(|_| Errno::EINVAL)?);
        if !(1..=255).contains(&ttl) {
            return Err(Errno::EINVAL);
        }
        self.ttl = ttl as u8;
        Ok(())
    }

    /// Constructs a packet according to `protocol`.
    fn make_packet(&self, src: Ipv4Address, dst: Ipv4Address, data: &[u8]) -> KResult<Vec<u8>> {
        let mut buf = vec![0u8; IPV4_HDR_LEN + data.len()];
        buf[9] = self.protocol.into();
        let mut packet = Ipv4Packet::new_unchecked(buf);

        // Set up the packet.
        packet.set_src_addr(src);
        packet.set_dst_addr(dst);
        packet.set_version(4);
        packet.set_header_len(IPV4_HDR_LEN as _);
        packet.set_hop_limit(self.ttl);
        packet.set_total_len((IPV4_HDR_LEN + data.len()) as _);
        packet.payload_mut().copy_from_slice(data);
        packet.fill_checksum();

        Ok(packet.into_inner())
    }
}

impl SocketTrait for RawSocket {
    fn poll(&self) -> KResult<PollStatus> {
        let mut set = self.ns.sets().lock();
        let mut status = PollStatus::default();
        for handle in self.sockets.iter() {
            let socket = set.get_mut::<Socket>(handle.0);
            status.read |= match &self.echo {
                Some(echo) => echo.lock().ready(socket).is_some(),
                None => socket.can_recv(),
            };
            status.write |= socket.can_send();
        }
        Ok(status)
    }

    fn cloexec(&self) -> bool {
        self.cloexec
    }
    fn set_cloexec(&mut self, enabled: bool) {
        self.cloexec = enabled;
    }
    fn nonblocking(&self) -> bool {
        self.nonblocking.load(core::sync::atomic::Ordering::Relaxed)
    }

    fn read(&self, buf: &mut [u8]) -> KResult<(usize, Option<SocketAddr>)> {
        let mut socket_set = self.ns.sets().lock();
        for handle in self.sockets.iter() {
            let socket = socket_set.get_mut::<Socket>(handle.0);

            if let Some(echo) = &self.echo {
                match echo.lock().recv(socket, buf) {
                    Err(Errno::EAGAIN) => continue,
                    ret => return ret,
                }
            }
            if let Ok(read_len) = socket.recv_slice(buf) {
                // Construct the remote socket address.
                let packet = Ipv4Packet::new_checked(buf.to_vec()).map_err(|_| Errno::EINVAL)?;
                let ip_addr = packet.src_addr().as_bytes().to_vec();
                let ip_addr = Ipv4Addr::new(ip_addr[0], ip_addr[1], ip_addr[2], ip_addr[3]);
                let addr = SocketAddr::V4(SocketAddrV4::new(ip_addr, 0));

                return Ok((read_len, Some(addr)));
            }
        }
        Err(Errno::EAGAIN)
    }

    fn write(&self, buf: &[u8], dst: Option<SocketAddr>) -> KResult<usize> {
        if buf.len() > super::IP_MTU {
            return Err(Errno::EMSGSIZE);
        }
        if let Some(echo) = &self.echo {
            if buf.len() > super::IP_MTU - IPV4_HDR_LEN {
                return Err(Errno::EMSGSIZE);
            }
            let Some(SocketAddr::V4(to)) = dst else {
                return Err(Errno::EDESTADDRREQ);
            };
            let dest = Ipv4Address(to.ip().octets());
            let net = Network::route((*to.ip()).into());
            let interface = Echo::interface(&self.ns, net)?;
            if !dest.is_unicast() || interface.broadcast() == Some(dest) {
                return Err(Errno::EACCES);
            }
            let mut packet = self.make_packet(interface.address(), dest, buf)?;
            let mut set = self.ns.sets().lock();
            echo.lock().send(
                &mut packet,
                set.get_mut::<Socket>(self.sockets[net as usize].0),
            )?;
            super::request_poll();
            return Ok(buf.len());
        }
        // By default, there would be no header for the raw socket.
        let has_header = self
            .socket_options
            .get(&SocketOptions::IpHdrincl)
            .and_then(|value| value.first().copied())
            .unwrap_or(0)
            != 0;
        if has_header {
            let ip = Ipv4Packet::new_checked(buf).map_err(|_| Errno::EINVAL)?;
            let net = Network::route(ip.dst_addr().0.into());
            let mut set = self.ns.sets().lock();
            let socket = set.get_mut::<Socket>(self.sockets[net as usize].0);
            if socket.can_send() {
                match socket.send_slice(buf) {
                    Ok(_) => {
                        super::request_poll();
                        Ok(buf.len())
                    }
                    Err(_) => Err(Errno::ENOMEM),
                }
            } else {
                Err(Errno::EAGAIN)
            }
        } else {
            if buf.len() > super::IP_MTU - IPV4_HDR_LEN {
                return Err(Errno::EMSGSIZE);
            }
            // Assemble an IP header and send to the socket.
            match dst {
                Some(SocketAddr::V4(addr)) => {
                    let net = Network::route((*addr.ip()).into());
                    let src_addr = match self.addr {
                        Some(SocketAddr::V4(src_addr)) => src_addr.ip().octets(),
                        Some(_) => return Err(Errno::ESOCKTNOSUPPORT),
                        None => {
                            // Get from the network driver.
                            self.ns.driver(net)?.ipv4_addr().ok_or(Errno::ENOMEDIUM)?.0
                        }
                    };

                    // Determine the destination IP address from the function's parameter.
                    let dst_addr = Ipv4Address::from_bytes(&addr.ip().octets());
                    let src_addr = Ipv4Address::from_bytes(&src_addr);
                    let packet = self.make_packet(src_addr, dst_addr, buf)?;
                    // Send the packet.
                    self.ns
                        .sets()
                        .lock()
                        .get_mut::<Socket>(self.sockets[net as usize].0)
                        .send_slice(packet.as_slice())
                        .map_err(|_| Errno::ENOTCONN)?;

                    super::request_poll();
                    Ok(buf.len())
                }
                Some(_) | None => Err(Errno::ENOMEDIUM),
            }
        }
    }

    fn bind(&mut self, addr: SocketAddr) -> KResult<()> {
        if self.addr.is_some() {
            return Err(Errno::EALREADY);
        }

        if let Some(echo) = &self.echo {
            let SocketAddr::V4(v4) = addr else {
                return Err(Errno::EAFNOSUPPORT);
            };
            if !v4.ip().is_unspecified()
                && v4.ip().octets()
                    != Echo::interface(&self.ns, Network::route((*v4.ip()).into()))?
                        .address()
                        .0
            {
                return Err(Errno::EADDRNOTAVAIL);
            }
            let port = echo.lock().local_addr().port();
            if v4.port() != 0 && v4.port() != port {
                return Err(Errno::EINVAL);
            }
            self.addr = Some((*v4.ip(), port).into());
            return Ok(());
        }
        self.addr.replace(addr);

        Ok(())
    }

    fn listen(&mut self, _backlog: usize) -> KResult<()> {
        Err(Errno::ESOCKTNOSUPPORT)
    }

    fn connect(&mut self, addr: SocketAddr) -> KResult<()> {
        Err(Errno::ESOCKTNOSUPPORT)
    }

    fn setsockopt(&mut self, key: SocketOptions, value: Vec<u8>) -> KResult<()> {
        if self.echo.is_some() && key == SocketOptions::IpHdrincl {
            return Err(Errno::EPERM);
        }
        if key == SocketOptions::SoRcvTimeo {
            self.timeout = super::socket_timeout(&value)?;
        }
        self.socket_options.insert(key, value);
        Ok(())
    }

    fn getsockopt(&self, key: SocketOptions) -> KResult<Vec<u8>> {
        self.socket_options.get(&key).cloned().ok_or(Errno::ENOENT)
    }

    fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        None
    }

    fn addr(&self) -> Option<SocketAddr> {
        self.addr
            .or_else(|| self.echo.as_ref().map(|e| e.lock().local_addr()))
    }

    fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = Some(timeout);
    }

    fn shutdown(&mut self, shutdown: Shutdown) -> KResult<()> {
        Err(Errno::ESOCKTNOSUPPORT)
    }

    fn as_raw_fd(&self) -> KResult<u64> {
        self.raw_fd.ok_or(Errno::EINVAL)
    }

    fn set_nonblocking(&mut self, non_blocking: bool) -> KResult<()> {
        self.nonblocking
            .store(non_blocking, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn description(&self) -> crate::fs::epoll::Description {
        alloc::sync::Arc::downgrade(&self.sockets) as crate::fs::epoll::Description
    }
    fn as_any_ref(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn kind(&self) -> u32 {
        // ICMP datagram and raw echo sockets share this backend.
        if self.echo.as_ref().is_some_and(|e| !e.lock().with_header) {
            crate::sys::SocketType::SockDgram as u32
        } else {
            crate::sys::SocketType::SockRaw as u32
        }
    }

    fn ty(&self) -> SocketType {
        SocketType::Raw
    }

    fn set_fd(&mut self, fd: u64) {
        self.raw_fd.replace(fd);
    }

    fn clone_as_box(&self) -> Box<dyn SocketTrait> {
        Box::new(self.clone())
    }
}
