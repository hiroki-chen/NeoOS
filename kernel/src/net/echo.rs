//! Restricted IPv4 echo sockets. BusyBox expects an IPv4 header on receive,
//! while datagram clients expect just ICMP. Neither may supply an IP header.
use alloc::{
    collections::{BTreeSet, VecDeque},
    vec::Vec,
};
use core::net::{Ipv4Addr, SocketAddr};
use smoltcp::{
    socket::raw::Socket,
    wire::{Icmpv4Message, Icmpv4Packet, IpCidr, Ipv4Address, Ipv4Packet},
};

use crate::{
    drivers::NETWORK_DRIVERS,
    error::{Errno, KResult},
    sync::mutex::SpinLock as Mutex,
};

static IDS: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
const WINDOW: usize = 32;

struct Request {
    remote: Ipv4Address,
    local: Ipv4Address,
    original_id: u16,
    sequence: u16,
    data: Vec<u8>,
}

pub(super) struct Echo {
    with_header: bool,
    id: u16,
    sent: VecDeque<Request>,
}

impl Drop for Echo {
    fn drop(&mut self) {
        IDS.lock().remove(&self.id);
    }
}

impl Echo {
    pub fn new(with_header: bool) -> KResult<Self> {
        let start = crate::random::next_u64() as u16;
        let mut ids = IDS.lock();
        let id = (0..=u16::MAX)
            .map(|n| start.wrapping_add(n))
            .find(|n| *n != 0 && ids.insert(*n))
            .ok_or(Errno::EADDRNOTAVAIL)?;
        Ok(Self {
            with_header,
            id,
            sent: VecDeque::new(),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        (
            Ipv4Addr::UNSPECIFIED,
            if self.with_header { 0 } else { self.id },
        )
            .into()
    }

    pub fn interface() -> KResult<smoltcp::wire::Ipv4Cidr> {
        let drivers = NETWORK_DRIVERS.read();
        let nic = drivers.first().ok_or(Errno::ENETUNREACH)?;
        let IpCidr::Ipv4(cidr) = nic.ip_addrs().first().copied().ok_or(Errno::ENETUNREACH)?;
        Ok(cidr)
    }

    // The IP header is built by the kernel. Validate the copied bytes and
    // replace the application identifier before making the packet visible.
    pub fn send(&mut self, packet: &mut [u8], socket: &mut Socket) -> KResult<()> {
        let mut ip = Ipv4Packet::new_unchecked(packet);
        let remote = ip.dst_addr();
        let local = ip.src_addr();
        let mut icmp = Icmpv4Packet::new_checked(ip.payload_mut()).map_err(|_| Errno::EINVAL)?;
        if icmp.msg_type() != Icmpv4Message::EchoRequest || icmp.msg_code() != 0 {
            return Err(Errno::EPERM);
        }
        let request = Request {
            remote,
            local,
            original_id: icmp.echo_ident(),
            sequence: icmp.echo_seq_no(),
            data: icmp.data_mut().to_vec(),
        };
        icmp.set_echo_ident(self.id);
        icmp.fill_checksum();
        socket
            .send_slice(ip.into_inner())
            .map_err(|_| Errno::EAGAIN)?;
        if self.sent.len() == WINDOW {
            self.sent.pop_front();
        }
        self.sent.push_back(request);
        Ok(())
    }

    fn matching(&self, bytes: &[u8]) -> Option<usize> {
        let ip = Ipv4Packet::new_checked(bytes).ok()?;
        let icmp = Icmpv4Packet::new_checked(ip.payload()).ok()?;
        if icmp.msg_type() != Icmpv4Message::EchoReply
            || icmp.msg_code() != 0
            || icmp.echo_ident() != self.id
            || !icmp.verify_checksum()
        {
            return None;
        }
        self.sent.iter().position(|r| {
            r.remote == ip.src_addr()
                && r.local == ip.dst_addr()
                && r.sequence == icmp.echo_seq_no()
                && r.data == icmp.data()
        })
    }

    // smoltcp delivers every ICMP packet to the protocol queue. Filter
    // before both poll and recv, without copying unrelated data to userspace.
    pub fn ready(&self, socket: &mut Socket) -> Option<usize> {
        while let Ok(bytes) = socket.peek() {
            if let Some(index) = self.matching(bytes) {
                return Some(index);
            }
            let _ = socket.recv();
        }
        None
    }

    pub fn recv(
        &mut self,
        socket: &mut Socket,
        buf: &mut [u8],
    ) -> KResult<(usize, Option<SocketAddr>)> {
        let index = self.ready(socket).ok_or(Errno::EAGAIN)?;
        let bytes = socket.recv().map_err(|_| Errno::EAGAIN)?;
        let request = self.sent.remove(index).ok_or(Errno::EAGAIN)?;
        let mut reply = Ipv4Packet::new_unchecked(bytes.to_vec());
        let bytes = if self.with_header {
            let mut icmp = Icmpv4Packet::new_unchecked(reply.payload_mut());
            icmp.set_echo_ident(request.original_id);
            icmp.fill_checksum();
            reply.into_inner()
        } else {
            reply.payload_mut().to_vec()
        };
        let n = buf.len().min(bytes.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok((n, Some((request.remote.0, 0).into())))
    }
}
