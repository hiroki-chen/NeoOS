//! NETLINK_ROUTE interface dumps and configuration of private loopback devices.
use super::{Mutex, Network, Shutdown, Socket, SocketType};
use crate::{
    error::{Errno, KResult},
    sys::{SocketOptions, AF_INET, AF_NETLINK},
};
use alloc::{
    boxed::Box,
    collections::{BTreeSet, VecDeque},
    sync::Arc,
    vec::Vec,
};
use core::{any::Any, net::SocketAddr, time::Duration};
use rcore_fs::vfs::PollStatus;
use smoltcp::wire::IpCidr;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
static PORTS: Mutex<BTreeSet<(u64, u32)>> = Mutex::new(BTreeSet::new());

pub fn address(pid: u32) -> [u8; 12] {
    let mut bytes = [0; 12];
    bytes[..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    bytes[4..8].copy_from_slice(&pid.to_ne_bytes());
    bytes
}

pub fn port(addr: &[u8]) -> KResult<u32> {
    if addr.len() != 12 || addr[..2] != (AF_NETLINK as u16).to_ne_bytes() {
        return Err(Errno::EINVAL);
    }
    if addr[8..] != [0; 4] {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(u32::from_ne_bytes(addr[4..8].try_into().unwrap()))
}

fn attr(msg: &mut Vec<u8>, kind: u16, data: &[u8]) {
    msg.extend(((4 + data.len()) as u16).to_ne_bytes());
    msg.extend(kind.to_ne_bytes());
    msg.extend(data);
    msg.resize(msg.len().next_multiple_of(4), 0);
}

#[derive(Default)]
struct State {
    ns: super::NetNamespace,
    pid: u32,
    replies: VecDeque<Vec<u8>>,
    nonblocking: bool,
    timeout: Option<Duration>,
}

impl Drop for State {
    fn drop(&mut self) {
        if self.pid != 0 {
            PORTS.lock().remove(&(self.ns.id(), self.pid));
        }
    }
}

impl State {
    fn bind(&mut self, requested: u32, process: u32) -> KResult<()> {
        if self.pid != 0 {
            return Err(Errno::EINVAL);
        }
        let mut ports = PORTS.lock();
        let mut pid = requested;
        if pid == 0 {
            pid = process;
            if pid == 0 || ports.contains(&(self.ns.id(), pid)) {
                pid = (1..=u32::MAX)
                    .rev()
                    .find(|id| !ports.contains(&(self.ns.id(), *id)))
                    .ok_or(Errno::ENOBUFS)?;
            }
        }
        if !ports.insert((self.ns.id(), pid)) {
            return Err(Errno::EADDRINUSE);
        }
        self.pid = pid;
        Ok(())
    }

    fn dump(&mut self, kind: u16, seq: &[u8], family: u8) {
        // Keep each message in its own datagram so even small receive buffers
        // can enumerate a large number of interfaces without losing entries.
        let mut push = |ty: u16, mut msg: Vec<u8>| {
            let len = msg.len() as u32;
            msg[..4].copy_from_slice(&len.to_ne_bytes());
            msg[4..6].copy_from_slice(&ty.to_ne_bytes());
            msg[6..8].copy_from_slice(&NLM_F_MULTI.to_ne_bytes());
            msg[8..12].copy_from_slice(seq);
            msg[12..16].copy_from_slice(&self.pid.to_ne_bytes());
            self.replies.push_back(msg);
        };
        for (i, dev) in self.ns.devices().iter().enumerate() {
            let index = (i as u32 + 1).to_ne_bytes();
            let mut name = dev.name().as_bytes().to_vec();
            name.push(0);
            if kind == RTM_GETLINK {
                let mut msg = alloc::vec![0;32]; // nlmsghdr + ifinfomsg
                msg[18..20].copy_from_slice(&dev.hardware_type().to_ne_bytes());
                msg[20..24].copy_from_slice(&index);
                msg[24..28].copy_from_slice(&u32::from(dev.flags()).to_ne_bytes());
                attr(&mut msg, 3, &name); // IFLA_IFNAME
                attr(&mut msg, 1, &dev.mac_addr()); // IFLA_ADDRESS
                attr(&mut msg, 4, &dev.mtu().to_ne_bytes());
                push(RTM_NEWLINK, msg);
            } else if family == 0 || family == AF_INET as u8 {
                for IpCidr::Ipv4(cidr) in dev.ip_addrs() {
                    let mut msg = alloc::vec![0;24]; // nlmsghdr + ifaddrmsg
                    msg[16] = AF_INET as u8;
                    msg[17] = cidr.prefix_len();
                    msg[18] = 0x80; // IFA_F_PERMANENT
                    if dev.network() == Network::Loopback {
                        msg[19] = 254;
                    } // RT_SCOPE_HOST
                    msg[20..24].copy_from_slice(&index);
                    attr(&mut msg, 1, &cidr.address().0); // IFA_ADDRESS
                    attr(&mut msg, 2, &cidr.address().0); // IFA_LOCAL
                    attr(&mut msg, 3, &name); // IFA_LABEL
                    if dev.network() != Network::Loopback {
                        if let Some(broadcast) = cidr.broadcast() {
                            attr(&mut msg, 4, &broadcast.0);
                        }
                    }
                    push(RTM_NEWADDR, msg);
                }
            }
        }
        push(NLMSG_DONE, alloc::vec![0;20]);
    }
}

#[derive(Clone)]
pub struct RouteSocket {
    state: Arc<Mutex<State>>,
    process: u32,
    kind: crate::sys::SocketType,
    fd: u64,
    cloexec: bool,
}
impl RouteSocket {
    pub fn new(process: u32, kind: crate::sys::SocketType, ns: super::NetNamespace) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                ns,
                pid: 0,
                replies: VecDeque::new(),
                nonblocking: false,
                timeout: None,
            })),
            process,
            kind,
            fd: 0,
            cloexec: false,
        }
    }
    pub fn bind_port(&self, pid: u32) -> KResult<()> {
        self.state.lock().bind(pid, self.process)
    }
    pub fn local(&self) -> [u8; 12] {
        address(self.state.lock().pid)
    }
    pub fn receive(&self, buf: &mut [u8], flags: u64) -> KResult<usize> {
        let mut state = self.state.lock();
        let msg = state.replies.front().ok_or(Errno::EAGAIN)?;
        let n = buf.len().min(msg.len());
        buf[..n].copy_from_slice(&msg[..n]);
        let result = if flags & 0x20 != 0 { msg.len() } else { n };
        if flags & 2 == 0 {
            state.replies.pop_front();
        }
        Ok(result)
    }
}

impl Socket for RouteSocket {
    fn kind(&self) -> u32 {
        self.kind as u32
    }
    fn queued(&self, output: bool) -> KResult<usize> {
        if output {
            return Err(Errno::ENOTTY);
        }
        Ok(self.state.lock().replies.front().map_or(0, Vec::len))
    }
    fn clone_as_box(&self) -> Box<dyn Socket> {
        Box::new(self.clone())
    }
    fn cloexec(&self) -> bool {
        self.cloexec
    }
    fn set_cloexec(&mut self, value: bool) {
        self.cloexec = value
    }
    fn set_fd(&mut self, fd: u64) {
        self.fd = fd
    }
    fn as_raw_fd(&self) -> KResult<u64> {
        Ok(self.fd)
    }
    fn nonblocking(&self) -> bool {
        self.state.lock().nonblocking
    }
    fn set_nonblocking(&mut self, value: bool) -> KResult<()> {
        self.state.lock().nonblocking = value;
        Ok(())
    }
    fn poll(&self) -> KResult<PollStatus> {
        Ok(PollStatus {
            read: !self.state.lock().replies.is_empty(),
            write: true,
            error: false,
        })
    }
    fn read(&self, buf: &mut [u8]) -> KResult<(usize, Option<SocketAddr>)> {
        self.receive(buf, 0).map(|n| (n, None))
    }
    fn write(&self, data: &[u8], _: Option<SocketAddr>) -> KResult<usize> {
        if data.len() < 17 {
            return Err(Errno::EINVAL);
        }
        let len = u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(data[4..6].try_into().unwrap());
        let flags = u16::from_ne_bytes(data[6..8].try_into().unwrap());
        if len < 17
            || len > data.len()
            || data.len() > len.next_multiple_of(4)
            || flags & NLM_F_REQUEST == 0
        {
            return Err(Errno::EINVAL);
        }
        let update = matches!(kind, RTM_NEWLINK | RTM_NEWADDR);
        if !update && (!matches!(kind, RTM_GETLINK | RTM_GETADDR) || flags & NLM_F_DUMP == 0) {
            return Err(Errno::EOPNOTSUPP);
        }
        let mut state = self.state.lock();
        if !state.replies.is_empty() {
            return Err(Errno::EBUSY);
        }
        if state.pid == 0 {
            state.bind(0, self.process)?;
        }
        if update {
            if flags & 4 == 0 {
                return Err(Errno::EOPNOTSUPP);
            }
            let request = &data[..len];
            match kind {
                RTM_NEWLINK
                    if len == 32
                        && request[20..24] == 1u32.to_ne_bytes()
                        && request[28..32] == 1u32.to_ne_bytes() =>
                {
                    state.ns.configure(false, request[24] & 1 != 0)?;
                }
                RTM_NEWADDR
                    if len == 40
                        && request[16] == AF_INET as u8
                        && request[17] == 8
                        && request[20..24] == 1u32.to_ne_bytes() =>
                {
                    // Accept exactly IFA_LOCAL and IFA_ADDRESS for 127.0.0.1/8.
                    let mut seen = 0;
                    for a in request[24..].chunks_exact(8) {
                        if a[..2] != 8u16.to_ne_bytes()
                            || a[3] != 0
                            || !matches!(a[2], 1 | 2)
                            || a[4..] != [127, 0, 0, 1]
                        {
                            return Err(Errno::EINVAL);
                        }
                        seen |= a[2];
                    }
                    if seen != 3 {
                        return Err(Errno::EINVAL);
                    }
                    state.ns.configure(true, false)?;
                }
                _ => return Err(Errno::EOPNOTSUPP),
            }
            // NLMSG_ERROR with a zero error and the original message header.
            let mut reply = alloc::vec![0;36];
            reply[..4].copy_from_slice(&36u32.to_ne_bytes());
            reply[4..6].copy_from_slice(&2u16.to_ne_bytes());
            reply[8..12].copy_from_slice(&data[8..12]);
            reply[12..16].copy_from_slice(&state.pid.to_ne_bytes());
            reply[20..].copy_from_slice(&data[..16]);
            state.replies.push_back(reply);
        } else {
            state.dump(kind, &data[8..12], data[16]);
        }
        drop(state);
        super::request_poll();
        Ok(data.len())
    }
    fn bind(&mut self, _: SocketAddr) -> KResult<()> {
        Err(Errno::EINVAL)
    }
    fn listen(&mut self, _: usize) -> KResult<()> {
        Err(Errno::EOPNOTSUPP)
    }
    fn connect(&mut self, _: SocketAddr) -> KResult<()> {
        Err(Errno::EOPNOTSUPP)
    }
    fn shutdown(&mut self, _: Shutdown) -> KResult<()> {
        Err(Errno::EOPNOTSUPP)
    }
    fn setsockopt(&mut self, key: SocketOptions, value: Vec<u8>) -> KResult<()> {
        if key != SocketOptions::SoRcvTimeo {
            return Err(Errno::ENOPROTOOPT);
        }
        self.state.lock().timeout = super::socket_timeout(&value)?;
        Ok(())
    }
    fn getsockopt(&self, key: SocketOptions) -> KResult<Vec<u8>> {
        if key == SocketOptions::SoError {
            Ok(0u32.to_ne_bytes().to_vec())
        } else {
            Err(Errno::ENOPROTOOPT)
        }
    }
    fn timeout(&self) -> Option<Duration> {
        self.state.lock().timeout
    }
    fn set_timeout(&mut self, t: Duration) {
        self.state.lock().timeout = Some(t)
    }
    fn addr(&self) -> Option<SocketAddr> {
        None
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn description(&self) -> crate::fs::epoll::Description {
        alloc::sync::Arc::downgrade(&self.state) as crate::fs::epoll::Description
    }
    fn as_any_ref(&self) -> &dyn Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
    fn ty(&self) -> SocketType {
        SocketType::Netlink
    }
}
