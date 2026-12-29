//! Unnamed AF_UNIX socket pairs. Stream and record endpoints use the
//! regular socket retry/poll paths and never touch the IP stack.
use super::{Mutex, Shutdown, Socket, SocketType};
use crate::{
    error::{Errno, KResult},
    sys::SocketOptions,
};
use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};
use core::{any::Any, net::SocketAddr, time::Duration};
use rcore_fs::vfs::PollStatus;

pub const CAPACITY: usize = 65536;
const MAX_RECORDS: usize = 1024;

#[derive(Default)]
struct Half {
    data: VecDeque<u8>,
    records: VecDeque<usize>,
    read_closed: bool,
    write_closed: bool,
    nonblocking: bool,
    rx_timeout: Option<Duration>,
    tx_timeout: Option<Duration>,
}

struct Endpoint {
    pair: Arc<Mutex<[Half; 2]>>,
    side: usize,
    kind: u32,
    inode: usize,
}

impl Endpoint {
    fn shutdown(&self, how: Shutdown) {
        let mut pair = self.pair.lock();
        let local = &mut pair[self.side];
        if how != Shutdown::Write {
            local.read_closed = true;
            local.data.clear();
            local.records.clear();
        }
        if how != Shutdown::Read {
            local.write_closed = true;
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.shutdown(Shutdown::Both);
    }
}

#[derive(Clone)]
pub struct UnixSocket {
    end: Arc<Endpoint>,
    fd: u64,
    cloexec: bool,
}

impl UnixSocket {
    pub fn pair(kind: u32, nonblocking: bool, cloexec: bool, inode: usize) -> [Self; 2] {
        let pair = Arc::new(Mutex::new(core::array::from_fn(|_| Half {
            nonblocking,
            ..Half::default()
        })));
        core::array::from_fn(|side| Self {
            end: Arc::new(Endpoint {
                pair: pair.clone(),
                side,
                kind,
                inode: inode + side,
            }),
            fd: 0,
            cloexec,
        })
    }
    pub fn kind(&self) -> u32 {
        self.end.kind
    }
    pub fn inode(&self) -> usize {
        self.end.inode
    }
    pub fn available(&self) -> usize {
        let pair = self.end.pair.lock();
        let local = &pair[self.end.side];
        local.records.front().copied().unwrap_or(local.data.len())
    }

    pub fn receive(&self, buf: &mut [u8], flags: u64) -> KResult<usize> {
        const MSG_PEEK: u64 = 2;
        const MSG_TRUNC: u64 = 0x20;
        let i = self.end.side;
        let mut pair = self.end.pair.lock();
        let eof = pair[1 - i].write_closed;
        let local = &mut pair[i];
        let record = local.records.front().copied();
        if local.read_closed || (buf.is_empty() && self.kind() == 1) {
            return Ok(0);
        }
        if record.is_none() && local.data.is_empty() {
            return if eof { Ok(0) } else { Err(Errno::EAGAIN) };
        }
        let len = record.unwrap_or(local.data.len());
        let n = len.min(buf.len());
        let (a, b) = local.data.as_slices();
        let first = n.min(a.len());
        buf[..first].copy_from_slice(&a[..first]);
        buf[first..n].copy_from_slice(&b[..n - first]);
        if flags & MSG_PEEK == 0 {
            local.data.drain(..record.unwrap_or(n));
            local.records.pop_front();
        }
        Ok(if flags & MSG_TRUNC != 0 {
            record.unwrap_or(n)
        } else {
            n
        })
    }
}

impl Socket for UnixSocket {
    fn clone_as_box(&self) -> Box<dyn Socket> {
        Box::new(self.clone())
    }
    fn cloexec(&self) -> bool {
        self.cloexec
    }
    fn set_cloexec(&mut self, enabled: bool) {
        self.cloexec = enabled;
    }
    fn set_fd(&mut self, fd: u64) {
        self.fd = fd;
    }
    fn as_raw_fd(&self) -> KResult<u64> {
        Ok(self.fd)
    }
    fn nonblocking(&self) -> bool {
        self.end.pair.lock()[self.end.side].nonblocking
    }
    fn set_nonblocking(&mut self, value: bool) -> KResult<()> {
        self.end.pair.lock()[self.end.side].nonblocking = value;
        Ok(())
    }
    fn hangup(&self) -> bool {
        let pair = self.end.pair.lock();
        let (local, peer) = (&pair[self.end.side], &pair[1 - self.end.side]);
        (local.read_closed || peer.write_closed) && (local.write_closed || peer.read_closed)
    }
    fn poll(&self) -> KResult<PollStatus> {
        let pair = self.end.pair.lock();
        let (local, peer) = (&pair[self.end.side], &pair[1 - self.end.side]);
        Ok(PollStatus {
            read: local.read_closed
                || peer.write_closed
                || !local.data.is_empty()
                || !local.records.is_empty(),
            write: local.write_closed
                || peer.read_closed
                || (peer.data.len() < CAPACITY && peer.records.len() < MAX_RECORDS),
            error: false,
        })
    }
    fn read(&self, buf: &mut [u8]) -> KResult<(usize, Option<SocketAddr>)> {
        self.receive(buf, 0).map(|n| (n, None))
    }
    fn write(&self, buf: &[u8], dst: Option<SocketAddr>) -> KResult<usize> {
        if dst.is_some() {
            return Err(Errno::EISCONN);
        }
        let i = self.end.side;
        let mut pair = self.end.pair.lock();
        if pair[i].write_closed || pair[1 - i].read_closed {
            return Err(Errno::EPIPE);
        }
        let peer = &mut pair[1 - i];
        let space = CAPACITY - peer.data.len();
        let n = buf.len().min(space);
        let record = self.kind() != 1;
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
            peer.records.push_back(n);
        }
        peer.data.extend(&buf[..n]);
        Ok(n)
    }
    fn shutdown(&mut self, how: Shutdown) -> KResult<()> {
        self.end.shutdown(how);
        Ok(())
    }
    fn bind(&mut self, _: SocketAddr) -> KResult<()> {
        Err(Errno::EINVAL)
    }
    fn listen(&mut self, _: usize) -> KResult<()> {
        Err(Errno::EOPNOTSUPP)
    }
    fn connect(&mut self, _: SocketAddr) -> KResult<()> {
        Err(Errno::EISCONN)
    }
    fn setsockopt(&mut self, key: SocketOptions, value: Vec<u8>) -> KResult<()> {
        if !matches!(key, SocketOptions::SoRcvTimeo | SocketOptions::SoSndTimeo) {
            return Err(Errno::ENOPROTOOPT);
        }
        if value.len() != 16 {
            return Err(Errno::EINVAL);
        }
        let sec = i64::from_ne_bytes(value[..8].try_into().unwrap());
        let us = i64::from_ne_bytes(value[8..].try_into().unwrap());
        if sec < 0 || !(0..1_000_000).contains(&us) {
            return Err(Errno::EINVAL);
        }
        let t = Duration::new(sec as u64, us as u32 * 1000);
        let local = &mut self.end.pair.lock()[self.end.side];
        if key == SocketOptions::SoRcvTimeo {
            local.rx_timeout = (!t.is_zero()).then_some(t);
        } else {
            local.tx_timeout = (!t.is_zero()).then_some(t);
        }
        Ok(())
    }
    fn getsockopt(&self, key: SocketOptions) -> KResult<Vec<u8>> {
        let t = match key {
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
        self.end.pair.lock()[self.end.side].rx_timeout
    }
    fn write_timeout(&self) -> Option<Duration> {
        self.end.pair.lock()[self.end.side].tx_timeout
    }
    fn set_timeout(&mut self, timeout: Duration) {
        self.end.pair.lock()[self.end.side].rx_timeout = Some(timeout);
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn addr(&self) -> Option<SocketAddr> {
        None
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
