//! The network stacks including socket.

use crate::process::scheduler::wait_for_interrupt;
use alloc::{boxed::Box, collections::BTreeSet, vec::Vec};
use lazy_static::lazy_static;
use num_enum::TryFromPrimitive;
use rcore_fs::vfs::PollStatus;
use smoltcp::{
    iface::{SocketHandle, SocketSet},
    wire::{IpAddress, Ipv4Address},
};

use core::{
    any::Any,
    net::{SocketAddr, SocketAddrV4},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use crate::{
    arch::interrupt::timer::tick_microsecond,
    drivers::NETWORK_DRIVERS,
    error::{Errno, KResult},
    sync::mutex::SpinLock as Mutex,
    sys::SocketOptions,
};

pub(crate) mod arp;
#[cfg(any(feature = "raw_socket", test))]
mod echo;
#[cfg(any(feature = "raw_socket", test))]
mod raw;

pub mod tcp;
pub mod udp;
pub mod unix;

#[cfg(any(feature = "raw_socket", test))]
pub use raw::*;

pub use tcp::*;
pub use udp::*;

lazy_static! {
    /// A static managed socket sets which store alive and available socket fds for us.
    pub static ref SOCKET_SET: Mutex<SocketSet<'static>> = Mutex::new(SocketSet::new(Vec::new()));
    /// A port record map.
    pub static ref PORT_IN_USE: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
}

pub const RECVBUF_LEN: usize = 4096;
pub const SENDBUF_LEN: usize = 4096;
pub const IPV4_HDR_LEN: usize = 20;
pub const IP_MTU: usize = 1500;

fn socket_timeout(value: &[u8]) -> KResult<Option<Duration>> {
    if value.len() != 16 {
        return Err(Errno::EINVAL);
    }
    let sec = i64::from_ne_bytes(value[..8].try_into().unwrap());
    let us = i64::from_ne_bytes(value[8..].try_into().unwrap());
    if sec < 0 || !(0..1_000_000).contains(&us) {
        return Err(Errno::EINVAL);
    }
    let t = Duration::new(sec as u64, us as u32 * 1000);
    Ok((!t.is_zero()).then_some(t))
}

// IRQs may arrive while a task runs. A socket read also opens the TCP
// receive window even when the peer is waiting for us to send an update.
static POLL_PENDING: AtomicBool = AtomicBool::new(false);

pub fn request_poll() {
    POLL_PENDING.store(true, Ordering::Release);
}

pub fn poll_pending() -> bool {
    POLL_PENDING.load(Ordering::Acquire)
}

/// Called from the scheduler, outside interrupt handlers and socket locks.
pub fn service_io() {
    POLL_PENDING.swap(false, Ordering::AcqRel);
    for driver in NETWORK_DRIVERS.read().iter() {
        driver.poll();
    }
    tcp::reap();
}

pub async fn retry<T>(
    socket: &dyn Socket,
    flags: u64,
    write: bool,
    mut op: impl FnMut() -> KResult<T>,
) -> KResult<T> {
    let timeout = if write {
        socket.write_timeout()
    } else {
        socket.timeout()
    };
    let deadline = timeout.map(|t| tick_microsecond().saturating_add(t));
    loop {
        match op() {
            Err(Errno::EAGAIN)
                if flags & 0x40 == 0
                    && !socket.nonblocking()
                    && deadline.is_none_or(|end| tick_microsecond() < end) =>
            {
                wait_for_interrupt().await
            }
            result => return result,
        }
    }
}

/// Converts [`SocketAddrV4`] into [`IpAddress`].
#[inline]
pub fn convert_addr(src: &SocketAddrV4) -> IpAddress {
    IpAddress::Ipv4(Ipv4Address::from_bytes(&src.ip().octets()))
}

/// Socket types.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum SocketType {
    Unix,
    /// A UDP socket.
    Udp,
    /// A TCP socket.
    Tcp,
    /// A raw socket working on the transmission layer.
    Raw,
}

/// Possible values which can be passed to the [`TcpStream::shutdown`] method.
#[derive(Copy, Clone, PartialEq, Eq, Debug, TryFromPrimitive)]
#[repr(u64)]
pub enum Shutdown {
    /// The reading portion of the [`TcpStream`] should be shut down.
    ///
    /// All currently blocked and future [reads] will return <code>[Ok]\(0)</code>.
    ///
    /// [reads]: crate::io::Read "io::Read"
    Read = 0,
    /// The writing portion of the [`TcpStream`] should be shut down.
    ///
    /// All currently blocked and future [writes] will return an error.
    ///
    /// [writes]: crate::io::Write "io::Write"
    Write,
    /// Both the reading and the writing portions of the [`TcpStream`] should be shut down.
    ///
    /// See [`Shutdown::Read`] and [`Shutdown::Write`] for more information.
    Both,
}

/// A UDP or raw handle shared by duplicated descriptors.
#[derive(Debug)]
struct SocketWrapper(SocketHandle);
impl Drop for SocketWrapper {
    fn drop(&mut self) {
        SOCKET_SET.lock().remove(self.0);
    }
}

/// Defines a set of socket-like behaviors for tcp, udp, quic, etc. protocols.
pub trait Socket: Send + Sync {
    fn clone_as_box(&self) -> Box<dyn Socket>;

    fn cloexec(&self) -> bool {
        false
    }
    fn set_cloexec(&mut self, _enabled: bool) {}
    fn nonblocking(&self) -> bool {
        false
    }
    fn write_timeout(&self) -> Option<Duration> {
        self.timeout()
    }
    fn hangup(&self) -> bool {
        false
    }

    /// Polls this socket.
    fn poll(&self) -> KResult<PollStatus> {
        Err(Errno::EINVAL)
    }

    /// Reads from this socket.
    fn read(&self, buf: &mut [u8]) -> KResult<(usize, Option<SocketAddr>)>;

    /// Writes to this socket.
    fn write(&self, buf: &[u8], dst: Option<SocketAddr>) -> KResult<usize>;

    /// Binds to a given address.
    fn bind(&mut self, addr: SocketAddr) -> KResult<()>;

    /// Assigns this socket with a fd.
    fn set_fd(&mut self, fd: u64);

    /// Listens to a given address.
    fn listen(&mut self, backlog: usize) -> KResult<()>;

    /// Connects to a given address.
    fn connect(&mut self, addr: SocketAddr) -> KResult<()>;

    /// Sets the socket options.
    fn setsockopt(&mut self, key: SocketOptions, value: Vec<u8>) -> KResult<()>;

    /// Gets the socket options.
    fn getsockopt(&self, key: SocketOptions) -> KResult<Vec<u8>>;

    /// Reads the timeout field.
    fn timeout(&self) -> Option<Duration>;

    /// Gets the peer address.
    fn peer_addr(&self) -> Option<SocketAddr>;

    /// Gets the address of this socket.
    fn addr(&self) -> Option<SocketAddr>;

    /// Sets the timeout.
    fn set_timeout(&mut self, timeout: Duration);

    /// Shutdowns this socket.
    fn shutdown(&mut self, how: Shutdown) -> KResult<()>;

    /// Gets the raw file descriptor of this socket.
    fn as_raw_fd(&self) -> KResult<u64>;

    /// Set the nonblocking bit.
    fn set_nonblocking(&mut self, non_blocking: bool) -> KResult<()>;

    /// Cast between trait objects as reference.
    fn as_any_ref(&self) -> &dyn Any;

    /// Cast between trait objects as reference.
    fn as_any_mut(&mut self) -> &mut dyn Any;

    /// Gets the type of this socket.
    fn ty(&self) -> SocketType;
}

impl Clone for Box<dyn Socket> {
    fn clone(&self) -> Self {
        self.clone_as_box()
    }
}
