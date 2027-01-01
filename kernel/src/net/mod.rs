//! The network stacks including socket.

use alloc::{
    boxed::Box,
    collections::BTreeSet,
    sync::{Arc, Weak},
    task::Wake,
    vec::Vec,
};
use lazy_static::lazy_static;
use num_enum::TryFromPrimitive;
use rcore_fs::vfs::PollStatus;
use smoltcp::{
    iface::{SocketHandle, SocketSet},
    socket::AnySocket,
    wire::{IpAddress, Ipv4Address},
};

use core::{
    any::Any,
    net::{SocketAddr, SocketAddrV4},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    task::Waker,
    time::Duration,
};

use crate::{
    arch::interrupt::timer::monotonic,
    drivers::NETWORK_DRIVERS,
    error::{Errno, KResult},
    fs::epoll::EdgeSource,
    process::poller::{wait, Poller, Pollers},
    sync::mutex::SpinLock as Mutex,
    sys::{PollEvents, SocketOptions},
};

pub(crate) mod arp;
#[cfg(any(feature = "raw_socket", test))]
mod echo;
#[cfg(any(feature = "raw_socket", test))]
mod raw;

mod namespace;
pub mod netlink;
pub use namespace::NetNamespace;
pub mod tcp;
pub mod udp;
pub mod unix;

#[cfg(any(feature = "raw_socket", test))]
pub use raw::*;

pub use tcp::*;
pub use udp::*;

lazy_static! {
    /// Both stacks share a lock for atomic wildcard bind and listener updates.
    pub(crate) static ref SOCKET_SET: Mutex<SocketSets> = Mutex::new(SocketSets(core::array::from_fn(|_| SocketSet::new(Vec::new()))));
    /// A port record map.
    pub static ref PORT_IN_USE: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
}

// smoltcp drains all outgoing sockets when polling an interface. A shared
// set would let the first poll consume another interface's outbound packets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    Loopback,
    Ethernet,
}
impl Network {
    const ALL: [Self; 2] = [Self::Loopback, Self::Ethernet];
    fn route(ip: core::net::IpAddr) -> Self {
        if ip.is_loopback() {
            Self::Loopback
        } else {
            Self::Ethernet
        }
    }
    fn driver(self) -> KResult<alloc::sync::Arc<dyn crate::drivers::intel_e1000::NetworkDriver>> {
        NETWORK_DRIVERS
            .read()
            .iter()
            .find(|nic| nic.network() == self)
            .cloned()
            .ok_or(Errno::ENETUNREACH)
    }
    fn matches(self, local: SocketAddr) -> bool {
        local.ip().is_unspecified() || Self::route(local.ip()) == self
    }
}

#[derive(Clone, Copy, Debug)]
struct Handle {
    net: Network,
    id: SocketHandle,
}

pub(crate) struct SocketSets([SocketSet<'static>; 2]);
impl SocketSets {
    pub(crate) fn stack(&mut self, net: Network) -> &mut SocketSet<'static> {
        &mut self.0[net as usize]
    }
    fn add<T: AnySocket<'static>>(&mut self, net: Network, s: T) -> Handle {
        Handle {
            net,
            id: self.stack(net).add(s),
        }
    }
    fn get<T: AnySocket<'static>>(&self, h: Handle) -> &T {
        self.0[h.net as usize].get(h.id)
    }
    fn get_mut<T: AnySocket<'static>>(&mut self, h: Handle) -> &mut T {
        self.stack(h.net).get_mut(h.id)
    }
    fn remove(&mut self, h: Handle) {
        self.stack(h.net).remove(h.id);
    }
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
    if !POLL_PENDING.swap(true, Ordering::AcqRel) {
        if let Some(&bsp) = crate::arch::cpu::BSP_ID.get() {
            crate::arch::interrupt::ipi::wake_cpu(bsp as usize);
        }
    }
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
    tcp::reap(&NetNamespace::default());
    namespace::poll();
}

/// Repeat an operation that returns EAGAIN until the socket is ready.
pub async fn retry<T>(
    socket: &dyn Socket,
    flags: u64,
    write: bool,
    op: impl FnMut() -> KResult<T>,
) -> KResult<T> {
    let events = if write {
        PollEvents::OUT
    } else {
        PollEvents::IN
    };
    let subscribe = |poller: &Poller| socket.subscribe(events.bits(), poller);
    retry_on(socket, flags, write, subscribe, op).await
}

/// Like `retry`, for an operation that waits for another object.
pub(crate) async fn retry_on<T>(
    socket: &dyn Socket,
    flags: u64,
    write: bool,
    subscribe: impl Fn(&Poller),
    mut op: impl FnMut() -> KResult<T>,
) -> KResult<T> {
    if flags & 0x40 != 0 || socket.nonblocking() {
        return op();
    }
    let timeout = if write {
        socket.write_timeout()
    } else {
        socket.timeout()
    };
    let deadline = timeout.map(|t| monotonic().saturating_add(t));
    wait(deadline, |poller| {
        if let Some(poller) = poller {
            subscribe(poller);
        }
        match op() {
            Err(Errno::EAGAIN) => None,
            result => Some(result),
        }
    })
    .await
    .unwrap_or(Err(Errno::EAGAIN))
}

// smoltcp keeps a single waker per socket and direction. Fan it out to all
// waiting calls, including those of other processes sharing a description.
struct Waiting {
    pollers: Mutex<Pollers>,
    events: AtomicU64,
}

impl Wake for Waiting {
    fn wake(self: Arc<Self>) {
        self.events.fetch_add(1, Ordering::Release);
        let woken = self.pollers.lock().take(PollEvents::HUP);
        drop(woken);
    }
}

struct Direction {
    waiting: Arc<Waiting>,
    waker: Waker,
    // The event count when a write ran out of space, until epoll has
    // reported new space.
    full: Option<u64>,
    freed: u64,
}

impl Default for Direction {
    fn default() -> Self {
        let waiting = Arc::new(Waiting {
            pollers: Mutex::new(Pollers::new()),
            events: AtomicU64::new(0),
        });
        let waker = waiting.clone().into();
        Self {
            waiting,
            waker,
            full: None,
            freed: 0,
        }
    }
}

impl Direction {
    /// Register the returned waker with smoltcp under the socket-set lock.
    fn subscribe(&self, poller: &Poller) -> &Waker {
        self.waiting.pollers.lock().add(poller, 0);
        &self.waker
    }

    /// A sequence number for edge-triggered epoll. smoltcp uses a waker
    /// only once. Register it before sampling the socket, under the same
    /// socket-set lock, so that the next event changes the number.
    fn events(&self) -> u64 {
        self.waiting.events.load(Ordering::Acquire)
    }

    /// A write used up the space. Register the returned waker with smoltcp
    /// before releasing the socket-set lock.
    fn fill(&mut self) -> &Waker {
        self.full = Some(self.events());
        &self.waker
    }

    /// Count the times that space returned after `fill`. An edge-triggered
    /// watch must not report OUT for every acknowledgement.
    fn freed(&mut self, writable: bool) -> u64 {
        if writable && self.full.is_some_and(|full| full != self.events()) {
            self.full = None;
            self.freed += 1;
        }
        self.freed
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
    Netlink,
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
struct SocketWrapper(Handle, NetNamespace);
impl Drop for SocketWrapper {
    fn drop(&mut self) {
        self.1.sets().lock().remove(self.0);
    }
}

/// Defines a set of socket-like behaviors for tcp, udp, quic, etc. protocols.
pub trait Socket: Send + Sync {
    /// Shared open description, used to distinguish dup from descriptor reuse.
    fn description(&self) -> crate::fs::epoll::Description;
    /// The event count for edge-triggered epoll, if the socket keeps one.
    fn edge_source(&self) -> Option<Weak<dyn EdgeSource>> {
        None
    }
    /// Input bytes ready for read, or bytes awaiting transmission.
    fn queued(&self, _output: bool) -> KResult<usize> {
        Err(Errno::ENOTTY)
    }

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
    fn read_shutdown(&self) -> bool {
        false
    }
    fn hangup(&self) -> bool {
        false
    }

    /// Polls this socket.
    fn poll(&self) -> KResult<PollStatus> {
        Err(Errno::EINVAL)
    }

    /// Wake the poller when the socket may have become ready for the events
    /// or hung up. By default, check it after each interrupt or timer tick.
    fn subscribe(&self, _events: u16, poller: &Poller) {
        poller.tick();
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

    /// Linux SO_TYPE value without the descriptor creation flags.
    fn kind(&self) -> u32;

    /// Internal socket implementation used for syscall dispatch.
    fn ty(&self) -> SocketType;
}

impl Clone for Box<dyn Socket> {
    fn clone(&self) -> Self {
        self.clone_as_box()
    }
}
