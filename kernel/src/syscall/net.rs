//! Networking syscall interfaces.

use crate::{
    net::{retry, retry_on},
    process::{capabilities as cap, poller::Poller, scheduler::wait_for_interrupt},
};
use core::net::{Ipv4Addr, SocketAddr};

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use smoltcp::wire::IpProtocol;

use crate::{
    arch::interrupt::SYSCALL_REGS_NUM,
    error::{Errno, KResult},
    fs::file::FileObject,
    io::IoVec,
    net::{
        netlink::{self, RouteSocket},
        unix::{Key, Rights, Target, UnixSocket},
        RawSocket, Shutdown, Socket, TcpStream, UdpStream,
    },
    process::thread::{Thread, ThreadContext},
    sys::{
        IpProto, MsgHdr, PollEvents, SockAddr, SocketOptions, SocketType, AF_INET, AF_NETLINK,
        AF_UNIX,
    },
};

type Regs = [u64; SYSCALL_REGS_NUM];

const SOL_SOCKET: u64 = 1;
const SO_TYPE: u64 = 3;

fn socket(thread: &Arc<Thread>, fd: u64) -> KResult<Box<dyn Socket>> {
    match thread.files.pin(fd)? {
        FileObject::Socket(s) => Ok(s),
        _ => Err(Errno::ENOTSOCK),
    }
}

fn address(thread: &Arc<Thread>, ptr: u64, len: u64) -> KResult<SocketAddr> {
    if len < core::mem::size_of::<SockAddr>() as u64 {
        return Err(Errno::EINVAL);
    }
    let input = thread.vm().lock().get_ptr::<SockAddr>(ptr)?;
    let addr = unsafe { input.read()? };
    if addr.sa_family as u64 != AF_INET {
        return Err(Errno::EINVAL);
    }
    Ok(addr.to_core_sockaddr())
}

fn unix_address(thread: &Thread, ptr: u64, len: u64) -> KResult<Vec<u8>> {
    if !(3..=110).contains(&len) {
        return Err(Errno::EINVAL);
    }
    // Validation does not fault in the pages. Release the VM lock before
    // the first load (e.g. musl's static /dev/log sockaddr in .rodata).
    let bytes = thread.vm().lock().get_slice::<u8>(ptr, len as usize)?;
    let mut addr = bytes.to_vec();
    if addr[..2] != (AF_UNIX as u16).to_ne_bytes() {
        return Err(Errno::EINVAL);
    }
    // Only filesystem names are terminated. Interior and trailing zeros in
    // the abstract namespace form part of the name.
    if addr[2] != 0 {
        if let Some(end) = addr[2..].iter().position(|&c| c == 0) {
            addr.truncate(2 + end);
        }
        addr.push(0);
    }
    Ok(addr)
}

fn unix_path(addr: &[u8]) -> KResult<&str> {
    core::str::from_utf8(&addr[2..addr.len() - 1]).map_err(|_| Errno::EINVAL)
}

fn bind_unix(thread: &Thread, local: &UnixSocket, addr: Vec<u8>) -> KResult<()> {
    if addr[2] == 0 {
        let key = Key::Abstract(local.net_id, local.kind(), addr[2..].to_vec());
        return local.bind_name(addr, || Ok((key, None)));
    }
    let path = unix_path(&addr)?;
    if path.ends_with('/') {
        return Err(Errno::ENOTDIR);
    }
    let (dir, name) = crate::utils::split_path(path)?;
    let process = thread.parent.lock();
    let parent = process.read_inode_at(crate::fs::AT_FDCWD as _, dir, true)?;
    local.bind_name(addr.clone(), || {
        let inode = super::fs::create_entry(
            &process,
            &parent,
            name,
            rcore_fs::vfs::FileType::Socket,
            0o777,
            None,
        )
        .map_err(|e| {
            if e == Errno::EEXIST {
                Errno::EADDRINUSE
            } else {
                e
            }
        })?;
        let meta = inode.metadata().map_err(crate::error::fserror_to_kerror)?;
        Ok((Key::Path(meta.dev, meta.inode), Some(inode)))
    })
}

fn unix_target(thread: &Thread, local: &UnixSocket, ptr: u64, len: u64) -> KResult<Target> {
    let addr = unix_address(thread, ptr, len)?;
    if addr[2] == 0 {
        return local.lookup(&Key::Abstract(
            local.net_id,
            local.kind(),
            addr[2..].to_vec(),
        ));
    }
    let process = thread.parent.lock();
    let (_, _, meta) =
        process.resolve_with_metadata(crate::fs::AT_FDCWD as _, unix_path(&addr)?, true)?;
    if meta.type_ != rcore_fs::vfs::FileType::Socket {
        return Err(Errno::ECONNREFUSED);
    }
    process
        .creds
        .check(&meta, crate::process::credentials::WRITE)?;
    local.lookup(&Key::Path(meta.dev, meta.inode))
}

fn netlink_port(thread: &Thread, ptr: u64, len: u64) -> KResult<u32> {
    if len < 12 {
        return Err(Errno::EINVAL);
    }
    let bytes = thread.vm().lock().get_slice::<u8>(ptr, 12)?;
    netlink::port(bytes)
}

enum Destination {
    Ip(Option<SocketAddr>),
    Unix(Target),
}

impl Destination {
    fn parse(thread: &Arc<Thread>, s: &dyn Socket, ptr: u64, len: u64) -> KResult<Self> {
        if ptr == 0 {
            return Ok(Self::Ip(None));
        }
        if let Some(local) = s.as_any_ref().downcast_ref::<UnixSocket>() {
            return unix_target(thread, local, ptr, len).map(Self::Unix);
        }
        if s.ty() == crate::net::SocketType::Netlink {
            if netlink_port(thread, ptr, len)? != 0 {
                return Err(Errno::EOPNOTSUPP);
            }
            return Ok(Self::Ip(None));
        }
        Ok(Self::Ip(Some(address(thread, ptr, len)?)))
    }
    fn send(&self, s: &dyn Socket, data: &[u8], flags: u64) -> KResult<usize> {
        match self {
            Self::Ip(dst) => write_socket(s, data, *dst, flags),
            Self::Unix(dst) => s
                .as_any_ref()
                .downcast_ref::<UnixSocket>()
                .ok_or(Errno::EINVAL)?
                .send_to(data, Some(dst)),
        }
    }
    fn subscribe(&self, s: &dyn Socket, poller: &Poller) {
        match self {
            Self::Ip(_) => s.subscribe(PollEvents::OUT.bits(), poller),
            Self::Unix(dst) => dst.subscribe(poller),
        }
    }
}

enum Source {
    Ip(Option<SocketAddr>),
    Unix(Option<Arc<[u8]>>),
    Kernel,
}
impl Source {
    fn receive(s: &dyn Socket, buf: &mut [u8], flags: u64) -> KResult<(usize, Self)> {
        if let Some(local) = s.as_any_ref().downcast_ref::<UnixSocket>() {
            return local
                .receive(buf, flags)
                .map(|(n, addr)| (n, Self::Unix(addr)));
        }
        if let Some(route) = s.as_any_ref().downcast_ref::<RouteSocket>() {
            return route.receive(buf, flags).map(|n| (n, Self::Kernel));
        }
        s.read(buf).map(|(n, addr)| (n, Self::Ip(addr)))
    }
    fn output(self, thread: &Arc<Thread>, ptr: u64, len: u64) -> KResult<()> {
        match self {
            Self::Ip(Some(addr)) => put_addr(thread, ptr, len, addr),
            Self::Unix(Some(addr)) => output(thread, ptr, len, &addr, true),
            Self::Kernel => output(thread, ptr, len, &netlink::address(0), true),
            _ => super::write_user_record(thread, len, 0u32).map(|_| ()),
        }
    }
}

fn output(thread: &Arc<Thread>, ptr: u64, len: u64, bytes: &[u8], full_len: bool) -> KResult<()> {
    let len = thread.vm().lock().get_mut_ptr::<u32>(len)?;
    let n = bytes.len().min(unsafe { len.read()? } as usize);
    if n != 0 {
        let dst = thread.vm().lock().get_mut_slice::<u8>(ptr, n)?;
        dst.copy_from_slice(&bytes[..n]);
    }
    unsafe { len.write(if full_len { bytes.len() } else { n } as u32) }
}

fn put_addr(thread: &Arc<Thread>, ptr: u64, len: u64, addr: SocketAddr) -> KResult<()> {
    let SocketAddr::V4(v4) = addr else {
        return Err(Errno::EINVAL);
    };
    let mut bytes = [0; 16];
    bytes[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    bytes[2..4].copy_from_slice(&v4.port().to_be_bytes());
    bytes[4..8].copy_from_slice(&v4.ip().octets());
    output(thread, ptr, len, &bytes, true)
}

/// `socket()` creates an endpoint for communication and returns a file descriptor that refers to that endpoint.
/// The file descriptor returned by a successful call will be the lowest-numbered file descriptor not currently
/// open for the process.
pub fn sys_socket(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    // The domain argument specifies a communication domain; this
    // selects the protocol family which will be used for communication.
    let domain = syscall_registers[0];
    // The socket has the indicated type, which specifies the
    // communication semantics.
    let ty = syscall_registers[1];
    // The protocol specifies a particular protocol to be used with the
    // socket.
    let protocol = syscall_registers[2];

    if ty & !(0x80000 | 0x800 | 15) != 0 {
        return Err(Errno::EINVAL);
    }
    let socket_type = SocketType::from((ty & 15) as u8);
    let ipproto_type = IpProto::from((protocol & 0xff) as u8);

    let ns = thread.parent.lock().creds.net_ns.clone();
    let mut socket: Box<dyn Socket> = match domain {
        AF_UNIX => {
            if !matches!(protocol, 0 | AF_UNIX) {
                return Err(Errno::EPROTONOSUPPORT);
            }
            let kind = (ty & 15) as u32;
            if !matches!(kind, 1 | 2 | 5) {
                return Err(Errno::ESOCKTNOSUPPORT);
            }
            Box::new(UnixSocket::new(kind, ns.id()))
        }
        AF_NETLINK => {
            if protocol != 0 {
                return Err(Errno::EPROTONOSUPPORT);
            }
            if !matches!(socket_type, SocketType::SockRaw | SocketType::SockDgram) {
                return Err(Errno::ESOCKTNOSUPPORT);
            }
            Box::new(RouteSocket::new(
                thread.pid_ns.local(thread.parent.lock().process_id) as u32,
                socket_type,
                ns,
            ))
        }
        AF_INET => match socket_type {
            SocketType::SockStream => Box::new(TcpStream::new(ns)),

            SocketType::SockDgram if protocol == IpProto::IpprotoIcmp as u64 => {
                Box::new(RawSocket::echo(false, ns)?)
            }
            SocketType::SockDgram => Box::new(UdpStream::new(ns)),
            // BusyBox uses the raw ABI even for an ordinary ping. Give
            // unprivileged callers only the filtered echo endpoint.
            SocketType::SockRaw if ns.isolated() || !thread.capable(cap::NET_RAW) => {
                if protocol != IpProto::IpprotoIcmp as u64 {
                    return Err(Errno::EPERM);
                }
                Box::new(RawSocket::echo(true, ns)?)
            }
            SocketType::SockRaw => {
                Box::new(RawSocket::new(IpProtocol::from(ipproto_type as u8), ns))
            }
            SocketType::Unknown => return Err(Errno::EINVAL),
        },

        _ => return Err(Errno::EAFNOSUPPORT),
    };

    socket.set_cloexec(ty & 0x80000 != 0);
    if ty & 0x800 != 0 {
        socket.set_nonblocking(true)?;
    }
    let socket_fd = thread.parent.lock().add_file(FileObject::Socket(socket))?;
    Ok(socket_fd as _)
}

pub async fn sys_connect(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let mut s = socket(thread, r[0])?;
    if let Some(local) = s.as_any_ref().downcast_ref::<UnixSocket>() {
        let target = unix_target(thread, local, r[1], r[2])?;
        let subscribe = |poller: &Poller| target.subscribe(poller);
        return retry_on(&*s, 0, true, subscribe, || local.connect_to(&target))
            .await
            .map(|_| 0);
    }
    if s.ty() == crate::net::SocketType::Netlink {
        return if netlink_port(thread, r[1], r[2])? == 0 {
            Ok(0)
        } else {
            Err(Errno::EOPNOTSUPP)
        };
    }
    let addr = address(thread, r[1], r[2])?;
    match s.connect(addr) {
        Err(Errno::EINPROGRESS) if !s.nonblocking() => {}
        result => return result.map(|_| 0),
    }
    let tcp = s
        .as_any_ref()
        .downcast_ref::<TcpStream>()
        .ok_or(Errno::EINVAL)?;
    loop {
        match tcp.finish_connect() {
            Err(Errno::EAGAIN) => wait_for_interrupt().await,
            result => return result.map(|_| 0),
        }
    }
}

pub fn sys_bind(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    if let Some(local) = s.as_any_ref().downcast_ref::<UnixSocket>() {
        return bind_unix(thread, local, unix_address(thread, r[1], r[2])?).map(|_| 0);
    }
    if let Some(route) = s.as_any_ref().downcast_ref::<RouteSocket>() {
        return route
            .bind_port(netlink_port(thread, r[1], r[2])?)
            .map(|_| 0);
    }
    let addr = address(thread, r[1], r[2])?;
    if (1..1024).contains(&addr.port()) && !thread.capable(cap::NET_BIND_SERVICE) {
        return Err(Errno::EACCES);
    }
    thread.files.update(r[0], |file| {
        let FileObject::Socket(s) = file else {
            return Err(Errno::ENOTSOCK);
        };
        s.bind(addr).map(|_| 0)
    })
}

pub fn sys_listen(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    socket(thread, r[0])?.listen(r[1] as usize).map(|_| 0)
}

pub async fn sys_accept4(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    if r[3] & !(0x800 | 0x80000) != 0 {
        return Err(Errno::EINVAL);
    }
    let s = socket(thread, r[0])?;
    let mut child = retry(&*s, 0, false, || {
        if let Some(local) = s.as_any_ref().downcast_ref::<UnixSocket>() {
            local.accept()
        } else {
            s.as_any_ref()
                .downcast_ref::<TcpStream>()
                .ok_or(Errno::EOPNOTSUPP)?
                .accept()
        }
    })
    .await?;
    child.set_cloexec(r[3] & 0x80000 != 0);
    child.set_nonblocking(r[3] & 0x800 != 0)?;
    if r[1] != 0 {
        if let Some(local) = child.as_any_ref().downcast_ref::<UnixSocket>() {
            output(thread, r[1], r[2], &local.name(true)?, true)?;
        } else {
            put_addr(
                thread,
                r[1],
                r[2],
                child.peer_addr().ok_or(Errno::ENOTCONN)?,
            )?;
        }
    }
    thread
        .parent
        .lock()
        .add_file(FileObject::Socket(child))
        .map(|fd| fd as usize)
}

pub async fn sys_accept(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    mut r: Regs,
) -> KResult<usize> {
    r[3] = 0;
    sys_accept4(thread, ctx, r).await
}

pub fn sys_shutdown(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    socket(thread, r[0])?
        .shutdown(Shutdown::try_from(r[1]).map_err(|_| Errno::EINVAL)?)
        .map(|_| 0)
}

pub fn sys_setsockopt(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    if r[4] == 0 || r[4] > 4096 {
        return Err(Errno::EINVAL);
    }
    let bytes = thread.vm().lock().get_slice::<u8>(r[3], r[4] as usize)?;
    let value = bytes.to_vec();
    thread.files.update(r[0], |file| {
        let FileObject::Socket(s) = file else {
            return Err(Errno::ENOTSOCK);
        };
        if (r[1], r[2]) == (0, 2) {
            // IPPROTO_IP, IP_TTL
            if let Some(raw) = s.as_any_mut().downcast_mut::<RawSocket>() {
                return raw.set_ttl(&value).map(|_| 0);
            }
        }
        if (r[1], r[2]) == (SOL_SOCKET, SO_TYPE) {
            return Err(Errno::ENOPROTOOPT);
        }
        if s.ty() == crate::net::SocketType::Unix && r[1] != SOL_SOCKET {
            return Err(Errno::ENOPROTOOPT);
        }
        s.setsockopt(SocketOptions::from(r[2]), value).map(|_| 0)
    })
}

pub fn sys_getsockopt(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    // Option 3 is also IP_HDRINCL at the IP level.
    if (r[1], r[2]) == (SOL_SOCKET, SO_TYPE) {
        return output(thread, r[3], r[4], &s.kind().to_ne_bytes(), false).map(|_| 0);
    }
    let bytes = if let Some(local) = s.as_any_ref().downcast_ref::<UnixSocket>() {
        if r[1] != SOL_SOCKET {
            return Err(Errno::ENOPROTOOPT);
        }
        match r[2] {
            17 => {
                let [pid, uid, gid] = local.peer_credentials();
                let p = thread.parent.lock();
                [
                    thread.pid_ns.local(pid as u64) as u32,
                    p.creds.visible(uid, false),
                    p.creds.visible(gid, true),
                ]
                .into_iter()
                .flat_map(u32::to_ne_bytes)
                .collect()
            } // SO_PEERCRED
            39 => (AF_UNIX as i32).to_ne_bytes().to_vec(), // SO_DOMAIN
            _ => s.getsockopt(SocketOptions::from(r[2]))?,
        }
    } else {
        s.getsockopt(SocketOptions::from(r[2]))?
    };
    output(thread, r[3], r[4], &bytes, false).map(|_| 0)
}

pub fn sys_getpeername(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    if let Some(local) = s.as_any_ref().downcast_ref::<UnixSocket>() {
        return output(thread, r[1], r[2], &local.name(true)?, true).map(|_| 0);
    }
    if s.ty() == crate::net::SocketType::Netlink {
        let addr = netlink::address(0);
        return output(thread, r[1], r[2], &addr, true).map(|_| 0);
    }
    let addr = s.peer_addr().ok_or(Errno::ENOTCONN)?;
    put_addr(thread, r[1], r[2], addr).map(|_| 0)
}

pub fn sys_getsockname(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    if let Some(local) = s.as_any_ref().downcast_ref::<UnixSocket>() {
        return output(thread, r[1], r[2], &local.name(false)?, true).map(|_| 0);
    }
    if let Some(route) = s.as_any_ref().downcast_ref::<RouteSocket>() {
        let addr = route.local();
        return output(thread, r[1], r[2], &addr, true).map(|_| 0);
    }
    let addr = s.addr().unwrap_or((Ipv4Addr::UNSPECIFIED, 0).into());
    put_addr(thread, r[1], r[2], addr).map(|_| 0)
}

pub async fn sys_sendto(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    let dst = Destination::parse(thread, &*s, r[4], r[5])?;
    let subscribe = |poller: &Poller| dst.subscribe(&*s, poller);
    retry_on(&*s, r[3], true, subscribe, || {
        let data = if r[2] == 0 {
            &[]
        } else {
            thread.vm().lock().get_slice::<u8>(r[1], r[2] as usize)?
        };
        dst.send(&*s, data, r[3])
    })
    .await
}

pub async fn sys_recvfrom(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    let (n, peer) = retry(&*s, r[3], false, || {
        let buf = if r[2] == 0 {
            &mut []
        } else {
            thread
                .vm()
                .lock()
                .get_mut_slice::<u8>(r[1], r[2] as usize)?
        };
        Source::receive(&*s, buf, r[3])
    })
    .await?;
    if r[4] != 0 {
        peer.output(thread, r[4], r[5])?;
    }
    Ok(n)
}

fn message(thread: &Arc<Thread>, ptr: u64) -> KResult<(u64, u64, u64, usize, u64, u64)> {
    let ptr = thread.vm().lock().get_ptr::<MsgHdr>(ptr)?;
    let msg = unsafe { ptr.read()? };
    if msg.msg_iovlen > 1024 {
        return Err(Errno::EINVAL);
    }
    Ok((
        msg.msg_name as u64,
        msg.msg_namelen as u64,
        msg.msg_iov as u64,
        msg.msg_iovlen as usize,
        msg.msg_control,
        msg.msg_controllen,
    ))
}

// Linux x86-64 cmsghdr is 16 bytes, 8-byte aligned.
const SCM_MAX_FD: usize = 253;
fn send_rights(thread: &Thread, ptr: u64, len: u64) -> KResult<Rights> {
    if !(16..=16384).contains(&len) {
        return Err(Errno::EINVAL);
    }
    let bytes = thread.vm().lock().get_slice::<u8>(ptr, len as usize)?;
    let mut ids = Vec::new();
    let mut pos = 0;
    while pos + 16 <= bytes.len() {
        let c = &bytes[pos..];
        let size = usize::from_ne_bytes(c[..8].try_into().unwrap());
        if size < 16 || size > c.len() || size % 4 != 0 {
            return Err(Errno::EINVAL);
        }
        if c[8..12] != 1i32.to_ne_bytes() || c[12..16] != 1i32.to_ne_bytes() {
            return Err(Errno::EOPNOTSUPP);
        }
        if ids.len() + (size - 16) / 4 > SCM_MAX_FD {
            return Err(Errno::EINVAL);
        }
        ids.extend(
            c[16..size]
                .chunks_exact(4)
                .map(|word| u32::from_ne_bytes(word.try_into().unwrap())),
        );
        pos += size.next_multiple_of(8);
    }
    if ids.is_empty() {
        return Err(Errno::EINVAL);
    }
    let mut files = Vec::new();
    let table = thread.files.read();
    for id in ids {
        let file = table.get(&(id as u64)).ok_or(Errno::EBADF)?;
        // Do not create descriptor cycles until Unix socket GC is available.
        if matches!(file,FileObject::Socket(s) if s.ty()==crate::net::SocketType::Unix) {
            return Err(Errno::EOPNOTSUPP);
        }
        files.push(file.dup(0)?);
    }
    Ok(files.into())
}
fn receive_rights(
    thread: &Thread,
    ptr: u64,
    len: u64,
    files: &Rights,
    flags: u64,
) -> KResult<(u64, bool)> {
    let capacity = files.len().min((len as usize).saturating_sub(16) / 4);
    if capacity == 0 || ptr == 0 {
        return Ok((0, true));
    }
    let size = (16 + 4 * capacity).next_multiple_of(8).min(len as usize);
    let bytes = thread.vm().lock().get_mut_slice::<u8>(ptr, size)?;
    let mut process = thread.parent.lock();
    let ids: Vec<_> = process.free_fds(0).take(capacity).collect();
    if ids.is_empty() {
        return Ok((0, true));
    }
    let pass = files
        .iter()
        .take(ids.len())
        .map(|f| f.dup(flags & 0x40000000))
        .collect::<KResult<Vec<_>>>()?;
    let actual = 16 + 4 * ids.len();
    let used = actual.next_multiple_of(8).min(size);
    bytes[..8].copy_from_slice(&actual.to_ne_bytes());
    bytes[8..12].copy_from_slice(&1i32.to_ne_bytes());
    bytes[12..16].copy_from_slice(&1i32.to_ne_bytes());
    for (chunk, &id) in bytes[16..actual].chunks_exact_mut(4).zip(&ids) {
        chunk.copy_from_slice(&(id as i32).to_ne_bytes());
    }
    bytes[actual..used].fill(0);
    let truncated = ids.len() < files.len();
    for (id, file) in ids.into_iter().zip(pass) {
        process.install_fd(id, file);
    }
    Ok((used as u64, truncated))
}
pub async fn sys_sendmsg(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    let (ptr, len, iov, count, control, ancillary) = message(thread, r[1])?;
    let rights = if ancillary != 0 && s.ty() == crate::net::SocketType::Unix {
        Some(send_rights(thread, control, ancillary)?)
    } else {
        None
    };
    let dst = Destination::parse(thread, &*s, ptr, len)?;
    let data = IoVec::get_all_iovecs(thread, iov as _, count)?.concat();
    let subscribe = |poller: &Poller| dst.subscribe(&*s, poller);
    if let Some(files) = rights {
        let local = s
            .as_any_ref()
            .downcast_ref::<UnixSocket>()
            .ok_or(Errno::EINVAL)?;
        let peer = match &dst {
            Destination::Unix(peer) => Some(peer),
            _ => None,
        };
        return retry_on(&*s, r[2], true, subscribe, || {
            local.send_msg(&data, peer, Some(&files))
        })
        .await;
    }
    retry_on(&*s, r[2], true, subscribe, || dst.send(&*s, &data, r[2])).await
}

pub async fn sys_recvmsg(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    let (ptr, _, iov, count, control, capacity) = message(thread, r[1])?;
    if count == 0 {
        return Ok(0);
    }
    let iovs = thread.vm().lock().get_slice::<IoVec>(iov, count)?;
    let cap = iovs.iter().fold(0usize, |n, v| n.saturating_add(v.iov_len));
    let local = s.as_any_ref().downcast_ref::<UnixSocket>();
    let limit = if local.is_some() {
        crate::net::unix::CAPACITY
    } else {
        crate::net::RECVBUF_LEN
    };
    let mut buf = alloc::vec![0;cap.min(limit)];
    const MSG_TRUNC: u64 = 0x20;
    let (n, peer, rights) = retry(&*s, r[2], false, || {
        if let Some(local) = local {
            return local
                .receive_msg(&mut buf, r[2] | MSG_TRUNC)
                .map(|(n, a, f)| (n, Source::Unix(a), f));
        }
        Source::receive(&*s, &mut buf, r[2] | MSG_TRUNC).map(|(n, a)| (n, a, None))
    })
    .await?;
    if ptr != 0 {
        peer.output(
            thread,
            ptr,
            r[1] + core::mem::offset_of!(MsgHdr, msg_namelen) as u64,
        )?;
    }
    let headers = thread.vm().lock().get_mut_slice::<MsgHdr>(r[1], 1)?;
    let copied = IoVec::write_all_iovecs(thread, iov as _, count, &buf[..n.min(buf.len())])?;
    let (used, truncated) = if let Some(files) = rights {
        receive_rights(thread, control, capacity, &files, r[2])?
    } else {
        (0, false)
    };
    let header = &mut headers[0];
    header.msg_controllen = used;
    if ptr == 0 {
        header.msg_namelen = 0;
    }
    header.msg_flags = if n > buf.len() { MSG_TRUNC as u32 } else { 0 };
    if truncated {
        header.msg_flags |= 8;
    } // MSG_CTRUNC
    Ok(if r[2] & MSG_TRUNC != 0 { n } else { copied })
}

pub(crate) fn write_socket(
    socket: &dyn Socket,
    data: &[u8],
    dst: Option<SocketAddr>,
    flags: u64,
) -> KResult<usize> {
    const MSG_NOSIGNAL: u64 = 0x4000;
    let result = socket.write(data, dst);
    if result == Err(Errno::EPIPE) && flags & MSG_NOSIGNAL == 0 {
        use crate::signal::{send_signal, SigInfo, Signal};
        let thread = crate::process::thread::current()?;
        send_signal(
            thread.parent.clone(),
            thread.id() as i64,
            SigInfo::new(Signal::SIGPIPE as i32, 0),
        );
    }
    result
}

pub fn sys_socketpair(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    const NONBLOCK: u32 = 0x800;
    const CLOEXEC: u32 = 0x80000;
    if r[0] != AF_UNIX {
        return Err(Errno::EAFNOSUPPORT);
    }
    if !matches!(r[2], 0 | AF_UNIX) {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let flags = r[1] as u32;
    if flags & !(NONBLOCK | CLOEXEC | 15) != 0 {
        return Err(Errno::EINVAL);
    }
    let kind = flags & 15;
    if !matches!(kind, 1 | 2 | 5) {
        return Err(Errno::ESOCKTNOSUPPORT);
    }
    let inode = crate::fs::INODE_COUNT.fetch_add(2, core::sync::atomic::Ordering::Relaxed);
    let ends = UnixSocket::pair(
        kind,
        flags & NONBLOCK != 0,
        flags & CLOEXEC != 0,
        inode as usize,
    )?;
    let mut process = thread.parent.lock();
    let fds = super::pair_fds(&process, thread, r[3])?;
    for (end, fd) in ends.into_iter().zip(fds) {
        process.install_fd(fd, FileObject::Socket(Box::new(end)));
    }
    Ok(0)
}
