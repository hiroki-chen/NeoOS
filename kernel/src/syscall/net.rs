//! Networking syscall interfaces.

use crate::{net::retry, process::scheduler::wait_for_interrupt};
use core::net::{Ipv4Addr, SocketAddr};

use alloc::{boxed::Box, sync::Arc};
use smoltcp::wire::IpProtocol;

use crate::{
    arch::{interrupt::SYSCALL_REGS_NUM, io::IoVec},
    error::{Errno, KResult},
    fs::file::FileObject,
    net::{unix::UnixSocket, RawSocket, Shutdown, Socket, TcpStream, UdpStream},
    process::thread::{Thread, ThreadContext},
    sys::{IpProto, MsgHdr, SockAddr, SocketOptions, SocketType, AF_INET, AF_UNIX},
};

type Regs = [u64; SYSCALL_REGS_NUM];

fn socket(thread: &Arc<Thread>, fd: u64) -> KResult<Box<dyn Socket>> {
    match thread.parent.lock().get_fd_ref(fd)? {
        FileObject::Socket(s) => Ok(s.clone()),
        _ => Err(Errno::ENOTSOCK),
    }
}

fn address(thread: &Arc<Thread>, ptr: u64, len: u64) -> KResult<SocketAddr> {
    if len < core::mem::size_of::<SockAddr>() as u64 {
        return Err(Errno::EINVAL);
    }
    let addr = unsafe { thread.vm().lock().get_ptr::<SockAddr>(ptr)?.read()? };
    if addr.sa_family as u64 != AF_INET {
        return Err(Errno::EINVAL);
    }
    Ok(addr.to_core_sockaddr())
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

    // FIXME: We assume they are valid for the time being.
    let socket_type = SocketType::from((ty & 0xff) as u8);
    let ipproto_type = IpProto::from((protocol & 0xff) as u8);

    let mut socket: Box<dyn Socket> = match domain {
        AF_UNIX => return Err(Errno::EAFNOSUPPORT),
        AF_INET => match socket_type {
            SocketType::SockStream => Box::new(TcpStream::new()),
            SocketType::SockDgram if protocol == IpProto::IpprotoIcmp as u64 => {
                Box::new(RawSocket::echo(false)?)
            }
            SocketType::SockDgram => Box::new(UdpStream::new()),
            // BusyBox uses the raw ABI even for an ordinary ping. Give
            // unprivileged callers only the filtered echo endpoint.
            SocketType::SockRaw if !thread.parent.lock().creds.root() => {
                if protocol != IpProto::IpprotoIcmp as u64 {
                    return Err(Errno::EPERM);
                }
                Box::new(RawSocket::echo(true)?)
            }
            SocketType::SockRaw => Box::new(RawSocket::new(IpProtocol::from(ipproto_type as u8))),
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
    let addr = address(thread, r[1], r[2])?;
    let s = {
        let mut proc = thread.parent.lock();
        let FileObject::Socket(s) = proc.get_fd(r[0])? else {
            return Err(Errno::ENOTSOCK);
        };
        match s.connect(addr) {
            Err(Errno::EINPROGRESS) if !s.nonblocking() => s.clone(),
            result => return result.map(|_| 0),
        }
    };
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
    let addr = address(thread, r[1], r[2])?;
    let mut proc = thread.parent.lock();
    if (1..1024).contains(&addr.port()) && !proc.creds.root() {
        return Err(Errno::EACCES);
    }
    let FileObject::Socket(s) = proc.get_fd(r[0])? else {
        return Err(Errno::ENOTSOCK);
    };
    s.bind(addr).map(|_| 0)
}

pub fn sys_listen(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    socket(thread, r[0])?.listen(r[1] as usize).map(|_| 0)
}

pub async fn sys_accept4(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    if r[3] & !(0x800 | 0x80000) != 0 {
        return Err(Errno::EINVAL);
    }
    let s = socket(thread, r[0])?;
    let tcp = s
        .as_any_ref()
        .downcast_ref::<TcpStream>()
        .ok_or(Errno::EOPNOTSUPP)?;
    let mut child = retry(&*s, 0, false, || tcp.accept()).await?;
    child.set_cloexec(r[3] & 0x80000 != 0);
    child.set_nonblocking(r[3] & 0x800 != 0)?;
    if r[1] != 0 {
        put_addr(
            thread,
            r[1],
            r[2],
            child.peer_addr().ok_or(Errno::ENOTCONN)?,
        )?;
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
    let value = thread
        .vm()
        .lock()
        .get_slice::<u8>(r[3], r[4] as usize)?
        .to_vec();
    let mut proc = thread.parent.lock();
    let FileObject::Socket(s) = proc.get_fd(r[0])? else {
        return Err(Errno::ENOTSOCK);
    };
    if (r[1], r[2]) == (0, 2) {
        // IPPROTO_IP, IP_TTL
        if let Some(raw) = s.as_any_mut().downcast_mut::<RawSocket>() {
            return raw.set_ttl(&value).map(|_| 0);
        }
    }
    s.setsockopt(SocketOptions::from(r[2]), value).map(|_| 0)
}

pub fn sys_getsockopt(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    let bytes = if let Some(local) = s.as_any_ref().downcast_ref::<UnixSocket>() {
        if r[1] != 1 {
            return Err(Errno::ENOPROTOOPT);
        }
        match r[2] {
            3 => local.kind().to_ne_bytes().to_vec(),      // SO_TYPE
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
    if s.ty() == crate::net::SocketType::Unix {
        return output(thread, r[1], r[2], &(AF_UNIX as u16).to_ne_bytes(), true).map(|_| 0);
    }
    let addr = s.peer_addr().ok_or(Errno::ENOTCONN)?;
    put_addr(thread, r[1], r[2], addr).map(|_| 0)
}

pub fn sys_getsockname(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    if s.ty() == crate::net::SocketType::Unix {
        return output(thread, r[1], r[2], &(AF_UNIX as u16).to_ne_bytes(), true).map(|_| 0);
    }
    let addr = s.addr().unwrap_or((Ipv4Addr::UNSPECIFIED, 0).into());
    put_addr(thread, r[1], r[2], addr).map(|_| 0)
}

pub async fn sys_sendto(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    let dst = if r[4] == 0 {
        None
    } else {
        Some(address(thread, r[4], r[5])?)
    };
    retry(&*s, r[3], true, || {
        let data = if r[2] == 0 {
            &[]
        } else {
            thread.vm().lock().get_slice::<u8>(r[1], r[2] as usize)?
        };
        write_socket(&*s, data, dst, r[3])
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
        if let Some(local) = s.as_any_ref().downcast_ref::<UnixSocket>() {
            return local.receive(buf, r[3]).map(|n| (n, None));
        }
        s.read(buf)
    })
    .await?;
    if r[4] != 0 {
        if s.ty() == crate::net::SocketType::Unix {
            super::write_user_record(thread, r[5], 0u32)?;
        } else if let Some(addr) = peer {
            put_addr(thread, r[4], r[5], addr)?;
        }
    }
    Ok(n)
}

fn message(thread: &Arc<Thread>, ptr: u64) -> KResult<(u64, u64, u64, usize, u64)> {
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
        msg.msg_controllen,
    ))
}

pub async fn sys_sendmsg(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    let (ptr, len, iov, count, ancillary) = message(thread, r[1])?;
    if ancillary != 0 && s.ty() == crate::net::SocketType::Unix {
        // Never report successful descriptor passing if SCM_RIGHTS was ignored.
        return Err(Errno::EOPNOTSUPP);
    }
    let dst = if ptr == 0 {
        None
    } else {
        Some(address(thread, ptr, len)?)
    };
    let data = IoVec::get_all_iovecs(thread, iov as _, count)?.concat();
    retry(&*s, r[2], true, || write_socket(&*s, &data, dst, r[2])).await
}

pub async fn sys_recvmsg(thread: &Arc<Thread>, _: &mut ThreadContext, r: Regs) -> KResult<usize> {
    let s = socket(thread, r[0])?;
    let (ptr, _, iov, count, _) = message(thread, r[1])?;
    if count == 0 {
        return Ok(0);
    }
    let cap = thread
        .vm()
        .lock()
        .get_slice::<IoVec>(iov, count)?
        .iter()
        .fold(0usize, |n, v| n.saturating_add(v.iov_len));
    let local = s.as_any_ref().downcast_ref::<UnixSocket>();
    let limit = if local.is_some() {
        crate::net::unix::CAPACITY
    } else {
        crate::net::RECVBUF_LEN
    };
    let mut buf = alloc::vec![0;cap.min(limit)];
    const MSG_TRUNC: u64 = 0x20;
    let (n, peer) = retry(&*s, r[2], false, || {
        if let Some(local) = local {
            return local.receive(&mut buf, r[2] | MSG_TRUNC).map(|n| (n, None));
        }
        s.read(&mut buf)
    })
    .await?;
    if ptr != 0 {
        if let Some(addr) = peer {
            put_addr(
                thread,
                ptr,
                r[1] + core::mem::offset_of!(MsgHdr, msg_namelen) as u64,
                addr,
            )?;
        }
    }
    let header = &mut thread.vm().lock().get_mut_slice::<MsgHdr>(r[1], 1)?[0];
    header.msg_controllen = 0;
    if local.is_some() {
        header.msg_namelen = 0;
    }
    header.msg_flags = if n > buf.len() { MSG_TRUNC as u32 } else { 0 };
    let copied = IoVec::write_all_iovecs(thread, iov as _, count, &buf[..n.min(buf.len())])?;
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
            thread.id as i64,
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
    if r[2] != 0 {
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
    );
    let mut process = thread.parent.lock();
    let fds = super::pair_fds(&process, thread, r[3])?;
    for (end, fd) in ends.into_iter().zip(fds) {
        process.install_fd(fd, FileObject::Socket(Box::new(end)));
    }
    Ok(0)
}
