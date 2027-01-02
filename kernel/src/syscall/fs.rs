//! Filesystem related system calls.

use crate::process::{
    capabilities as cap,
    credentials::{Credentials, EXEC, READ, WRITE},
    poller::{wait, Poller},
    Process,
};
use crate::vfs::{
    Change, Create, Cursor, FileType as Kind, FsInfo, Inode, Opened, Patch, Seek, Timestamp,
};
use crate::{
    arch::interrupt::timer::monotonic, process::scheduler::wait_for_interrupt, sys::FcntlCommand,
};
use alloc::{string::String, sync::Arc, vec, vec::Vec};
use bitflags::bitflags;
use core::time::Duration;

use crate::{
    arch::{interrupt::SYSCALL_REGS_NUM, io::IoVec, PAGE_SIZE, QWORD_LEN},
    error::{Errno, KResult},
    fs::{
        epoll::EpollInstance,
        eventfd,
        file::{do_dup, File, FileObject, FileOpenOption, OpenContext, OpenFile},
        mount::{self, writable},
        pipe,
        tmpfs::{self, seal},
        AT_FDCWD,
    },
    process::thread::{Thread, ThreadContext},
    sys::{
        Dirent, DirentType, EpollEvent, EpollFlags, EpollOp, PollEvents, Pollfd, Stat, StatFs,
        Statx, AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW, SEEK_CUR, SEEK_END, SEEK_SET,
    },
    utils::{modified, ptr::Ptr, split_path, NAMESPACE_CHANGES},
};

bitflags! {
    #[derive(Default)]
    pub struct Oflags: u64 {
        const O_RDONLY = 0x0;
        const O_WRONLY = 0x1;
        const O_RDWR   = 0x2;
        const O_CREATE = 1 << 6;
        /// error if CREATE and the file exists
        const EXCLUSIVE = 1 << 7;
        const NOCTTY = 1 << 8;
        /// truncate file upon open
        const TRUNCATE = 1 << 9;
        /// append on each write
        const APPEND = 1 << 10;
        const NONBLOCK = 1 << 11;
        // Linux O_SYNC includes O_DSYNC. Both publish the entire journal.
        const DSYNC = 1 << 12;
        const SYNC = (1 << 20) | (1 << 12);
        const DIRECT = 1 << 14;
        const DIRECTORY = 1 << 16;
        const NOFOLLOW = 1 << 17;
        /// close on exec
        const CLOEXEC = 1 << 19;
        const PATH = 1<<21;
    }
}

impl Oflags {
    pub fn to_open_options(&self) -> FileOpenOption {
        let mut file_option = FileOpenOption::default();
        if self.contains(Oflags::PATH) {
            return file_option;
        }

        if self.contains(Oflags::APPEND) {
            file_option |= FileOpenOption::APPEND;
        }

        file_option.set(
            FileOpenOption::NON_BLOCKING,
            self.contains(Oflags::NONBLOCK),
        );
        file_option.set(FileOpenOption::DSYNC, self.contains(Oflags::DSYNC));
        file_option.set(FileOpenOption::SYNC, self.contains(Oflags::SYNC));
        file_option.set(FileOpenOption::DIRECT, self.contains(Oflags::DIRECT));
        // O_RDONLY is zero, so contains(O_RDONLY) is true for every access mode.
        if !self.contains(Oflags::O_WRONLY) {
            file_option |= FileOpenOption::READ;
        }

        if self.contains(Oflags::O_WRONLY) || self.contains(Oflags::O_RDWR) {
            file_option |= FileOpenOption::WRITE;
        }

        file_option
    }
}

fn deadline(timeout: u64) -> Option<Duration> {
    let ms = timeout as i32;
    // A timeout measured from the previous scheduler tick can expire
    // almost 10 ms early relative to the caller's CLOCK_MONOTONIC.
    (ms >= 0).then(|| monotonic() + Duration::from_millis(ms as u64))
}

pub(crate) fn readiness(process: &crate::process::Process, file: &FileObject, events: u16) -> u16 {
    let (status, hung_up) = match file {
        FileObject::Epoll(e) => {
            return if e.readable(process) {
                events & PollEvents::IN.bits()
            } else {
                0
            }
        }
        FileObject::File(file) if file.path_only() => return PollEvents::ERR.bits(),
        FileObject::File(file) => file.io.readiness(process),
        FileObject::Socket(socket) => match socket.poll() {
            Ok(status) => (status, socket.hangup()),
            Err(_) => return PollEvents::ERR.bits(),
        },
    };
    let mut mask = crate::sys::poll_mask(events, status, hung_up);
    if events & PollEvents::RDHUP.bits() != 0
        && matches!(file, FileObject::Socket(s) if s.read_shutdown())
    {
        mask |= PollEvents::RDHUP.bits();
    }
    mask
}

/// Wake the poller on any change that could add to the result of
/// `readiness` for these events.
pub(crate) fn subscribe(
    process: &crate::process::Process,
    file: &FileObject,
    events: u16,
    poller: &Poller,
) {
    match file {
        FileObject::Epoll(e) => e.subscribe(process, poller),
        FileObject::Socket(s) => s.subscribe(events, poller),
        FileObject::File(f) => f.io.subscribe(process, events, poller),
    }
}

/// Upon successful completion, lseek() returns the resulting offset location as measured in bytes from the beginning of the
/// file. On error, the value (off_t) -1 is returned and errno is set to indicate the error.
pub fn sys_lseek(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let fd = syscall_registers[0];
    let offset = syscall_registers[1];
    let whence = syscall_registers[2];

    if let FileObject::File(file) = thread.files.pin(fd)? {
        let position = match whence {
            // The file offset is set to `offset` bytes.
            SEEK_SET => Seek::Start(offset as _),
            // The file offset is set to its current location plus `offset` bytes.
            SEEK_CUR => Seek::Cur(offset as _),
            // The file offset is set to the size of the file plus `offset` bytes.
            SEEK_END => Seek::End(offset as _),
            _ => return Err(Errno::EINVAL),
        };

        file.seek(position)
    } else {
        Err(Errno::ESPIPE)
    }
}

/// The dup() system call allocates a new file descriptor that refers to the same open file description as the descriptor
/// oldfd
pub fn sys_dup2(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let oldfd = syscall_registers[0];
    let newfd = syscall_registers[1];

    do_dup(thread, oldfd, newfd, None)
}

pub fn sys_dup3(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let oldfd = syscall_registers[0];
    let newfd = syscall_registers[1];
    let flags = syscall_registers[2];

    if oldfd == newfd {
        return Err(Errno::EINVAL);
    }

    do_dup(thread, oldfd, newfd, Some(flags))
}

/// A filename can live on a demand-paged executable mapping. Validate each
/// page separately and release the VM lock before touching the bytes, since
/// the page-fault handler needs the same lock to bring the page in.
pub(super) fn read_path(thread: &Thread, mut addr: u64) -> KResult<String> {
    const PATH_MAX: usize = 4096;
    let mut bytes = Vec::new();
    while bytes.len() < PATH_MAX {
        let n = (PAGE_SIZE - addr as usize % PAGE_SIZE).min(PATH_MAX - bytes.len());
        let end = addr.checked_add(n as u64).ok_or(Errno::EFAULT)?;
        if addr == 0 || end > 1 << 47 {
            return Err(Errno::EFAULT);
        }
        let page = thread
            .vm()
            .lock()
            .get_slice::<u8>(addr, n)
            .map_err(|_| Errno::EFAULT)?;
        if let Some(len) = page.iter().position(|&b| b == 0) {
            bytes.extend_from_slice(&page[..len]);
            return String::from_utf8(bytes).map_err(|_| Errno::EFAULT);
        }
        bytes.extend_from_slice(page);
        addr = end;
    }
    Err(Errno::ENAMETOOLONG)
}

pub async fn sys_open(
    thread: &Arc<Thread>,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let mut regs = [0u64; SYSCALL_REGS_NUM];
    regs[0] = AT_FDCWD as _;
    regs[1..4].copy_from_slice(&syscall_registers[..3]);
    sys_openat(thread, regs).await
}

/// Create a file for a process, which determines its owner. The umask still
/// has to be applied to the given mode.
pub(super) fn create_entry(
    proc: &Process,
    parent: &Arc<dyn Inode>,
    name: &str,
    attrs: Create<'_>,
) -> KResult<Arc<dyn Inode>> {
    if name.is_empty() {
        return Err(Errno::EEXIST);
    }
    let _guard = NAMESPACE_CHANGES.lock();
    let dir = parent.metadata()?;
    if dir.type_ != Kind::Dir {
        return Err(Errno::ENOTDIR);
    }
    // A searchable directory can contain an existing name even when the
    // caller cannot create new entries. mkdir -p relies on EEXIST here.
    // Let create() detect duplicates on the normal writable path.
    if let Err(denied) = proc.creds.check(&dir, WRITE | EXEC) {
        proc.creds.check(&dir, EXEC)?;
        return Err(match parent.find(name) {
            Ok(_) => Errno::EEXIST,
            Err(Errno::ENOENT) => denied,
            Err(err) => err,
        });
    }
    if matches!(name, "." | "..") {
        return Err(Errno::EEXIST);
    }
    if let Err(e) = writable(&**parent) {
        return Err(if parent.find(name).is_ok() {
            Errno::EEXIST
        } else {
            e
        });
    }
    let inherit = dir.mode & 0o2000 != 0;
    let gid = if inherit {
        dir.gid
    } else {
        proc.creds.gid.effective
    };
    let mut bits = if attrs.kind == Kind::SymLink {
        0o777
    } else {
        attrs.mode & 0o3777 & !(proc.umask as u16)
    };
    if !proc.creds.capable(cap::FSETID) && !proc.creds.member(gid) {
        bits &= !0o2000;
    }
    if inherit && attrs.kind == Kind::Dir {
        bits |= 0o2000;
    }
    let time = crate::time::realtime().ok().map(Timestamp::from);
    parent.create(
        name,
        Create {
            mode: bits,
            uid: proc.creds.uid.effective,
            gid,
            time,
            ..attrs
        },
    )
}

fn prepare_open(
    thread: &Arc<Thread>,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<(Opened, Oflags, Kind, Credentials)> {
    // Get the syscall arguments.
    let dir_fd = syscall_registers[0];
    let path = syscall_registers[1];
    let flags = syscall_registers[2];
    let mode = syscall_registers[3];

    // Open the directory.
    let path = read_path(thread, path)?;
    let proc = thread.parent.lock();
    let mut oflags = Oflags::from_bits_truncate(flags);
    if oflags.contains(Oflags::PATH) {
        oflags &= Oflags::PATH | Oflags::CLOEXEC | Oflags::DIRECTORY | Oflags::NOFOLLOW;
    }
    if oflags.contains(Oflags::O_WRONLY | Oflags::O_RDWR) {
        return Err(Errno::EINVAL);
    }
    let options = oflags.to_open_options();

    // Fail before creating or truncating a file if the table is full.
    if thread.files.read().len() as u64 >= proc.limits.nofile() {
        proc.free_fds(0).next().ok_or(Errno::EMFILE)?;
    }
    let create = oflags.contains(Oflags::O_CREATE);
    let exclusive = create && oflags.contains(Oflags::EXCLUSIVE);
    let follow = !exclusive && !oflags.contains(Oflags::NOFOLLOW);
    let (file, kind) = match proc.resolve_at(dir_fd, &path, follow, &proc.creds) {
        Ok(place) => {
            if exclusive {
                return Err(Errno::EEXIST);
            }
            let meta = place.metadata()?;
            let file = Opened::from(place);
            if oflags.contains(Oflags::PATH) {
                if oflags.contains(Oflags::DIRECTORY) && meta.type_ != Kind::Dir {
                    return Err(Errno::ENOTDIR);
                }
                crate::fs::proc::check_access(&*file.node, &proc.creds)?;
                return Ok((file, oflags, meta.type_, proc.creds.for_opener(thread)));
            }
            if meta.type_ == Kind::Socket {
                return Err(Errno::ENXIO);
            }
            if meta.type_ == Kind::SymLink {
                return Err(Errno::ELOOP);
            }
            if oflags.contains(Oflags::DIRECTORY) && meta.type_ != Kind::Dir {
                return Err(Errno::ENOTDIR);
            }
            if options.contains(FileOpenOption::WRITE) || oflags.contains(Oflags::TRUNCATE) {
                writable(&*file.node)?;
            }
            if matches!(meta.type_, Kind::CharDevice | Kind::BlockDevice) && file.flag(mount::NODEV)
            {
                return Err(Errno::EACCES);
            }
            let mut want = 0;
            if options.contains(FileOpenOption::READ) {
                want |= READ;
            }
            if options.contains(FileOpenOption::WRITE) {
                if meta.type_ == Kind::Dir {
                    return Err(Errno::EISDIR);
                }
                want |= WRITE;
            }
            proc.creds.check(&meta, want)?;
            crate::fs::proc::check_access(&*file.node, &proc.creds)?;
            if matches!(meta.type_, Kind::CharDevice | Kind::BlockDevice)
                && !proc.cgroup.allows_device(&meta, want)
            {
                return Err(Errno::EPERM);
            }
            (file, meta.type_)
        }
        Err(Errno::ENOENT)
            if create && !path.ends_with('/') && !oflags.contains(Oflags::DIRECTORY) =>
        {
            let (dir, name) = split_path(&path)?;
            let parent = proc.resolve_at(dir_fd, dir, true, &proc.creds)?;
            let attrs = Create::root(Kind::File, mode as u16);
            let file = Opened {
                node: create_entry(&proc, &parent.node, name, attrs)?,
                path: alloc::format!("{}/{name}", parent.path.trim_end_matches('/')).into(),
                mount: parent.mount,
            };
            (file, Kind::File)
        }
        Err(err) => return Err(err),
    };

    Ok((file, oflags, kind, proc.creds.for_opener(thread)))
}

pub async fn sys_openat(thread: &Arc<Thread>, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    // A FIFO may wait for an opener in another thread of the same process.
    // Release the process lock before the rendezvous.
    let (opened, oflags, kind, creds) = prepare_open(thread, regs)?;
    let options = oflags.to_open_options();
    let mut ctx = OpenContext {
        thread,
        creds: &creds,
        flags: oflags,
        node: opened.node,
    };
    let io = OpenFile::open(&mut ctx, kind).await?;
    let cursor = if kind == Kind::Dir && options.contains(FileOpenOption::READ) {
        Cursor::directory(&*ctx.node)?
    } else {
        Cursor::default()
    };
    let mut file = File::with_cursor(
        ctx.node,
        opened.path,
        cursor,
        ctx.flags.contains(Oflags::CLOEXEC),
        options,
        io,
    );
    file.mount = opened.mount;
    if ctx.flags.contains(Oflags::TRUNCATE)
        && options.contains(FileOpenOption::WRITE)
        && !matches!(file.io, OpenFile::Control { .. })
    {
        match kind {
            crate::vfs::FileType::File => file.resize(0)?,
            crate::vfs::FileType::Dir => return Err(Errno::EISDIR),
            _ => {}
        }
    }

    let fd = thread.parent.lock().add_file(FileObject::File(file))?;
    Ok(fd as _)
}

pub fn sys_truncate(thread: &Thread, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    let size = usize::try_from(regs[1] as i64).map_err(|_| Errno::EINVAL)?;
    let path = read_path(thread, regs[0])?;
    let inode = {
        let proc = thread.parent.lock();
        let place = proc.resolve_at(AT_FDCWD as _, &path, true, &proc.creds)?;
        let meta = place.metadata()?;
        match meta.type_ {
            Kind::Dir => return Err(Errno::EISDIR),
            Kind::File => {}
            _ => return Err(Errno::EINVAL),
        }
        writable(&*place.node)?;
        proc.creds.check(&meta, WRITE)?;
        crate::fs::proc::check_access(&*place.node, &proc.creds)?;
        place.node
    };
    crate::mm::shared::resize(&*inode, size)?;
    modified(&*inode);
    Ok(0)
}

pub fn sys_ftruncate(thread: &Arc<Thread>, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    let size = usize::try_from(regs[1] as i64).map_err(|_| Errno::EINVAL)?;
    match thread.files.pin(regs[0])? {
        FileObject::File(file) => file.resize(size).map(|()| 0),
        _ => Err(Errno::EINVAL),
    }
}

pub async fn sys_sync_file(thread: &Arc<Thread>, fd: u64) -> KResult<usize> {
    // Pin the open inode across a possible handoff, even if a sibling
    // closes or reuses fd. Never hold the process lock across disk I/O.
    let inode = {
        match thread.files.pin(fd)? {
            FileObject::File(file) if !file.io.is_stream() => file.inode(),
            _ => return Err(Errno::EINVAL),
        }
    };
    #[cfg(all(feature = "apfs", feature = "apfs_write"))]
    if let Some(node) =
        mount::underlying(&*inode).downcast_ref::<crate::fs::apfs::AppleFileSystemInode>()
    {
        if node.sync_is_complete() {
            return Ok(0);
        }
        // Allow ready writers to join an actual publication.
        if crate::process::scheduler::runnable() > 1 {
            crate::process::Yield::default().await;
        }
    }
    inode.sync().map(|()| 0)
}

pub fn sys_close(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let fd = syscall_registers[0];
    // Remove the file if opened.
    let mut proc = thread.parent.lock();
    proc.remove_file(fd).map(|_| 0)
}

pub fn sys_close_range(thread: &Thread, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    const UNSHARE: u32 = 2;
    const CLOEXEC: u32 = 4;
    let [first, last, flags, ..] = args.map(|n| n as u32);
    if first > last || flags & !(UNSHARE | CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut proc = thread.parent.lock();
    // A single task already owns a private table. Never silently close
    // descriptors in a sibling's table when the caller requested unshare.
    if flags & UNSHARE != 0 && proc.threads.len() != 1 {
        return Err(Errno::EOPNOTSUPP);
    }
    let range = first as u64..=last as u64;
    if flags & CLOEXEC != 0 {
        thread.files.update_range(range, |file| match file {
            FileObject::File(f) => f.fd_cloexec = true,
            FileObject::Socket(s) => s.set_cloexec(true),
            FileObject::Epoll(e) => e.epoll_cloexec = true,
        });
    } else {
        let fds: Vec<_> = thread
            .files
            .read()
            .range(range)
            .map(|(&fd, _)| fd)
            .collect();
        for fd in fds {
            proc.remove_file(fd)?;
        }
    }
    Ok(0)
}

pub fn sys_signalfd(
    thread: &Thread,
    syscall: u64,
    args: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    use crate::{fs::signalfd::SignalFd, signal::SigSet};
    let [fd, ptr, size, flags, ..] = args;
    let flags = if syscall == super::SYS_SIGNALFD {
        0
    } else {
        flags as u32 as u64
    };
    if size != 8 || flags & !(Oflags::CLOEXEC | Oflags::NONBLOCK).bits() != 0 {
        return Err(Errno::EINVAL);
    }
    let bytes = thread.vm().lock().get_slice::<u8>(ptr, 8)?;
    let mask = SigSet(usize::from_ne_bytes(bytes.try_into().unwrap())).blockable();
    let mut proc = thread.parent.lock();
    if fd as i32 != -1 {
        let fd = fd as u32 as u64;
        let FileObject::File(file) = thread.files.pin(fd)? else {
            return Err(Errno::EINVAL);
        };
        let OpenFile::Signal(signals) = &file.io else {
            return Err(Errno::EINVAL);
        };
        signals.subscribe(mask);
        let woken = proc.signal_pollers.lock().take(PollEvents::IN);
        drop(woken);
        return Ok(fd as usize);
    }
    let options = Oflags::from_bits_truncate(flags);
    let signals = Arc::new(SignalFd::new(mask));
    let file = File::new(
        anonymous_inode(),
        "anon_inode:[signalfd]",
        options.contains(Oflags::CLOEXEC),
        options.to_open_options(),
        OpenFile::Signal(signals),
    );
    Ok(proc.add_file(FileObject::File(file))? as usize)
}

fn anonymous_inode() -> Arc<dyn Inode> {
    let id = crate::fs::INODE_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    Arc::new(crate::vfs::Anonymous(eventfd::anonymous_metadata(
        id as usize,
    )))
}

pub fn sys_eventfd(thread: &Thread, initial: u32, flags: u32) -> KResult<usize> {
    let flags = u64::from(flags);
    let allowed = eventfd::SEMAPHORE | Oflags::NONBLOCK.bits() | Oflags::CLOEXEC.bits();
    if flags & !allowed != 0 {
        return Err(Errno::EINVAL);
    }
    let counter = eventfd::EventFd::new(initial, flags & eventfd::SEMAPHORE != 0);
    let options = Oflags::from_bits_truncate(flags & !eventfd::SEMAPHORE) | Oflags::O_RDWR;
    let file = File::new(
        anonymous_inode(),
        "anon_inode:[eventfd]",
        options.contains(Oflags::CLOEXEC),
        options.to_open_options(),
        OpenFile::Event(Arc::new(counter)),
    );
    Ok(thread.parent.lock().add_file(FileObject::File(file))? as usize)
}

/// The caller holds the process lock, excluding other descriptor allocators.
/// Copy the result before publishing either end, so EFAULT leaks no fds.
pub(super) fn pair_fds(
    proc: &crate::process::Process,
    thread: &Thread,
    addr: u64,
) -> KResult<[u64; 2]> {
    let mut free = proc.free_fds(0);
    let fds = [
        free.next().ok_or(Errno::EMFILE)?,
        free.next().ok_or(Errno::EMFILE)?,
    ];
    drop(free);
    write_user_record(thread, addr, [fds[0] as i32, fds[1] as i32])?;
    Ok(fds)
}

pub fn sys_pipe(thread: &Thread, addr: u64, flags: u64) -> KResult<usize> {
    let flags = flags as u32 as u64;
    if flags & !(Oflags::NONBLOCK | Oflags::CLOEXEC).bits() != 0 {
        return Err(Errno::EINVAL);
    }
    let flags = Oflags::from_bits_truncate(flags);
    let mut proc = thread.parent.lock();
    let [read_fd, write_fd] = pair_fds(&proc, thread, addr)?;
    let id = crate::fs::INODE_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let path = alloc::format!("pipe:[{id}]");
    let (uid, gid) = (proc.creds.uid.effective, proc.creds.gid.effective);
    let (reader, writer) = pipe::PipeEnd::pair();
    let inode = Arc::new(pipe::Node::new(id as usize, uid, gid, &reader));
    for (fd, end, mut mode) in [
        (read_fd, reader, FileOpenOption::READ),
        (write_fd, writer, FileOpenOption::WRITE),
    ] {
        mode.set(
            FileOpenOption::NON_BLOCKING,
            flags.contains(Oflags::NONBLOCK),
        );
        let file = File::new(
            inode.clone(),
            &path,
            flags.contains(Oflags::CLOEXEC),
            mode,
            OpenFile::Pipe(end),
        );
        proc.install_fd(fd, FileObject::File(file));
    }
    Ok(0)
}

/// A file in memory that has no name.
pub fn sys_memfd_create(thread: &Thread, name: u64, flags: u64) -> KResult<usize> {
    const CLOEXEC: u64 = 1;
    const ALLOW_SEALING: u64 = 2;
    const NOEXEC_SEAL: u64 = 8;
    const EXEC: u64 = 0x10;
    // Linux adds "memfd:" to the name and then limits it to NAME_MAX.
    const MAX_NAME: usize = 249;

    let flags = flags as u32 as u64;
    if flags & !(CLOEXEC | ALLOW_SEALING | NOEXEC_SEAL | EXEC) != 0
        || flags & (NOEXEC_SEAL | EXEC) == NOEXEC_SEAL | EXEC
    {
        return Err(Errno::EINVAL);
    }
    let name = match read_path(thread, name) {
        Ok(name) if name.len() <= MAX_NAME => name,
        Ok(_) | Err(Errno::ENAMETOOLONG) => return Err(Errno::EINVAL),
        Err(error) => return Err(error),
    };
    let (mode, seals) = if flags & NOEXEC_SEAL != 0 {
        (0o666, seal::EXEC)
    } else if flags & ALLOW_SEALING != 0 {
        (0o777, 0)
    } else {
        (0o777, seal::SEAL)
    };
    let mut proc = thread.parent.lock();
    let attrs = Create {
        uid: proc.creds.uid.effective,
        gid: proc.creds.gid.effective,
        ..Create::root(Kind::File, mode)
    };
    let file = File::new(
        tmpfs::anonymous(attrs, seals)?,
        &alloc::format!("/memfd:{name}"),
        flags & CLOEXEC != 0,
        FileOpenOption::READ | FileOpenOption::WRITE,
        OpenFile::regular(true, true),
    );
    Ok(proc.add_file(FileObject::File(file))? as usize)
}

pub async fn sys_ioctl(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let file_fd = syscall_registers[0];
    let cmd = syscall_registers[1];
    let arg1 = syscall_registers[2];

    const FIONCLEX: u32 = 0x5450;
    const FIOCLEX: u32 = 0x5451;
    if matches!(cmd as u32, FIOCLEX | FIONCLEX) {
        // FD_CLOEXEC belongs to the descriptor table entry, so update it before cloning.
        let flags = u64::from(cmd as u32 == FIOCLEX);
        return thread.files.update(file_fd, |file| {
            file.fcntl(thread, file_fd, FcntlCommand::FSetfd as u64, flags)
        });
    }

    let file = thread.files.pin(file_fd)?;
    const FIONBIO: u32 = 0x5421;
    if cmd as u32 == FIONBIO {
        let input = thread.vm().lock().get_slice::<i32>(arg1, 1)?;
        let enabled = input[0] != 0;
        match file {
            FileObject::Socket(mut socket) => socket.set_nonblocking(enabled)?,
            FileObject::File(file) => file
                .file_option
                .write()
                .open_option
                .set(FileOpenOption::NON_BLOCKING, enabled),
            _ => return Err(Errno::ENOTTY),
        }
        return Ok(0);
    }
    if let FileObject::Socket(s) = &file {
        if cmd as u32 & 0xff00 == 0x8900 {
            return super::interface::ioctl(thread, cmd as u32, arg1);
        }
        return match cmd as u32 {
            0x541b | 0x5411 => {
                let count = s.queued(cmd as u32 == 0x5411)?;
                write_user_record(thread, arg1, count as i32)
            }
            _ => Err(Errno::ENOTTY),
        };
    }
    if let FileObject::File(f) = &file {
        if let Some(pipe) = f.pipe() {
            const FIONREAD: u32 = 0x541b;
            return match cmd as u32 {
                FIONREAD => write_user_record(thread, arg1, pipe.available() as i32),
                _ => Err(Errno::ENOTTY),
            };
        }
        if let Some((tty, master)) = f.terminal() {
            return tty.ioctl(thread, master, cmd as u32, arg1).await;
        }
    }
    match file {
        FileObject::File(file) if file.path_only() => Err(Errno::EBADF),
        #[cfg(feature = "sfs")]
        FileObject::File(file)
            if mount::underlying(&*file.inode)
                .downcast_ref::<crate::fs::sfs::INodeImpl>()
                .is_some() =>
        {
            Err(Errno::EINVAL)
        }
        FileObject::File(_) => Err(Errno::EOPNOTSUPP),
        _ => Err(Errno::ENOTTY),
    }
}

/// poll() performs a similar task to select(2): it waits for one of a set of file descriptors to become ready to perform I/O.
pub async fn sys_poll(
    thread: &Arc<Thread>,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
    ppoll: bool,
) -> KResult<usize> {
    let addr = syscall_registers[0];
    let count = syscall_registers[1] as usize;
    let until = if ppoll {
        let end = super::select::timeout(thread, syscall_registers[2], true)?;
        super::select::temporary_mask(thread, syscall_registers[3], syscall_registers[4])?;
        end
    } else {
        deadline(syscall_registers[2])
    };
    if count > 65536 {
        return Err(Errno::EINVAL);
    }
    let mut fds = if count == 0 {
        Vec::new()
    } else {
        let input = thread.vm().lock().get_slice::<Pollfd>(addr, count)?;
        input.to_vec()
    };
    let ready = wait(until, |poller| {
        let mut ready = 0;
        for fd in &mut fds {
            fd.revents = if fd.fd < 0 {
                0
            } else {
                let proc = thread.parent.lock();
                match thread.files.read().get(&(fd.fd as u64)) {
                    Some(file) => {
                        if let Some(poller) = poller {
                            subscribe(&proc, file, fd.events, poller);
                        }
                        readiness(&proc, file, fd.events)
                    }
                    None => PollEvents::INVAL.bits(),
                }
            };
            ready += usize::from(fd.revents != 0);
        }
        (ready > 0).then_some(ready)
    })
    .await
    .unwrap_or(0);
    if count > 0 {
        let output = thread.vm().lock().get_mut_slice::<Pollfd>(addr, count)?;
        for (out, fd) in output.iter_mut().zip(fds) {
            out.revents = fd.revents;
        }
    }
    Ok(ready)
}

/// Only short, ready transfers from a single resident page are eligible.
/// A miss never waits on the descriptor, address space or endpoint lock.
pub(super) fn try_ready_io(
    thread: &Thread,
    cache: &mut crate::process::fd::IoCache,
    write: bool,
    fd: u64,
    addr: u64,
    len: usize,
) -> Option<u64> {
    use crate::arch::mm::paging::PageTableBehaviors;

    let mut local = [0u8; 32];
    if len == 0 || len > local.len() || addr as usize % PAGE_SIZE > PAGE_SIZE - len {
        return None;
    }
    use crate::process::fd::Ready;
    let endpoint = cache.pin(
        write,
        fd,
        addr,
        len,
        || thread.files.generation(),
        || {
            let files = thread.files.try_read()?;
            let FileObject::File(file) = files.get(&fd)? else {
                return None;
            };
            if file.path_only() {
                return None;
            }
            let endpoint = match &file.io {
                OpenFile::Pipe(end) if !end.named => Ready::Pipe(end.clone()),
                OpenFile::Event(event) if len == 8 => Ready::Event(event.clone()),
                _ => return None,
            };
            drop(files);
            if !crate::memory::check_within_user(addr, len) {
                return None;
            }
            let space = thread.vm();
            let mut vm = space.try_lock()?;
            let entry = vm
                .page_table()
                .get_entry(x86_64::VirtAddr::new(addr))
                .ok()?;
            if !entry.present() || !entry.user() || (!write && !entry.writable()) {
                return None;
            }
            vm.check_user_slice::<u8>(addr, len, !write).ok()?;
            Some(endpoint)
        },
    )?;
    let buf = &mut local[..len];
    // The VMA and PTE cover this exact range or a longer prefix. Live
    // translations cannot be removed or protected until we leave the
    // active set, which also discards the cache. Never retain a user
    // reference across calls. The kernel stack cannot alias a user page.
    if write {
        unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, buf.as_mut_ptr(), len) };
    }
    let (n, peer) = match endpoint {
        Ready::Pipe(pipe) => pipe.try_ready(write, buf)?,
        Ready::Event(event) => {
            event.try_ready(write, buf.try_into().ok()?)?;
            (8, None)
        }
    };
    if !write {
        // Same validation as above, with write permission and n <= len.
        unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), addr as *mut u8, n) };
    }
    if let Some(peer) = peer {
        peer.wake();
    }
    Some(n as u64)
}

pub async fn sys_read(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let file_fd = syscall_registers[0];
    let buf = syscall_registers[1];
    let len = syscall_registers[2] as usize;

    let file = thread.files.pin(file_fd)?;
    if let FileObject::Socket(s) = &file {
        return crate::net::retry(&**s, 0, false, || {
            let buf = if len == 0 {
                &mut []
            } else {
                thread.vm().lock().get_mut_slice::<u8>(buf, len)?
            };
            s.read(buf).map(|(n, _)| n)
        })
        .await;
    }
    let slice = if len == 0 {
        &mut []
    } else {
        thread.vm().lock().get_mut_slice::<u8>(buf, len)?
    };
    file.read(slice).await
}

// Blocking writes larger than PIPE_BUF may span several wakeups. Preserve
// partial progress for the syscall's interrupt and restart handling.
async fn write_user(file: &FileObject, buf: &[u8], written: &mut usize) -> KResult<usize> {
    if !matches!(file, FileObject::File(f) if f.pipe().is_some() && !f.nonblocking()) {
        return file.write(buf).await;
    }
    loop {
        match file.write(&buf[*written..]).await {
            Ok(0) => return Ok(*written),
            Ok(n) => *written += n,
            Err(_) if *written > 0 => return Ok(*written),
            Err(err) => return Err(err),
        }
        if *written == buf.len() {
            return Ok(*written);
        }
    }
}

pub async fn sys_write(
    thread: &Arc<Thread>,
    written: &mut usize,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let file_fd = syscall_registers[0];
    let buf = syscall_registers[1];
    let len = syscall_registers[2] as usize;

    let file = thread.files.pin(file_fd)?;
    if let FileObject::Socket(s) = &file {
        return crate::net::retry(&**s, 0, true, || {
            let buf = if len == 0 {
                &[]
            } else {
                thread.vm().lock().get_slice::<u8>(buf, len)?
            };
            super::write_socket(&**s, buf, None, 0)
        })
        .await;
    }
    let slice = if len == 0 {
        &[]
    } else {
        thread.vm().lock().get_slice::<u8>(buf, len)?
    };
    write_user(&file, slice, written).await
}

/// The readv() system call reads iovcnt buffers from the file associated with the file descriptor fd into the buffers
/// described by iov ("scatter input").
///
/// ```c
/// struct iovec {
///     void  *iov_base;    /* Starting address */
///     size_t iov_len;     /* Number of bytes to transfer */
/// };
/// ```
///
/// Musl invokes this syscall to do `__stdio_write`.
pub async fn sys_readv(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let fd = syscall_registers[0];
    let iov_addr = syscall_registers[1];
    let iov_count = syscall_registers[2];

    let file = thread.files.pin(fd)?;
    if iov_count == 0 {
        return Ok(0);
    }
    let vectors = thread
        .vm()
        .lock()
        .get_slice::<IoVec>(iov_addr, iov_count as _)?;
    let capacity = vectors
        .iter()
        .fold(0usize, |sum, iov| sum.saturating_add(iov.iov_len));
    if capacity == 0 {
        return Ok(0);
    }
    // A short read must only advance the file by bytes the caller can receive.
    let mut buf = [0u8; 4096];
    let limit = capacity.min(buf.len());
    let len = file.read(&mut buf[..limit]).await?;

    IoVec::write_all_iovecs(
        thread,
        iov_addr as *const IoVec,
        iov_count as _,
        &buf[..len],
    )
}

/// The writev() system call writes iovcnt buffers of data described by iov to the file associated with the file
/// descriptor fd. ("gather output"). The pointer iov points to an array of iovec structures, defined in <sys/uio.h>
/// as:
/// ```c
/// struct iovec {
///     void  *iov_base;    /* Starting address */
///     size_t iov_len;     /* Number of bytes to transfer */
/// };
/// ```
///
/// Musl invokes this syscall to do `__stdio_write`.
pub async fn sys_writev(
    thread: &Arc<Thread>,
    written: &mut usize,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let fd = syscall_registers[0];
    let iov_addr = syscall_registers[1];
    let iov_count = syscall_registers[2];

    let io_vectors = IoVec::get_all_iovecs(thread, iov_addr as *const IoVec, iov_count as _)?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();

    let file = thread.files.pin(fd)?;
    write_user(&file, &io_vectors, written).await
}

/// Changes the current working directory.
pub fn sys_fchdir(thread: &Thread, fd: u64) -> KResult<usize> {
    let mut proc = thread.parent.lock();
    let FileObject::File(dir) = thread.files.pin(fd)? else {
        return Err(Errno::ENOTDIR);
    };
    let meta = dir.metadata()?;
    if meta.type_ != Kind::Dir {
        return Err(Errno::ENOTDIR);
    }
    proc.creds.check(&meta, EXEC)?;
    // The cwd is stored as an absolute path. Do not silently switch to a
    // replacement directory if the descriptor's original name was reused.
    let current = proc.read_inode(&dir.path)?.metadata()?;
    if (current.dev, current.inode) != (meta.dev, meta.inode) {
        return Err(Errno::ENOENT);
    }
    proc.cwd = String::from(dir.path.as_ref());
    crate::fs::proc::PROC_FS.refresh(&proc);
    Ok(0)
}

pub fn sys_chdir(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let pathname = read_path(thread, syscall_registers[0])?;
    let mut proc = thread.parent.lock();
    let place = proc.resolve_at(AT_FDCWD as _, &pathname, true, &proc.creds)?;
    let metadata = place.metadata()?;
    if metadata.type_ != Kind::Dir {
        return Err(Errno::ENOTDIR);
    }
    proc.creds.check(&metadata, EXEC)?;
    proc.cwd = place.path;
    crate::fs::proc::PROC_FS.refresh(&proc);
    Ok(0)
}

/// GNU grep drains its input pipe with splice when stdout is /dev/null.
/// Reject other destinations before removing any bytes from the pipe.
pub async fn sys_splice(thread: &Thread, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    use crate::fs::devfs::null::NullINode;

    const SPLICE_F_NONBLOCK: u64 = 2;
    // MOVE, MORE and GIFT are hints and have no effect on a discard.
    const SPLICE_F_ALL: u64 = 1 | SPLICE_F_NONBLOCK | 4 | 8;
    let [fd_in, off_in, fd_out, off_out, len, flags] = args;
    if len == 0 {
        return Ok(0);
    }
    if flags & !SPLICE_F_ALL != 0 {
        return Err(Errno::EINVAL);
    }
    let input = {
        let files = thread.files.read();
        let input = files.get(&fd_in).ok_or(Errno::EBADF)?;
        let output = files.get(&fd_out).ok_or(Errno::EBADF)?;
        let (FileObject::File(src), FileObject::File(dst)) = (input, output) else {
            return Err(Errno::EINVAL);
        };
        let read = src.file_option.read().open_option;
        let write = dst.file_option.read().open_option;
        if !read.contains(FileOpenOption::READ) || !write.contains(FileOpenOption::WRITE) {
            return Err(Errno::EBADF);
        }
        if write.contains(FileOpenOption::APPEND)
            || tmpfs::driver(&*dst.inode).is_none_or(|d| d.downcast_ref::<NullINode>().is_none())
        {
            return Err(Errno::EINVAL);
        }
        Clone::clone(src)
    };
    let pipe = input.pipe().ok_or(Errno::EINVAL)?;
    if off_in != 0 || off_out != 0 {
        return Err(Errno::ESPIPE);
    }
    let nonblocking = input.nonblocking() || flags & SPLICE_F_NONBLOCK != 0;
    pipe.discard(len as usize, nonblocking).await
}

/// sendfile() copies data between one file descriptor and another and is more efficient than read and write bcause
/// the operation occurs in the kernel space.
pub async fn sys_sendfile(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    // int out_fd, int in_fd, off_t *offset, size_t count
    let out_fd = syscall_registers[0];
    let in_fd = syscall_registers[1];
    let offset = syscall_registers[2];
    let count = syscall_registers[3];

    let src = thread.files.pin(in_fd)?;
    if matches!(&src, FileObject::File(f) if f.io.is_stream()) {
        return Err(Errno::EINVAL);
    }
    let dst = thread.files.pin(out_fd)?;
    let mut buf = vec![0u8; count.min(65536) as usize];
    let pos = if offset == 0 {
        None
    } else {
        let ptr = thread.vm().lock().get_mut_ptr::<u64>(offset)?;
        Some(unsafe { ptr.read()? })
    };
    let n = match pos {
        None => src.read(&mut buf).await?,
        Some(p) => src.read_at(p as usize, &mut buf).await?,
    };
    let sent = dst.write(&buf[..n]).await?;
    if let Some(p) = pos {
        unsafe {
            let ptr = thread.vm().lock().get_mut_ptr::<u64>(offset)?;
            ptr.write(p + sent as u64)?;
        }
    } else if sent < n {
        if let FileObject::File(f) = src {
            f.seek(Seek::Cur(sent as i64 - n as i64))?;
        }
    }
    Ok(sent)
}

pub fn sys_getcwd(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let buf = syscall_registers[0];
    let size = syscall_registers[1] as usize;

    let proc = thread.parent.lock();
    let cwd = proc.cwd.as_str();

    // If the length of the absolute pathname of the current working
    // directory, including the terminating null byte, exceeds size
    // bytes, NULL is returned, and errno is set to ERANGE; an
    // application should check for this error, and allocate a larger
    // buffer if necessary.
    if cwd.len() + 1 > size {
        // Insufficient buffer.
        return Err(Errno::ERANGE);
    }

    // Check the pointer before use.
    let buf_ptr = Ptr::<u8>::new(
        thread
            .vm()
            .lock()
            .get_mut_slice::<u8>(buf, cwd.len() + 1)?
            .as_ptr() as u64,
    );

    unsafe {
        buf_ptr.write_c_string(cwd);
    }

    // The system call returns the length and not the pointer. Go checks it.
    Ok(cwd.len() + 1)
}

/// Copy a Linux ABI record to userspace. These output buffers may be
/// unaligned or span two pages, including pages not yet faulted in.
pub(crate) fn write_user_record<T>(thread: &Thread, addr: u64, value: T) -> KResult<usize> {
    let end = addr
        .checked_add(core::mem::size_of::<T>() as u64)
        .ok_or(Errno::EFAULT)?;
    if addr == 0 || end > 1 << 47 {
        return Err(Errno::EFAULT);
    }
    {
        let space = thread.vm();
        let vm = space.lock();
        let mut pos = addr;
        while pos < end {
            let n = (PAGE_SIZE - pos as usize % PAGE_SIZE).min((end - pos) as usize);
            vm.get_mut_slice::<u8>(pos, n).map_err(|_| Errno::EFAULT)?;
            pos += n as u64;
        }
    }
    // SAFETY: callers supply initialized integer-only ABI records.
    unsafe { (addr as *mut T).write_unaligned(value) };
    Ok(0)
}

fn filesystem_inode(thread: &Thread, fd: u64) -> KResult<Arc<dyn Inode>> {
    match thread.files.pin(fd)? {
        FileObject::File(file) => Ok(file.inode()),
        _ => Err(Errno::EBADF),
    }
}

pub fn sys_syncfs(thread: &Thread, fd: u64) -> KResult<usize> {
    // Pin the inode, then drop the process lock before a possible checkpoint.
    let inode = filesystem_inode(thread, fd)?;
    match inode.fs() {
        Some(fs) => sync_filesystem(thread, &*fs),
        None => Ok(0),
    }
}

/// A checkpoint can hold this CPU for over a second. Let other tasks run
/// elsewhere, unless they could be siblings of the caller. Those would
/// spin on their new CPUs until the caller gives up the kernel turn.
pub(super) fn sync_filesystem(thread: &Thread, fs: &dyn crate::vfs::FileSystem) -> KResult<usize> {
    let alone = thread.parent.lock().threads.len() == 1;
    let _vacancy = alone.then(|| crate::process::scheduler::SCHEDULER.vacate());
    fs.sync().map(|()| 0)
}

pub fn sys_statfs(thread: &Thread, by_fd: bool, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    const ST_VALID: u64 = 0x20;
    let (inode, flags) = if by_fd {
        let FileObject::File(file) = thread.files.pin(regs[0])? else {
            return Err(Errno::EBADF);
        };
        let p = thread.parent.lock();
        let tree = p.creds.mounts().tree.read();
        let flags = file.mount.map_or(0, |mount| tree.flags_of(mount));
        (file.inode(), flags)
    } else {
        let path = read_path(thread, regs[0])?;
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        let p = thread.parent.lock();
        let place = p.resolve_at(AT_FDCWD as _, &path, true, &p.creds)?;
        let flags = place.flags();
        (place.node, flags)
    };
    let dev = inode.metadata()?.dev;
    let info = match dev {
        pipe::DEVICE_ID => FsInfo::without_blocks(0x5049_5045),
        eventfd::DEVICE_ID => FsInfo::without_blocks(0x0904_1934),
        crate::fs::proc::NAMESPACE_ID => FsInfo::without_blocks(0x6e73_6673),
        _ => inode.fs().ok_or(Errno::ENODEV)?.info(),
    };
    let stat = StatFs {
        f_type: info.magic as u64,
        f_bsize: info.bsize as u64,
        f_blocks: info.blocks as u64,
        f_bfree: info.bfree as u64,
        f_bavail: info.bavail as u64,
        f_files: info.files as u64,
        f_ffree: info.ffree as u64,
        f_fsid: [dev as u32, info.magic],
        f_namelen: info.namemax as u64,
        f_frsize: info.frsize as u64,
        f_flags: ST_VALID | flags,
        f_spare: [0; 4],
    };
    write_user_record(thread, regs[1], stat)
}

pub fn sys_lstat(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let pathname = syscall_registers[0];
    let statbuf = syscall_registers[1];

    let filename = read_path(thread, pathname)?;

    do_stat(
        thread,
        AT_FDCWD as _,
        filename,
        statbuf as _,
        AT_SYMLINK_NOFOLLOW,
    )
}

/// These functions return information about a file, in the buffer pointed to by `statbuf`. No permissions are required
/// on the file itself.
pub fn sys_newfstatat(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let dfd = syscall_registers[0];
    let filename = syscall_registers[1];
    let statbuf = syscall_registers[2];
    let flag = syscall_registers[3];

    let filename = read_path(thread, filename)?;

    do_stat(thread, dfd, filename, statbuf as *mut Stat, flag)
}

pub fn sys_statx(thread: &Thread, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    const AT_NO_AUTOMOUNT: u64 = 0x800;
    const AT_STATX_SYNC_TYPE: u64 = 0x6000;
    const STATX_RESERVED: u32 = 0x8000_0000;
    let [dirfd, path, flags, mask, buf, ..] = regs;
    let flags = flags as u32 as u64;
    let mask = mask as u32;
    // Metadata is local. FORCE_SYNC and DONT_SYNC are mutually exclusive.
    if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_STATX_SYNC_TYPE) != 0
        || flags & AT_STATX_SYNC_TYPE == AT_STATX_SYNC_TYPE
        || mask & STATX_RESERVED != 0
    {
        return Err(Errno::EINVAL);
    }
    let name = if path == 0 && flags & AT_EMPTY_PATH != 0 {
        String::new()
    } else {
        read_path(thread, path)?
    };
    let (status, inode, mount_id) = stat_at(thread, dirfd as u32 as u64, &name, flags)?;
    #[cfg(feature = "apfs")]
    let birth = inode
        .as_ref()
        .filter(|_| mask & Statx::BTIME != 0)
        .and_then(|node| mount::underlying(&**node).downcast_ref())
        .map(|node: &crate::fs::apfs::AppleFileSystemInode| node.creation_time());
    #[cfg(not(feature = "apfs"))]
    let birth = None;
    write_user_record(thread, buf, Statx::new(status, birth, mask, mount_id))
}

pub fn sys_accessat(
    thread: &Thread,
    dirfd: u64,
    path: u64,
    mode: u64,
    flags: u64,
) -> KResult<usize> {
    const AT_EACCESS: u64 = 0x200;
    if mode & !7 != 0
        || flags & !(AT_EACCESS | AT_SYMLINK_NOFOLLOW | crate::sys::AT_EMPTY_PATH) != 0
    {
        return Err(Errno::EINVAL);
    }
    let path = read_path(thread, path)?;
    let proc = thread.parent.lock();
    let creds = if flags & AT_EACCESS == 0 {
        proc.creds.for_access(thread.inner.lock().caps.permitted)
    } else {
        proc.creds.clone()
    };
    let inode = if path.is_empty() && flags & crate::sys::AT_EMPTY_PATH != 0 {
        match thread.files.pin(dirfd)? {
            FileObject::File(f) => f.inode(),
            _ => return Err(Errno::EBADF),
        }
    } else {
        proc.resolve_at(dirfd, &path, flags & AT_SYMLINK_NOFOLLOW == 0, &creds)?
            .node
    };
    if mode & WRITE as u64 != 0 {
        writable(&*inode)?;
    }
    creds.check(&inode.metadata()?, mode as u16)?;
    if mode & READ as u64 != 0 {
        crate::fs::proc::check_access(&*inode, &creds)?;
    }
    Ok(0)
}

/// x86-64 utime uses two time_t values. The other variants pass two
/// timeval or timespec pairs, each with signed 64-bit fields.
pub fn sys_utimes(thread: &Thread, syscall: u64, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    use super::{SYS_FUTIMESAT, SYS_UTIME, SYS_UTIMENSAT};

    const UTIME_NOW: i64 = (1 << 30) - 1;
    const UTIME_OMIT: i64 = (1 << 30) - 2;
    let at = matches!(syscall, SYS_FUTIMESAT | SYS_UTIMENSAT);
    let dirfd = if at { regs[0] } else { AT_FDCWD as _ };
    let path = regs[at as usize];
    let times = regs[1 + at as usize];
    let flags = if syscall == SYS_UTIMENSAT { regs[3] } else { 0 };
    if flags & !(AT_SYMLINK_NOFOLLOW | crate::sys::AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut pair = [[0, UTIME_NOW]; 2];
    if times != 0 {
        let stride = if syscall == SYS_UTIME { 8 } else { 16 };
        // Validate both values before any mutation. Drop the VM lock
        // before copying from a potentially demand-paged mapping.
        let bytes = thread.vm().lock().get_slice::<u8>(times, 2 * stride)?;
        for (entry, raw) in pair.iter_mut().zip(bytes.chunks_exact(stride)) {
            let sec = i64::from_ne_bytes(raw[..8].try_into().unwrap());
            let nsec = if syscall == SYS_UTIME {
                0
            } else {
                let subsec = i64::from_ne_bytes(raw[8..].try_into().unwrap());
                if syscall == SYS_UTIMENSAT {
                    if !matches!(subsec, UTIME_NOW | UTIME_OMIT | 0..=999_999_999) {
                        return Err(Errno::EINVAL);
                    }
                    subsec
                } else {
                    if !(0..1_000_000).contains(&subsec) {
                        return Err(Errno::EINVAL);
                    }
                    subsec * 1000
                }
            };
            *entry = [sec, nsec];
        }
    }
    if pair.iter().all(|t| t[1] == UTIME_OMIT) {
        return Ok(0);
    }
    // musl futimens(fd, times) calls utimensat(fd, NULL, times, 0).
    let path = if at && path == 0 && dirfd as i32 != AT_FDCWD as i32 {
        if flags != 0 {
            return Err(Errno::EINVAL);
        }
        None
    } else {
        Some(read_path(thread, path)?)
    };
    let proc = thread.parent.lock();
    let inode = match path {
        Some(path) if !path.is_empty() || flags & crate::sys::AT_EMPTY_PATH == 0 => {
            proc.read_inode_at(dirfd, &path, flags & AT_SYMLINK_NOFOLLOW == 0)?
        }
        Some(_) if dirfd as i32 == AT_FDCWD as i32 => proc.read_inode_at(dirfd, ".", true)?,
        _ => match thread.files.pin(dirfd)? {
            FileObject::File(f) => f.inode(),
            _ => return Err(Errno::EBADF),
        },
    };
    writable(&*inode)?;
    let creds = proc.creds.for_opener(thread);
    let now = Timestamp::from(crate::time::realtime()?);
    let update = |[sec, nsec]: [i64; 2]| match nsec {
        UTIME_NOW => Some(now),
        UTIME_OMIT => None,
        _ => Some(Timestamp {
            sec,
            nsec: nsec as u32,
        }),
    };
    inode.update(Change::Checked(&|current| {
        if !creds.capable(cap::FOWNER) && creds.uid.effective != current.uid {
            if !pair.iter().all(|t| t[1] == UTIME_NOW) {
                return Err(Errno::EPERM);
            }
            creds.check_permissions(current, WRITE)?;
        }
        Ok(Patch {
            atime: update(pair[0]),
            mtime: update(pair[1]),
            ctime: Some(now),
            ..Patch::default()
        })
    }))?;
    Ok(0)
}

pub fn sys_setattr(thread: &Thread, syscall: u64, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    use super::{SYS_CHMOD, SYS_FCHMOD, SYS_FCHMODAT, SYS_FCHOWN, SYS_FCHOWNAT, SYS_LCHOWN};
    let at = matches!(syscall, SYS_FCHMODAT | SYS_FCHOWNAT);
    let flags = if syscall == SYS_FCHOWNAT { regs[4] } else { 0 };
    if flags & !(AT_SYMLINK_NOFOLLOW | crate::sys::AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let path = if matches!(syscall, SYS_FCHMOD | SYS_FCHOWN) {
        None
    } else {
        Some(read_path(thread, regs[at as usize])?)
    };
    let proc = thread.parent.lock();
    let inode = match path {
        Some(path) if !path.is_empty() || flags & crate::sys::AT_EMPTY_PATH == 0 => {
            let dirfd = if at { regs[0] } else { AT_FDCWD as _ };
            proc.read_inode_at(
                dirfd,
                &path,
                syscall != SYS_LCHOWN && flags & AT_SYMLINK_NOFOLLOW == 0,
            )?
        }
        _ => match thread.files.pin(regs[0])? {
            FileObject::File(f) => f.inode(),
            _ => return Err(Errno::EBADF),
        },
    };
    let creds = &proc.creds;
    writable(&*inode)?;
    let chmod = matches!(syscall, SYS_CHMOD | SYS_FCHMOD | SYS_FCHMODAT);
    let privileged = thread.capable(if chmod { cap::FOWNER } else { cap::CHOWN });
    let setid = thread.capable(cap::FSETID);
    let arg = 1 + at as usize;
    let translate = |id: u32, group| -> KResult<Option<u32>> {
        if chmod || id == u32::MAX {
            return Ok(None);
        }
        Ok(Some(match &creds.user_ns {
            Some(ns) => ns.translate(id, group)?,
            None => id,
        }))
    };
    let uid = translate(regs[arg] as u32, false);
    let gid = translate(regs[arg + 1] as u32, true);
    let now = Timestamp::from(crate::time::realtime()?).whole_seconds();
    inode.update(Change::Checked(&|current| {
        if !privileged && current.uid != creds.uid.effective {
            return Err(Errno::EPERM);
        }
        if chmod {
            let mut mode = (current.mode & !0o7777) | (regs[arg] as u16 & 0o7777);
            if !setid && !creds.member(current.gid) {
                mode &= !0o2000;
            }
            return Ok(Patch {
                mode: Some(mode),
                ctime: Some(now),
                ..Patch::default()
            });
        }
        let (uid, gid) = (uid?, gid?);
        if !privileged
            && (uid.is_some_and(|id| id != current.uid)
                || gid.is_some_and(|id| id != current.gid && !creds.member(id)))
        {
            return Err(Errno::EPERM);
        }
        Ok(Patch::chown(current, uid, gid, now))
    }))?;
    Ok(0)
}

pub fn sys_unlinkat(thread: &Thread, dirfd: u64, path: u64, flags: u64) -> KResult<usize> {
    const AT_REMOVEDIR: u64 = 0x200;
    if !matches!(flags, 0 | AT_REMOVEDIR) {
        return Err(Errno::EINVAL);
    }
    let path = read_path(thread, path)?;
    if path.is_empty() {
        return Err(Errno::ENOENT);
    }
    let (dir, name) = split_path(&path)?;
    if name.is_empty() {
        return Err(Errno::EBUSY);
    }
    let proc = thread.parent.lock();
    let place = proc.resolve_at(dirfd, dir, true, &proc.creds)?;
    let tree = &proc.creds.mounts().tree;
    tree.read().check_change(&place.path, name)?;
    let parent = place.node;
    writable(&*parent)?;
    let _guard = NAMESPACE_CHANGES.lock();
    if matches!(name, "." | "..") {
        return Err(Errno::EINVAL);
    }
    let dir = parent.metadata()?;
    proc.creds.check(&dir, EXEC)?;
    let node = parent.find(name)?;
    let meta = node.metadata()?;
    proc.creds.check_remove(&dir, &meta)?;
    let is_dir = meta.type_ == Kind::Dir;
    if is_dir && flags == 0 {
        return Err(Errno::EISDIR);
    }
    if !is_dir && (flags == AT_REMOVEDIR || path.ends_with('/')) {
        return Err(Errno::ENOTDIR);
    }
    parent.unlink(name)?;
    // Freeing a large file takes a while, and the guard masks interrupts.
    drop(_guard);
    drop(node);
    Ok(0)
}

pub fn sys_renameat(
    thread: &Thread,
    from_fd: u64,
    from: u64,
    to_fd: u64,
    to: u64,
    flags: u64,
) -> KResult<usize> {
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    let source = read_path(thread, from)?;
    let target = read_path(thread, to)?;
    if source.is_empty() || target.is_empty() {
        return Err(Errno::ENOENT);
    }
    let (dir, old) = split_path(&source)?;
    let (dest, new) = split_path(&target)?;
    if old.is_empty() || new.is_empty() {
        return Err(Errno::EBUSY);
    }
    let proc = thread.parent.lock();
    let from = proc.resolve_at(from_fd, dir, true, &proc.creds)?;
    let to = proc.resolve_at(to_fd, dest, true, &proc.creds)?;
    {
        let tree = proc.creds.mounts().tree.read();
        tree.check_change(&from.path, old)?;
        tree.check_change(&to.path, new)?;
    }
    if !from.same_mount(to.mount) {
        return Err(Errno::EXDEV);
    }
    let (parent, other) = (from.node, to.node);
    writable(&*parent)?;
    writable(&*other)?;
    let _guard = NAMESPACE_CHANGES.lock();
    if matches!(old, "." | "..") || matches!(new, "." | "..") {
        return Err(Errno::EINVAL);
    }
    let src = parent.metadata()?;
    let dst = other.metadata()?;
    proc.creds.check(&src, WRITE | EXEC)?;
    proc.creds.check(&dst, WRITE | EXEC)?;
    let node = parent.find(old).and_then(|n| n.metadata())?;
    proc.creds.check_remove(&src, &node)?;
    if (source.ends_with('/') || target.ends_with('/')) && node.type_ != Kind::Dir {
        return Err(Errno::ENOTDIR);
    }
    if node.type_ == Kind::Dir && src.inode != dst.inode {
        proc.creds.check(&node, WRITE)?;
    }
    let victim = match other.find(new) {
        Ok(entry) => {
            proc.creds.check_remove(&dst, &entry.metadata()?)?;
            Some(entry)
        }
        Err(Errno::ENOENT) => None,
        Err(err) => return Err(err),
    };
    parent.rename(old, &other, new)?;
    drop(_guard);
    drop(victim);
    Ok(0)
}

pub fn sys_link(thread: &Thread, from: u64, to: u64) -> KResult<usize> {
    sys_linkat(thread, AT_FDCWD as _, from, AT_FDCWD as _, to, 0)
}

pub fn sys_linkat(
    thread: &Thread,
    from_fd: u64,
    from: u64,
    to_fd: u64,
    to: u64,
    flags: u64,
) -> KResult<usize> {
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(Errno::EINVAL);
    }
    let source = read_path(thread, from)?;
    let destination = read_path(thread, to)?;
    if destination.is_empty() || (source.is_empty() && flags & AT_EMPTY_PATH == 0) {
        return Err(Errno::ENOENT);
    }
    let (dir, name) = split_path(&destination)?;
    let proc = thread.parent.lock();
    if flags & AT_EMPTY_PATH != 0 && !thread.capable(cap::DAC_READ_SEARCH) {
        return Err(Errno::ENOENT);
    }
    let (inode, src_mount) = if !source.is_empty() || from_fd as i32 == AT_FDCWD as i32 {
        let src = if source.is_empty() { "." } else { &source };
        let place = proc.resolve_at(from_fd, src, flags & AT_SYMLINK_FOLLOW != 0, &proc.creds)?;
        (place.node, place.mount)
    } else {
        match thread.files.pin(from_fd)? {
            FileObject::File(file) => (file.inode(), file.mount),
            _ => return Err(Errno::EBADF),
        }
    };
    let to = proc.resolve_at(to_fd, dir, true, &proc.creds)?;
    if !to.same_mount(src_mount) {
        return Err(Errno::EXDEV);
    }
    let parent = to.node;
    writable(&*parent)?;
    writable(&*inode)?;
    let _guard = NAMESPACE_CHANGES.lock();
    let dst = parent.metadata()?;
    if dst.type_ != Kind::Dir {
        return Err(Errno::ENOTDIR);
    }
    proc.creds.check(&dst, WRITE | EXEC)?;
    if matches!(name, "" | "." | "..") {
        return Err(Errno::EEXIST);
    }
    if destination.ends_with('/') {
        return Err(match parent.find(name) {
            Ok(_) => Errno::EEXIST,
            Err(e) => e,
        });
    }
    if !matches!((parent.fs(),inode.fs()),(Some(a),Some(b)) if Arc::ptr_eq(&a,&b)) {
        return Err(Errno::EXDEV);
    }
    let src = inode.metadata()?;
    if src.type_ == Kind::Dir || (!thread.capable(cap::FOWNER) && !proc.creds.owns(&src)) {
        return Err(Errno::EPERM);
    }
    if src.nlinks == 0 {
        return Err(Errno::ENOENT);
    }
    parent.link(name, &inode)?;
    Ok(0)
}

pub fn sys_readlink(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let pathname = syscall_registers[0];
    let buf = syscall_registers[1];
    let bufsiz = syscall_registers[2];

    do_readlink(thread, AT_FDCWD as _, pathname as _, buf as _, bufsiz)
}

pub fn sys_readlinkat(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let dirfd = syscall_registers[0];
    let pathname = syscall_registers[1];
    let buf = syscall_registers[2];
    let bufsiz = syscall_registers[3];

    do_readlink(thread, dirfd, pathname as _, buf as _, bufsiz)
}

pub fn sys_stat(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let filename = syscall_registers[0];
    let statbuf = syscall_registers[1];

    let filename = read_path(thread, filename)?;

    do_stat(thread, AT_FDCWD as _, filename, statbuf as *mut Stat, 0)
}

/// pread() reads up to count bytes from file descriptor fd at offset offset (from the start of the file) into the buffer
/// starting at buf. The file offset is not changed.
pub async fn sys_pread(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let fd = syscall_registers[0];
    let buf = syscall_registers[1];
    let count = syscall_registers[2];
    let offset = syscall_registers[3];

    let file = thread.files.pin(fd)?;

    if let FileObject::File(file) = file {
        let offset = usize::try_from(offset as i64).map_err(|_| Errno::EINVAL)?;
        let dst = if count == 0 {
            &mut []
        } else {
            thread
                .vm()
                .lock()
                .get_mut_slice::<u8>(buf, count as usize)?
        };
        file.read_at(offset, dst).await
    } else {
        Err(Errno::EBADF)
    }
}

/// pwrite() writes up to count bytes from the buffer starting at buf to the file descriptor fd at offset offset. The file
/// offset is not changed.
pub fn sys_pwrite(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let fd = syscall_registers[0];
    let buf = syscall_registers[1];
    let count = syscall_registers[2];
    let offset = syscall_registers[3];

    if let FileObject::File(file) = thread.files.pin(fd)? {
        let offset = usize::try_from(offset as i64).map_err(|_| Errno::EINVAL)?;
        let src = if count == 0 {
            &[]
        } else {
            thread.vm().lock().get_slice::<u8>(buf, count as usize)?
        };
        file.write_at(offset, src)
    } else {
        Err(Errno::EBADF)
    }
}

pub fn sys_fstat(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let fd = syscall_registers[0];
    let stat = syscall_registers[1];

    let (status, _, _) = stat_fd(thread, fd)?;
    write_user_record(thread, stat, status)
}

fn stat_fd(thread: &Thread, fd: u64) -> KResult<(Stat, Option<Arc<dyn Inode>>, Option<u64>)> {
    let proc = thread.parent.lock();
    let file = thread.files.pin(fd)?;
    let ns = proc.creds.user_ns.clone();
    drop(proc);
    match file {
        FileObject::File(file) => Ok((
            visible_stat(file.metadata()?, ns.as_deref()),
            Some(file.inode),
            file.mount.map(|mount| mount.id),
        )),
        FileObject::Socket(socket) => {
            let local = socket
                .as_any_ref()
                .downcast_ref::<crate::net::unix::UnixSocket>()
                .ok_or(Errno::EBADF)?;
            Ok((Stat::from(crate::sys::socket(local.inode())), None, None))
        }
        _ => Err(Errno::EBADF),
    }
}

/// This system call is used to add, modify, or remove entries in the interest list of the epoll(7) instance referred to by the file descriptor epfd. It requests that the operation op be performed for the target file descriptor, fd.
pub fn sys_epoll_ctl(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    // int epfd, int op, int fd, struct epoll_event *event
    let epfd = syscall_registers[0];
    let op = syscall_registers[1];
    let fd = syscall_registers[2];
    let event = syscall_registers[3];

    let file = thread.files.pin(fd)?;
    if let FileObject::Epoll(epoll) = thread.files.pin(epfd)? {
        let op = EpollOp::try_from(op).map_err(|_| Errno::EINVAL)?;
        let event = if op == EpollOp::EpollCtlDel {
            EpollEvent {
                events: EpollFlags::empty(),
                data: 0,
            }
        } else {
            let input = thread.vm().lock().get_ptr(event)?;
            unsafe { input.read()? }
        };

        epoll.epoll_ctl(fd, &file, op, event)
    } else {
        Err(Errno::EINVAL)
    }
}

/// The epoll_wait() system call waits for events on the epoll(7) instance referred to by the file descriptor epfd. The
/// buffer pointed to by events is used to return information from the ready list about file descriptors in the interest
/// list that have some events available.  Up to maxevents are returned by epoll_wait(). The maxevents argument must be
/// greater than zero.
///
pub async fn sys_epoll_pwait(
    thread: &Arc<Thread>,
    op: u64,
    regs: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let max = regs[2] as i32;
    if max <= 0 || max > i32::MAX / core::mem::size_of::<EpollEvent>() as i32 {
        return Err(Errno::EINVAL);
    }
    let until = if op == super::SYS_EPOLL_PWAIT2 {
        super::select::timeout(thread, regs[3], true)?
    } else {
        deadline(regs[3])
    };
    if op != super::SYS_EPOLL_WAIT {
        super::select::temporary_mask(thread, regs[4], regs[5])?;
    }
    let FileObject::Epoll(epoll) = thread.files.pin(regs[0])? else {
        return Err(Errno::EINVAL);
    };
    // Check the destination before consuming any one-shot or edge events.
    thread
        .vm()
        .lock()
        .get_mut_slice::<EpollEvent>(regs[1], max as usize)?;
    let result = wait(until, |poller| {
        let process = thread.parent.lock();
        if let Some(poller) = poller {
            epoll.subscribe(&process, poller);
        }
        Some(epoll.collect(&process, max as usize)).filter(|events| !events.is_empty())
    })
    .await;
    let Some(result) = result else {
        return Ok(0);
    };
    let output = thread
        .vm()
        .lock()
        .get_mut_slice::<EpollEvent>(regs[1], result.len())?;
    output.clone_from_slice(&result);
    Ok(result.len())
}

/// The system call getdents() reads several linux_dirent structures from the directory referred to by the open file
/// descriptor fd into the buffer pointed to by dirp. The argument count specifies the size of that buffer.
pub fn sys_getdents64(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let fd = syscall_registers[0];
    let addr = syscall_registers[1];
    let count = syscall_registers[2] as usize;
    if count == 0 {
        return Err(Errno::EINVAL);
    }
    if addr == 0 || addr.checked_add(count as u64).is_none() {
        return Err(Errno::EFAULT);
    }
    let FileObject::File(file) = thread.files.pin(fd)? else {
        return Err(Errno::ENOTDIR);
    };
    let mut options = file.file_option.write();
    if !options.open_option.contains(FileOpenOption::READ) {
        return Err(Errno::EBADF);
    }
    let entries = options.cursor.entries()?;
    let mut cursor = options.cursor.offset;
    let buf = thread
        .vm()
        .lock()
        .get_mut_slice::<u8>(addr, count)
        .map_err(|_| Errno::EFAULT)?;
    let header = core::mem::size_of::<Dirent>();
    let mut written = 0;
    // Leave the first entry that doesn't fit for the next getdents64 call.
    while let Some(entry) = entries.get(cursor as usize) {
        let name = &entry.name;
        let size = (header + name.len() + 1).next_multiple_of(QWORD_LEN);
        if size > count - written {
            if written == 0 {
                return Err(Errno::EINVAL);
            }
            break;
        }
        let record = Dirent {
            d_ino: entry.inode as u64,
            d_off: cursor + 1,
            d_reclen: size as u16,
            d_type: DirentType::from_type(&entry.kind).bits(),
        };
        let dst = &mut buf[written..written + size];
        // The checked record size includes the header. User buffers may be unaligned.
        unsafe {
            dst.as_mut_ptr().cast::<Dirent>().write_unaligned(record);
        }
        dst[header..header + name.len()].copy_from_slice(name.as_bytes());
        dst[header + name.len()..].fill(0);
        written += size;
        cursor += 1;
    }
    options.cursor.offset = cursor;
    Ok(written)
}

/// epoll_create() returns a file descripto referring to the new epoll instance. This file descriptor is used for all the
/// subsequent calls to the epoll interface.
pub fn sys_epoll_create(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let size = syscall_registers[0] as i32;
    if size <= 0 {
        return Err(Errno::EINVAL);
    }

    // Size is ignored.
    do_epoll_create(thread, false)
}

/// If flags is 0, then, other than the fact that the obsolete size argument is dropped, epoll_create1() is the same as
/// epoll_create().  The following value can be included in flags to obtain different behavior:
pub fn sys_epoll_create1(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let flags = syscall_registers[0];

    if flags & !0x80000 != 0 {
        return Err(Errno::EINVAL);
    }
    do_epoll_create(thread, flags != 0)
}

/// symlink() creates a symbolic link named linkpath which contains the string target.
pub fn sys_symlink(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let target = syscall_registers[0];
    let linkpath = syscall_registers[1];

    do_symlink(thread, target as _, AT_FDCWD as _, linkpath as _)
}

pub fn sys_symlinkat(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let target = syscall_registers[0];
    let newdirfd = syscall_registers[1];
    let linkpath = syscall_registers[2];

    do_symlink(thread, target as _, newdirfd, linkpath as _)
}

/// mkdir() attempts to create a directory named pathname.
pub fn sys_mkdir(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let pathname = syscall_registers[0];
    let mode = syscall_registers[1];

    let attrs = Create::root(Kind::Dir, mode as u16);
    create_at(thread, AT_FDCWD as _, pathname, attrs)
}

/// The mkdirat() system call operates in exactly the same way as mkdir(), except for the differences described here. If
/// the pathname given in pathname is relative, then it is interpreted relative to the directory referred to by the file
/// descriptor dirfd (rather than relative to the current working directory of the calling process, as is done by mkdir()
/// for a relative pathname).
pub fn sys_mkdirat(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let dirfd = syscall_registers[0];
    let pathname = syscall_registers[1];
    let mode = syscall_registers[2];

    let attrs = Create::root(Kind::Dir, mode as u16);
    create_at(thread, dirfd, pathname, attrs)
}

pub async fn sys_flock(thread: &Thread, fd: u64, op: i32) -> KResult<usize> {
    const LOCK_SH: i32 = 1;
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;
    let (inode, options) = {
        let FileObject::File(file) = thread.files.pin(fd)? else {
            return Err(Errno::EOPNOTSUPP);
        };
        if file.io.is_stream() {
            return Err(Errno::EOPNOTSUPP);
        }
        (file.inode.clone(), file.file_option.clone())
    };
    let exclusive = match op & !LOCK_NB {
        LOCK_SH => false,
        LOCK_EX => true,
        LOCK_UN => {
            options.write().flock = None;
            return Ok(0);
        }
        _ => return Err(Errno::EINVAL),
    };
    let meta = inode.metadata()?;
    if !matches!(meta.type_, Kind::File | Kind::Dir) {
        return Err(Errno::EOPNOTSUPP);
    }
    let key = (meta.dev, meta.inode);
    while !options.write().try_flock(key, exclusive) {
        if op & LOCK_NB != 0 {
            return Err(Errno::EAGAIN);
        }
        wait_for_interrupt().await;
    }
    Ok(0)
}

/// fcntl() performs one of the operations on the open file descriptor fd. The operation is determined by cmd.
pub fn sys_fnctl(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let fd = syscall_registers[0];
    let cmd = syscall_registers[1];
    let arg = syscall_registers[2];

    match FcntlCommand::from(cmd) {
        FcntlCommand::FDupfd | FcntlCommand::FDupfdCloexec => {
            let mut proc = thread.parent.lock();
            let copy = thread
                .files
                .read()
                .get(&fd)
                .ok_or(Errno::EBADF)?
                .dup(u64::from(cmd != 0))?;
            if arg >= proc.limits.nofile() {
                return Err(Errno::EINVAL);
            }
            let new_fd = proc.free_fds(arg).next().ok_or(Errno::EMFILE)?;
            proc.install_fd(new_fd, copy);
            Ok(new_fd as usize)
        }
        op @ (FcntlCommand::FGetFileRwHint | FcntlCommand::FSetFileRwHint) => {
            // Pin the open description before touching a possibly unaligned,
            // demand-paged uint64_t in userspace. Never hold either lock over a fault.
            let FileObject::File(file) = thread.files.pin(fd)? else {
                return Err(Errno::EINVAL);
            };
            let options = file.file_option;
            if op == FcntlCommand::FGetFileRwHint {
                let hint = options.read().write_hint;
                return write_user_record(thread, arg, hint);
            }
            let src = thread.vm().lock().get_slice::<u8>(arg, 8)?;
            let hint = u64::from_ne_bytes(src.try_into().unwrap());
            const RWH_WRITE_LIFE_EXTREME: u64 = 5;
            if hint > RWH_WRITE_LIFE_EXTREME {
                return Err(Errno::EINVAL);
            }
            options.write().write_hint = hint;
            Ok(0)
        }
        op @ (FcntlCommand::FAddSeals | FcntlCommand::FGetSeals) => {
            let FileObject::File(file) = thread.files.pin(fd)? else {
                return Err(Errno::EINVAL);
            };
            if file.path_only() {
                return Err(Errno::EBADF);
            }
            if op == FcntlCommand::FGetSeals {
                return Ok(crate::mm::shared::seals(&*file.inode)? as usize);
            }
            if file.access() & WRITE == 0 {
                return Err(Errno::EPERM);
            }
            crate::mm::shared::seal(&*file.inode, arg as u32).map(|()| 0)
        }
        _ => thread
            .files
            .update(fd, |file| file.fcntl(thread, fd, cmd, arg)),
    }
}

fn do_symlink(
    thread: &Arc<Thread>,
    target: *const u8,
    newdirfd: u64,
    linkpath: *const u8,
) -> KResult<usize> {
    let target = read_path(thread, target as u64)?;
    let linkpath = read_path(thread, linkpath as u64)?;

    let proc = thread.parent.lock();
    let (dirpath, filename) = split_path(&linkpath)?;
    let dir_inode = proc.read_inode_at(newdirfd, dirpath, true)?;

    if target.is_empty() {
        return Err(Errno::ENOENT);
    }
    create_entry(&proc, &dir_inode, filename, Create::symlink(&target, 0, 0))?;
    Ok(0)
}

fn do_stat(
    thread: &Arc<Thread>,
    dfd: u64,
    filename: String,
    statbuf: *mut Stat,
    flag: u64,
) -> KResult<usize> {
    let (status, _, _) = stat_at(thread, dfd, &filename, flag)?;
    write_user_record(thread, statbuf as u64, status)
}

fn stat_at(
    thread: &Thread,
    dirfd: u64,
    path: &str,
    flags: u64,
) -> KResult<(Stat, Option<Arc<dyn Inode>>, Option<u64>)> {
    let path = if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        if dirfd as i32 != AT_FDCWD as i32 {
            return stat_fd(thread, dirfd);
        }
        "."
    } else {
        path
    };
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    let proc = thread.parent.lock();
    let place = proc.resolve_at(dirfd, path, follow, &proc.creds)?;
    Ok((
        visible_stat(place.metadata()?, proc.creds.user_ns.as_deref()),
        Some(place.node),
        place.mount.map(|mount| mount.id),
    ))
}

fn visible_stat(
    mut meta: crate::vfs::Metadata,
    ns: Option<&crate::process::namespace::UserNamespace>,
) -> Stat {
    if let Some(ns) = ns {
        meta.uid = ns.display(meta.uid, false);
        meta.gid = ns.display(meta.gid, true);
    }
    Stat::from(meta)
}

/// The upper bits of `dev` are not used. Its encoding is that of st_rdev.
pub fn sys_mknodat(
    thread: &Arc<Thread>,
    dirfd: u64,
    path: u64,
    mode: u64,
    dev: u32,
) -> KResult<usize> {
    let (kind, rdev) = match mode & 0o170000 {
        0 | 0o100000 => (Kind::File, 0),
        0o010000 => (Kind::NamedPipe, 0),
        0o140000 => (Kind::Socket, 0),
        0o020000 => (Kind::CharDevice, dev as usize),
        0o060000 => (Kind::BlockDevice, dev as usize),
        _ => return Err(Errno::EINVAL),
    };
    if matches!(kind, Kind::CharDevice | Kind::BlockDevice) {
        let p = thread.parent.lock();
        // A node gives access to the device wherever it is.
        if p.creds.user_ns.is_some()
            || !thread.capable(cap::MKNOD)
            || !p.cgroup.allows_mknod(kind == Kind::BlockDevice, rdev)
        {
            return Err(Errno::EPERM);
        }
    }
    let attrs = Create {
        rdev,
        ..Create::root(kind, mode as u16)
    };
    create_at(thread, dirfd, path, attrs)
}

fn create_at(thread: &Thread, dirfd: u64, path: u64, attrs: Create<'_>) -> KResult<usize> {
    let pathname = read_path(thread, path)?;
    if pathname.is_empty() {
        return Err(Errno::ENOENT);
    }
    let (dirname, filename) = split_path(&pathname)?;
    let proc = thread.parent.lock();
    let dir = proc.read_inode_at(dirfd, dirname, true)?;
    if attrs.kind != Kind::Dir && pathname.ends_with('/') {
        return Err(match dir.find(filename) {
            Ok(_) => Errno::EEXIST,
            Err(error) => error,
        });
    }
    create_entry(&proc, &dir, filename, attrs)?;
    Ok(0)
}

fn do_epoll_create(thread: &Arc<Thread>, epoll_cloexec: bool) -> KResult<usize> {
    let mut proc = thread.parent.lock();
    let epoll = EpollInstance::new(epoll_cloexec);
    proc.add_file(FileObject::Epoll(epoll)).map(|fd| fd as _)
}

fn do_readlink(
    thread: &Arc<Thread>,
    dirfd: u64,
    pathname: *const u8,
    buf: *mut u8,
    bufsiz: u64,
) -> KResult<usize> {
    let pathname = read_path(thread, pathname as u64)?;
    let proc = thread.parent.lock();
    if bufsiz == 0 {
        return Err(Errno::EINVAL);
    }
    let inode = if pathname.is_empty() && dirfd as i32 != AT_FDCWD as i32 {
        match thread.files.pin(dirfd)? {
            FileObject::File(file) => file.inode(),
            _ => return Err(Errno::EINVAL),
        }
    } else {
        proc.read_inode_at(dirfd, pathname.as_str(), false)?
    };
    crate::fs::proc::check_access(&*inode, &proc.creds)?;
    drop(proc);
    let target = inode.read_link()?;
    let text = target.text();
    let bytes = text.as_bytes();
    let buf = thread
        .vm()
        .lock()
        .get_mut_slice::<u8>(buf as u64, bufsiz as usize)?;
    let len = bytes.len().min(buf.len());
    buf[..len].copy_from_slice(&bytes[..len]);
    Ok(len)
}

pub fn sys_dup(
    thread: &Arc<Thread>,
    _ctx: &mut ThreadContext,
    regs: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let mut proc = thread.parent.lock();
    let copy = thread
        .files
        .read()
        .get(&regs[0])
        .ok_or(Errno::EBADF)?
        .dup(0)?;
    proc.add_file(copy).map(|n| n as usize)
}
