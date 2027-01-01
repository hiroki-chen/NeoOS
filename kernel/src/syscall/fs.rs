//! Filesystem related system calls.

use crate::process::{
    capabilities as cap,
    credentials::{EXEC, READ, WRITE},
    poller::{wait, Poller},
    Process,
};
use crate::{
    arch::interrupt::timer::monotonic, process::scheduler::wait_for_interrupt, sys::FcntlCommand,
};
use alloc::{string::String, sync::Arc, vec, vec::Vec};
use bitflags::bitflags;
use core::time::Duration;
use rcore_fs::vfs::{FileType as Kind, FsError, INode, Timespec};

use crate::{
    arch::{interrupt::SYSCALL_REGS_NUM, io::IoVec, PAGE_SIZE, QWORD_LEN},
    error::{fserror_to_kerror, Errno, KResult},
    fs::{
        epoll::{EdgeSource, EpollInstance},
        eventfd,
        file::{do_dup, File, FileObject, FileOpenOption, FileType, Seek},
        mount::{self, writable},
        pipe, InodeOpType, AT_FDCWD,
    },
    process::thread::{Thread, ThreadContext},
    sys::{
        Dirent, DirentType, EpollEvent, EpollFlags, EpollOp, PollEvents, Pollfd, Stat, StatFs,
        Statx, AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW, SEEK_CUR, SEEK_END, SEEK_SET,
    },
    utils::{ptr::Ptr, split_path, update_inode_time, INODE_CHANGES},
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
    if let FileObject::Epoll(e) = file {
        return if e.readable(process) {
            events & PollEvents::IN.bits()
        } else {
            0
        };
    }
    if let FileObject::File(f) = file {
        if let Some(signals) = f.signalfd() {
            return if signals.readable(process) {
                events & PollEvents::IN.bits()
            } else {
                0
            };
        }
        if let Some(pty) = f.pty() {
            return crate::sys::poll_mask(events, file.poll().unwrap_or_default(), pty.hung_up());
        }
        if let Some(pipe) = f.pipe() {
            let (status, hung_up) = pipe.readiness();
            return crate::sys::poll_mask(events, status, hung_up);
        }
    }
    let Ok(status) = file.poll() else {
        return PollEvents::ERR.bits();
    };
    let hung_up = matches!(file, FileObject::Socket(s) if s.hangup());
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
    let file = match file {
        FileObject::Epoll(e) => return e.subscribe(process, poller),
        FileObject::Socket(s) => return s.subscribe(events, poller),
        FileObject::File(f) => f,
    };
    if file.signalfd().is_some() {
        process.signal_pollers.lock().add(poller, events);
    } else if let Some((tty, _)) = file.terminal() {
        tty.subscribe(events, poller);
    } else if let Some(pipe) = file.pipe() {
        pipe.subscribe(events, poller);
    } else if let Some(counter) = file.eventfd() {
        counter.subscribe(events, poller);
    } else {
        poller.tick();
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

    if let FileObject::File(mut file) = thread.files.pin(fd)? {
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

pub(super) fn create_entry(
    proc: &Process,
    parent: &Arc<dyn INode>,
    name: &str,
    kind: Kind,
    mode: u64,
    link: Option<&str>,
) -> KResult<Arc<dyn INode>> {
    if name.is_empty() {
        return Err(Errno::EEXIST);
    }
    let node = {
        let _guard = INODE_CHANGES.lock();
        let dir = parent.metadata().map_err(fserror_to_kerror)?;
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
                Err(FsError::EntryNotFound) => denied,
                Err(err) => fserror_to_kerror(err),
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
            proc.creds.gid.effective as usize
        };
        #[cfg(feature = "mount_apfs")]
        if let (Some(target), Some(apfs)) = (
            link,
            parent
                .as_any_ref()
                .downcast_ref::<crate::fs::apfs::AppleFileSystemInode>(),
        ) {
            if target.len() > crate::fs::apfs::meta::MAX_SYMLINK_TARGET {
                return Err(Errno::ENAMETOOLONG);
            }
            return apfs
                .symlink(name, target, proc.creds.uid.effective, gid as u32)
                .map_err(fserror_to_kerror);
        }
        let mut bits = if kind == Kind::SymLink {
            0o777
        } else {
            mode as u16 & 0o3777 & !(proc.umask as u16)
        };
        if !proc.creds.capable(cap::FSETID) && !proc.creds.member(gid) {
            bits &= !0o2000;
        }
        if inherit && kind == Kind::Dir {
            bits |= 0o2000;
        }
        if let Some(dir) = crate::fs::cgroup::node(&**parent) {
            let owner = crate::process::cgroup::Owner {
                uid: proc.creds.uid.effective as usize,
                gid,
                mode: bits,
            };
            return dir.mkdir(name, kind, owner);
        }
        // A partially initialized inode must never be accessible to other users.
        let node = parent.create(name, kind, 0).map_err(fserror_to_kerror)?;
        let result = node.metadata().and_then(|mut meta| {
            meta.mode = (meta.mode & !0o7777) | bits;
            meta.uid = proc.creds.uid.effective as usize;
            meta.gid = gid;
            node.set_metadata(&meta)?;
            if let Some(target) = link {
                if node.write_at(0, target.as_bytes())? != target.len() {
                    return Err(rcore_fs::vfs::FsError::DeviceError);
                }
            }
            Ok(())
        });
        if let Err(error) = result {
            let _ = parent.unlink(name);
            return Err(fserror_to_kerror(error));
        }
        node
    };
    update_inode_time(&node, InodeOpType::all());
    update_inode_time(parent, InodeOpType::ACCESS | InodeOpType::MODIFY);
    Ok(node)
}

fn prepare_open(
    thread: &Arc<Thread>,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<(Arc<dyn INode>, String, Oflags, Kind)> {
    // Get the syscall arguments.
    let dir_fd = syscall_registers[0];
    let path = syscall_registers[1];
    let flags = syscall_registers[2];
    let mode = syscall_registers[3];

    // Open the directory.
    let path = read_path(thread, path)?;
    let mut proc = thread.parent.lock();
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
    let (inode, canonical, kind) = match proc.resolve_with_metadata(dir_fd, &path, follow) {
        Ok((inode, canonical, meta)) => {
            if exclusive {
                return Err(Errno::EEXIST);
            }
            if oflags.contains(Oflags::PATH) {
                if oflags.contains(Oflags::DIRECTORY) && meta.type_ != Kind::Dir {
                    return Err(Errno::ENOTDIR);
                }
                crate::fs::proc::check_access(&*inode, &proc.creds)?;
                return Ok((inode, canonical, oflags, meta.type_));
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
                writable(&*inode)?;
            }
            if matches!(meta.type_, Kind::CharDevice | Kind::BlockDevice)
                && proc
                    .creds
                    .mount_ns
                    .as_ref()
                    .is_some_and(|ns| ns.tree.read().flags(&canonical) & mount::NODEV != 0)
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
            crate::fs::proc::check_access(&*inode, &proc.creds)?;
            if let Some(node) = crate::fs::cgroup::node(&*inode) {
                node.open(&proc.creds);
            }
            if matches!(meta.type_, Kind::CharDevice | Kind::BlockDevice)
                && !proc.cgroup.allows_device(&meta, want)
            {
                return Err(Errno::EPERM);
            }
            if let Some(node) = mount::proc_node(&*inode) {
                // The target may be this very process or a child notifying its
                // parent. Never hold both the caller and target process locks.
                drop(proc);
                node.snapshot().map_err(fserror_to_kerror)?;
                proc = thread.parent.lock();
            }
            (inode, canonical, meta.type_)
        }
        Err(Errno::ENOENT)
            if create && !path.ends_with('/') && !oflags.contains(Oflags::DIRECTORY) =>
        {
            let (dir, name) = split_path(&path)?;
            let (parent, base) = proc.resolve_at(dir_fd, dir, true, &proc.creds)?;
            let inode = create_entry(&proc, &parent, name, Kind::File, mode, None)?;
            (
                inode,
                alloc::format!("{}/{}", base.trim_end_matches('/'), name),
                Kind::File,
            )
        }
        Err(err) => return Err(err),
    };

    let inode = crate::fs::devfs::tty::open(inode, &mut proc, oflags.contains(Oflags::NOCTTY))?;
    Ok((inode, canonical, oflags, kind))
}

pub async fn sys_openat(thread: &Arc<Thread>, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    // A FIFO may wait for an opener in another thread of the same process.
    // Release the process lock before the rendezvous.
    let (mut inode, canonical, oflags, kind) = prepare_open(thread, regs)?;
    let options = oflags.to_open_options();
    let ty = if kind == Kind::NamedPipe && !oflags.contains(Oflags::PATH) {
        inode = pipe::PipeEnd::open_fifo(
            inode,
            options.contains(FileOpenOption::READ),
            options.contains(FileOpenOption::WRITE),
            oflags.contains(Oflags::NONBLOCK),
        )
        .await?;
        FileType::PIPE
    } else {
        FileType::CONVENTIONAL
    };
    let mut file = File::opened(
        inode,
        canonical,
        kind == Kind::Dir,
        oflags.contains(Oflags::CLOEXEC),
        options,
        ty,
    );
    if oflags.contains(Oflags::TRUNCATE)
        && options.contains(FileOpenOption::WRITE)
        && !file
            .inode
            .as_any_ref()
            .downcast_ref::<crate::fs::proc::ProcInode>()
            .is_some_and(|node| node.is_id_map())
    {
        match kind {
            rcore_fs::vfs::FileType::File => file.resize(0)?,
            rcore_fs::vfs::FileType::Dir => return Err(Errno::EISDIR),
            _ => {}
        }
    }

    let mut p = thread.parent.lock();
    file.mount_id = p
        .creds
        .mount_ns
        .as_ref()
        .map(|ns| ns.tree.read().mount_id(&file.path));
    let fd = p.add_file(FileObject::File(file))?;
    Ok(fd as _)
}

pub fn sys_truncate(thread: &Thread, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    let size = usize::try_from(regs[1] as i64).map_err(|_| Errno::EINVAL)?;
    let path = read_path(thread, regs[0])?;
    let inode = {
        let proc = thread.parent.lock();
        let (inode, _, meta) = proc.resolve_with_metadata(AT_FDCWD as _, &path, true)?;
        match meta.type_ {
            Kind::Dir => return Err(Errno::EISDIR),
            Kind::File => {}
            _ => return Err(Errno::EINVAL),
        }
        writable(&*inode)?;
        proc.creds.check(&meta, WRITE)?;
        crate::fs::proc::check_access(&*inode, &proc.creds)?;
        inode
    };
    crate::mm::shared::resize(&*inode, size).map_err(fserror_to_kerror)?;
    update_inode_time(&inode, InodeOpType::MODIFY);
    Ok(0)
}

pub fn sys_ftruncate(thread: &Arc<Thread>, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    let size = usize::try_from(regs[1] as i64).map_err(|_| Errno::EINVAL)?;
    match thread.files.pin(regs[0])? {
        FileObject::File(file) => file.resize(size).map(|()| 0),
        _ => Err(Errno::EINVAL),
    }
}

pub async fn sys_sync_file(thread: &Arc<Thread>, fd: u64, data_only: bool) -> KResult<usize> {
    // Pin the open inode across a possible handoff, even if a sibling
    // closes or reuses fd. Never hold the process lock across disk I/O.
    let inode = {
        match thread.files.pin(fd)? {
            FileObject::File(file) if !file.ty.is_stream() => file.inode(),
            _ => return Err(Errno::EINVAL),
        }
    };
    #[cfg(all(feature = "apfs", feature = "apfs_write"))]
    if let Some(node) = inode
        .as_any_ref()
        .downcast_ref::<crate::fs::apfs::AppleFileSystemInode>()
    {
        if node.sync_is_complete() {
            return Ok(0);
        }
        // Allow ready writers to join an actual publication.
        if crate::process::scheduler::runnable() > 1 {
            crate::process::Yield::default().await;
        }
    }
    let result = if data_only {
        inode.sync_data()
    } else {
        inode.sync_all()
    };
    result.map(|()| 0).map_err(fserror_to_kerror)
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
        file.signalfd().ok_or(Errno::EINVAL)?.subscribe(mask);
        let woken = proc.signal_pollers.lock().take(PollEvents::IN);
        drop(woken);
        return Ok(fd as usize);
    }
    let options = Oflags::from_bits_truncate(flags);
    let file = File::new(
        Arc::new(SignalFd::new(mask)),
        "anon_inode:[signalfd]",
        options.contains(Oflags::CLOEXEC),
        options.to_open_options(),
        FileType::SIGNALFD,
    );
    Ok(proc.add_file(FileObject::File(file))? as usize)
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
        Arc::new(counter),
        "anon_inode:[eventfd]",
        options.contains(Oflags::CLOEXEC),
        options.to_open_options(),
        FileType::EVENTFD,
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
    let owner = pipe::Owner {
        uid: proc.creds.uid.effective as usize,
        gid: proc.creds.gid.effective as usize,
        mode: 0o600,
    };
    let (reader, writer) = pipe::PipeEnd::pair(id as usize, owner);
    let path = alloc::format!("pipe:[{id}]");
    for (fd, end, mut mode) in [
        (read_fd, reader, FileOpenOption::READ),
        (write_fd, writer, FileOpenOption::WRITE),
    ] {
        mode.set(
            FileOpenOption::NON_BLOCKING,
            flags.contains(Oflags::NONBLOCK),
        );
        let file = File::new(
            end,
            &path,
            flags.contains(Oflags::CLOEXEC),
            mode,
            FileType::PIPE,
        );
        proc.install_fd(fd, FileObject::File(file));
    }
    Ok(0)
}

pub async fn sys_ioctl(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let file_fd = syscall_registers[0];
    let cmd = syscall_registers[1];
    let arg1 = syscall_registers[2];
    let arg2 = syscall_registers[3];
    let arg3 = syscall_registers[4];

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
    file.ioctl(cmd, [arg1, arg2, arg3])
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
    let inode = cache.pin(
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
            match file.ty {
                FileType::PIPE if file.pipe()?.backing().is_none() => {}
                FileType::EVENTFD if len == 8 => {}
                _ => return None,
            }
            let inode = file.inode.clone();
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
            Some(inode)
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
    let (n, peer) = if let Some(pipe) = inode.as_any_ref().downcast_ref::<pipe::PipeEnd>() {
        pipe.try_ready(write, buf)?
    } else {
        let event = inode.as_any_ref().downcast_ref::<eventfd::EventFd>()?;
        event.try_ready(write, buf.try_into().ok()?)?;
        (8, None)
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
    if !matches!(file, FileObject::File(f) if f.ty == FileType::PIPE && !f.nonblocking()) {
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
    let meta = dir.metadata().map_err(fserror_to_kerror)?;
    if meta.type_ != Kind::Dir {
        return Err(Errno::ENOTDIR);
    }
    proc.creds.check(&meta, EXEC)?;
    // The cwd is stored as an absolute path. Do not silently switch to a
    // replacement directory if the descriptor's original name was reused.
    let current = proc
        .read_inode(&dir.path)?
        .metadata()
        .map_err(fserror_to_kerror)?;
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
    let (inode, realpath) = proc.resolve_at(AT_FDCWD as _, &pathname, true, &proc.creds)?;
    let metadata = inode.metadata().map_err(fserror_to_kerror)?;
    if metadata.type_ != Kind::Dir {
        return Err(Errno::ENOTDIR);
    }
    proc.creds.check(&metadata, EXEC)?;
    proc.cwd = realpath;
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
        if write.contains(FileOpenOption::APPEND) || !dst.inode.as_any_ref().is::<NullINode>() {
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
    if matches!(&src, FileObject::File(f) if f.ty.is_stream()) {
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
        if let FileObject::File(mut f) = src {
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

fn filesystem_inode(thread: &Thread, fd: u64) -> KResult<Arc<dyn INode>> {
    match thread.files.pin(fd)? {
        FileObject::File(file) => Ok(file
            .pipe()
            .and_then(pipe::PipeEnd::backing)
            .cloned()
            .unwrap_or_else(|| file.inode())),
        _ => Err(Errno::EBADF),
    }
}

pub fn sys_syncfs(thread: &Thread, fd: u64) -> KResult<usize> {
    // Pin the inode, then drop the process lock before a possible checkpoint.
    let inode = filesystem_inode(thread, fd)?;
    match inode.metadata().map_err(fserror_to_kerror)?.dev {
        // Anonymous streams and direct tty descriptors have no disk backing.
        pipe::DEVICE_ID
        | eventfd::DEVICE_ID
        | crate::fs::devfs::DEVICE_ID
        | crate::fs::devfs::DEVPTS_ID => Ok(0),
        _ => sync_filesystem(thread, &*inode.fs()),
    }
}

/// A checkpoint can hold this CPU for over a second. Let other tasks run
/// elsewhere, unless they could be siblings of the caller. Those would
/// spin on their new CPUs until the caller gives up the kernel turn.
pub(super) fn sync_filesystem(
    thread: &Thread,
    fs: &dyn rcore_fs::vfs::FileSystem,
) -> KResult<usize> {
    let alone = thread.parent.lock().threads.len() == 1;
    let _vacancy = alone.then(|| crate::process::scheduler::SCHEDULER.vacate());
    fs.sync().map(|()| 0).map_err(fserror_to_kerror)
}

pub fn sys_statfs(thread: &Thread, by_fd: bool, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    use rcore_fs::vfs::FileSystem;
    let inode = if by_fd {
        filesystem_inode(thread, regs[0])?
    } else {
        let path = read_path(thread, regs[0])?;
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        thread.parent.lock().read_inode(&path)?
    };
    let dev = inode.metadata().map_err(fserror_to_kerror)?.dev;
    // The initial stdio descriptors refer directly to the tty, outside MountFS.
    let info = if dev == crate::fs::devfs::DEVICE_ID {
        crate::fs::devfs::DEV_FS.info()
    } else if dev == crate::fs::devfs::DEVPTS_ID {
        crate::fs::devfs::DEV_PTS.info()
    } else if matches!(dev, pipe::DEVICE_ID | eventfd::DEVICE_ID) {
        rcore_fs::vfs::FsInfo {
            bsize: PAGE_SIZE,
            frsize: PAGE_SIZE,
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 0,
            ffree: 0,
            namemax: 255,
        }
    } else {
        inode.fs().info()
    };
    let (magic, readonly) = match dev {
        crate::fs::devfs::DEVICE_ID => (0x1373, false),
        pipe::DEVICE_ID => (0x50495045, false),
        eventfd::DEVICE_ID => (0x09041934, false),
        crate::fs::devfs::DEVPTS_ID => (0x1cd1, false),
        crate::fs::proc::PROC_ID => (0x9fa0, true),
        crate::fs::proc::SYS_ID => (0x62656572, true),
        crate::fs::proc::NAMESPACE_ID => (0x6e736673, false),
        crate::fs::proc::JOURNAL_ID => (u32::from_le_bytes(*b"NLOG"), true),
        crate::fs::cgroup::DEVICE_ID => (crate::fs::cgroup::MAGIC, false),
        #[cfg(feature = "mount_apfs")]
        _ => (
            u32::from_le_bytes(*crate::fs::apfs::meta::APFS_MAGIC),
            !cfg!(feature = "apfs_write"),
        ),
        #[cfg(feature = "mount_sfs")]
        _ => (crate::fs::sfs::MAGIC, false),
    };
    let stat = StatFs {
        f_type: magic as u64,
        f_bsize: info.bsize as u64,
        f_blocks: info.blocks as u64,
        f_bfree: info.bfree as u64,
        f_bavail: info.bavail as u64,
        f_files: info.files as u64,
        f_ffree: info.ffree as u64,
        f_fsid: [dev as u32, magic],
        f_namelen: info.namemax as u64,
        f_frsize: info.frsize as u64,
        f_flags: 0x20 | u64::from(readonly), // ST_VALID | ST_RDONLY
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
        .and_then(|node| {
            node.as_any_ref()
                .downcast_ref::<crate::fs::apfs::AppleFileSystemInode>()
        })
        .map(|node| node.creation_time());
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
            .0
    };
    if mode & WRITE as u64 != 0 {
        writable(&*inode)?;
    }
    creds.check(&inode.metadata().map_err(fserror_to_kerror)?, mode as u16)?;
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
    let _guard = INODE_CHANGES.lock();
    let mut meta = inode.metadata().map_err(fserror_to_kerror)?;
    if !thread.capable(cap::FOWNER) && !proc.creds.owns(&meta) {
        if !pair.iter().all(|t| t[1] == UTIME_NOW) {
            return Err(Errno::EPERM);
        }
        proc.creds.check(&meta, WRITE)?;
    }
    let clock = crate::time::realtime()?;
    let now = Timespec {
        sec: clock.as_secs() as i64,
        nsec: clock.subsec_nanos() as i32,
    };
    let update = |[sec, nsec]: [i64; 2], old| match nsec {
        UTIME_NOW => now,
        UTIME_OMIT => old,
        _ => Timespec {
            sec,
            nsec: nsec as i32,
        },
    };
    meta.atime = update(pair[0], meta.atime);
    meta.mtime = update(pair[1], meta.mtime);
    meta.ctime = now;
    inode.set_metadata(&meta).map_err(fserror_to_kerror)?;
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
    let _guard = INODE_CHANGES.lock();
    let mut meta = inode.metadata().map_err(fserror_to_kerror)?;
    let chmod = matches!(syscall, SYS_CHMOD | SYS_FCHMOD | SYS_FCHMODAT);
    if !creds.owns(&meta) && !thread.capable(if chmod { cap::FOWNER } else { cap::CHOWN }) {
        return Err(Errno::EPERM);
    }
    let arg = 1 + at as usize;
    if chmod {
        meta.mode = (meta.mode & !0o7777) | (regs[arg] as u16 & 0o7777);
        if !thread.capable(cap::FSETID) && !creds.member(meta.gid) {
            meta.mode &= !0o2000;
        }
    } else {
        let mut uid = regs[arg] as u32;
        let mut gid = regs[arg + 1] as u32;
        if let Some(ns) = &creds.user_ns {
            uid = ns.translate(uid, false)?;
            gid = ns.translate(gid, true)?;
        }
        if uid != u32::MAX {
            if !thread.capable(cap::CHOWN) && meta.uid != uid as usize {
                return Err(Errno::EPERM);
            }
            meta.uid = uid as usize;
        }
        if gid != u32::MAX {
            if !thread.capable(cap::CHOWN)
                && !creds.member(gid as usize)
                && meta.gid != gid as usize
            {
                return Err(Errno::EPERM);
            }
            meta.gid = gid as usize;
        }
        if meta.type_ != Kind::Dir {
            meta.mode &= !0o6000;
        }
    }
    // Use whole seconds like update_inode_time, so that a later write within
    // the same second cannot move ctime backwards.
    meta.ctime = Timespec {
        sec: crate::time::realtime()?.as_secs() as _,
        nsec: 0,
    };
    inode.set_metadata(&meta).map_err(fserror_to_kerror)?;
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
    let (parent, base) = proc.resolve_at(dirfd, dir, true, &proc.creds)?;
    if let Some(ns) = &proc.creds.mount_ns {
        ns.tree.read().check_change(&base, name)?;
    }
    writable(&*parent)?;
    let _guard = INODE_CHANGES.lock();
    if matches!(name, "." | "..") {
        return Err(Errno::EINVAL);
    }
    let dir = parent.metadata().map_err(fserror_to_kerror)?;
    proc.creds.check(&dir, EXEC)?;
    let node = parent.find(name).map_err(fserror_to_kerror)?;
    let meta = node.metadata().map_err(fserror_to_kerror)?;
    proc.creds.check_remove(&dir, &meta)?;
    let is_dir = meta.type_ == Kind::Dir;
    if is_dir && flags == 0 {
        return Err(Errno::EISDIR);
    }
    if !is_dir && (flags == AT_REMOVEDIR || path.ends_with('/')) {
        return Err(Errno::ENOTDIR);
    }
    // The control files of a cgroup only disappear with their directory.
    if !is_dir && crate::fs::cgroup::node(&*node).is_some() {
        return Err(Errno::EPERM);
    }
    parent.unlink(name).map_err(fserror_to_kerror)?;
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
    let (parent, base) = proc.resolve_at(from_fd, dir, true, &proc.creds)?;
    let (other, target_dir) = proc.resolve_at(to_fd, dest, true, &proc.creds)?;
    if let Some(ns) = &proc.creds.mount_ns {
        let tree = ns.tree.read();
        tree.check_change(&base, old)?;
        tree.check_change(&target_dir, new)?;
        if tree.mount_id(&base) != tree.mount_id(&target_dir) {
            return Err(Errno::EXDEV);
        }
    }
    writable(&*parent)?;
    writable(&*other)?;
    let _guard = INODE_CHANGES.lock();
    if matches!(old, "." | "..") || matches!(new, "." | "..") {
        return Err(Errno::EINVAL);
    }
    let src = parent.metadata().map_err(fserror_to_kerror)?;
    let dst = other.metadata().map_err(fserror_to_kerror)?;
    proc.creds.check(&src, WRITE | EXEC)?;
    proc.creds.check(&dst, WRITE | EXEC)?;
    let node = parent
        .find(old)
        .and_then(|n| n.metadata())
        .map_err(fserror_to_kerror)?;
    proc.creds.check_remove(&src, &node)?;
    if (source.ends_with('/') || target.ends_with('/')) && node.type_ != Kind::Dir {
        return Err(Errno::ENOTDIR);
    }
    if node.type_ == Kind::Dir && src.inode != dst.inode {
        proc.creds.check(&node, WRITE)?;
    }
    match other.find(new) {
        Ok(entry) => proc
            .creds
            .check_remove(&dst, &entry.metadata().map_err(fserror_to_kerror)?)?,
        Err(FsError::EntryNotFound) => (),
        Err(err) => return Err(fserror_to_kerror(err)),
    }
    parent.move_(old, &other, new).map_err(fserror_to_kerror)?;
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
    let mounts = proc.creds.mount_ns.as_ref();
    let (inode, src_mount) = if !source.is_empty() || from_fd as i32 == AT_FDCWD as i32 {
        let src = if source.is_empty() { "." } else { &source };
        let (inode, path) =
            proc.resolve_at(from_fd, src, flags & AT_SYMLINK_FOLLOW != 0, &proc.creds)?;
        (inode, mounts.map(|ns| ns.tree.read().mount_id(&path)))
    } else {
        match thread.files.pin(from_fd)? {
            FileObject::File(file) => (file.inode(), file.mount_id),
            _ => return Err(Errno::EBADF),
        }
    };
    let (parent, base) = proc.resolve_at(to_fd, dir, true, &proc.creds)?;
    if let Some(ns) = mounts {
        if src_mount != Some(ns.tree.read().mount_id(&base)) {
            return Err(Errno::EXDEV);
        }
    }
    writable(&*parent)?;
    writable(&*inode)?;
    let _guard = INODE_CHANGES.lock();
    let dst = parent.metadata().map_err(fserror_to_kerror)?;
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
            Err(e) => fserror_to_kerror(e),
        });
    }
    if !Arc::ptr_eq(&parent.fs(), &inode.fs()) {
        return Err(Errno::EXDEV);
    }
    let src = inode.metadata().map_err(fserror_to_kerror)?;
    if src.type_ == Kind::Dir || (!thread.capable(cap::FOWNER) && !proc.creds.owns(&src)) {
        return Err(Errno::EPERM);
    }
    if src.nlinks == 0 {
        return Err(Errno::ENOENT);
    }
    parent.link(name, &inode).map_err(fserror_to_kerror)?;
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

fn stat_fd(thread: &Thread, fd: u64) -> KResult<(Stat, Option<Arc<dyn INode>>, Option<u64>)> {
    let proc = thread.parent.lock();
    let file = thread.files.pin(fd)?;
    let ns = proc.creds.user_ns.clone();
    drop(proc);
    match file {
        FileObject::File(file) => Ok((
            visible_stat(file.metadata().map_err(fserror_to_kerror)?, ns.as_deref()),
            Some(file.inode),
            file.mount_id,
        )),
        FileObject::Socket(socket) => {
            let local = socket
                .as_any_ref()
                .downcast_ref::<crate::net::unix::UnixSocket>()
                .ok_or(Errno::EBADF)?;
            Ok((Stat::socket(local.inode()), None, None))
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
    let entries = file.entries.as_ref().ok_or(Errno::ENOTDIR)?;
    let buf = thread
        .vm()
        .lock()
        .get_mut_slice::<u8>(addr, count)
        .map_err(|_| Errno::EFAULT)?;
    let header = core::mem::size_of::<Dirent>();
    let mut written = 0;
    // Leave the first entry that doesn't fit for the next getdents64 call.
    while let Some((inode, name)) = entries.get(options.offset as usize) {
        let size = (header + name.len() + 1).next_multiple_of(QWORD_LEN);
        if size > count - written {
            if written == 0 {
                return Err(Errno::EINVAL);
            }
            break;
        }
        let child = match file.inode.find(name) {
            Ok(child) => child,
            Err(FsError::EntryNotFound) => {
                // This name was unlinked after the directory was opened.
                options.offset += 1;
                continue;
            }
            Err(error) => return Err(fserror_to_kerror(error)),
        };
        let ty = child.metadata().map_err(fserror_to_kerror)?.type_;
        let record = Dirent {
            d_ino: *inode as u64,
            d_off: options.offset + 1,
            d_reclen: size as u16,
            d_type: DirentType::from_type(&ty).bits(),
        };
        let dst = &mut buf[written..written + size];
        unsafe {
            dst.as_mut_ptr().cast::<Dirent>().write_unaligned(record);
        }
        dst[header..header + name.len()].copy_from_slice(name.as_bytes());
        dst[header + name.len()..].fill(0);
        written += size;
        options.offset += 1;
    }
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

    create_at(thread, AT_FDCWD as _, pathname, Kind::Dir, mode)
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

    create_at(thread, dirfd, pathname, Kind::Dir, mode)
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
        if file.ty.is_stream() {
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
    let meta = inode.metadata().map_err(fserror_to_kerror)?;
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
    create_entry(
        &proc,
        &dir_inode,
        filename,
        Kind::SymLink,
        0o777,
        Some(&target),
    )?;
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
) -> KResult<(Stat, Option<Arc<dyn INode>>, Option<u64>)> {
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
    let (node, canonical, metadata) = proc.resolve_with_metadata(dirfd, path, follow)?;
    let mount_id = proc
        .creds
        .mount_ns
        .as_ref()
        .map(|ns| ns.tree.read().mount_id(&canonical));
    Ok((
        visible_stat(metadata, proc.creds.user_ns.as_deref()),
        Some(node),
        mount_id,
    ))
}

fn visible_stat(
    mut meta: rcore_fs::vfs::Metadata,
    ns: Option<&crate::process::namespace::UserNamespace>,
) -> Stat {
    if let Some(ns) = ns {
        meta.uid = ns.display(meta.uid as u32, false) as usize;
        meta.gid = ns.display(meta.gid as u32, true) as usize;
    }
    Stat::from(meta)
}

pub fn sys_mknodat(thread: &Arc<Thread>, dirfd: u64, path: u64, mode: u64) -> KResult<usize> {
    let kind = match mode & 0o170000 {
        0 | 0o100000 => Kind::File,
        0o010000 => Kind::NamedPipe,
        0o020000 | 0o060000 => return Err(Errno::EPERM),
        _ => return Err(Errno::EINVAL),
    };
    create_at(thread, dirfd, path, kind, mode)
}

fn create_at(thread: &Thread, dirfd: u64, path: u64, kind: Kind, mode: u64) -> KResult<usize> {
    let pathname = read_path(thread, path)?;
    if pathname.is_empty() {
        return Err(Errno::ENOENT);
    }
    let (dirname, filename) = split_path(&pathname)?;
    let proc = thread.parent.lock();
    let dir = proc.read_inode_at(dirfd, dirname, true)?;
    if kind != Kind::Dir && pathname.ends_with('/') {
        return Err(match dir.find(filename) {
            Ok(_) => Errno::EEXIST,
            Err(error) => fserror_to_kerror(error),
        });
    }
    create_entry(&proc, &dir, filename, kind, mode, None)?;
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
    if inode.metadata().map_err(|_| Errno::EINVAL)?.type_ == rcore_fs::vfs::FileType::SymLink {
        let buf = thread
            .vm()
            .lock()
            .get_mut_slice::<u8>(buf as u64, bufsiz as usize)?;
        let len = inode.read_at(0, buf).map_err(fserror_to_kerror)?;
        Ok(len)
    } else {
        Err(Errno::EINVAL)
    }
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
