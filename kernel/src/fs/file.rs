//! Open descriptions shared by dup and fork.

use crate::vfs::{Cursor, Inode, Metadata, Mounted, Opened, PollStatus, Seek};
use alloc::{boxed::Box, string::ToString, sync::Arc};
use bitflags::bitflags;
use spin::RwLock;

use crate::{
    error::{Errno, KResult},
    function, kwarn,
    memory::KernelFrameAllocator,
    mm::{
        callback::{Backing, FileArenaCallback, FileMapMode},
        shared::{self, SharedFile},
        Arena, ArenaType,
    },
    net::Socket,
    process::{
        credentials::{READ, WRITE},
        poller::Poller,
        thread::{current, Thread},
        Process,
    },
    signal::{send_signal, SigInfo, Signal},
    sys::FcntlCommand,
    syscall::Oflags,
    utils::{accessed, modified},
};

use super::{
    devfs::tty::{Pty, Tty},
    epoll::{EdgeSource, EpollInstance},
    eventfd::EventFd,
    mount::NOEXEC,
    pipe,
    signalfd::SignalFd,
};

bitflags! {
        #[derive(Default)]
        pub struct FileOpenOption: u8{
            const READ = 0b0001;
            const WRITE = 0b0010;
            const APPEND = 0b0100;
            // async?
            const NON_BLOCKING = 0b1000;
            const DSYNC = 0b10000;
            const SYNC = 0b100000;
            const DIRECT = 0b1000000;
        }
}

pub struct OpenContext<'a> {
    pub thread: &'a Thread,
    pub creds: &'a crate::process::credentials::Credentials,
    pub flags: Oflags,
    pub node: Arc<dyn Inode>,
}

/// These operations may lock a process. Never call with a cursor guard.
pub trait Control: Send + Sync {
    fn read(&self, offset: usize, buf: &mut [u8]) -> KResult<usize>;
    fn write(&self, offset: usize, buf: &[u8]) -> KResult<usize>;
}

#[derive(Clone)]
pub enum OpenFile {
    Regular(PollStatus),
    Pipe(Arc<pipe::PipeEnd>),
    Event(Arc<EventFd>),
    Signal(Arc<SignalFd>),
    Console(Arc<Tty>),
    Pty(Arc<Pty>),
    Control {
        ops: Arc<dyn Control>,
        ready: PollStatus,
    },
}

impl OpenFile {
    pub fn regular(read: bool, write: bool) -> Self {
        Self::Regular(PollStatus {
            read,
            write,
            error: false,
        })
    }

    pub async fn open(ctx: &mut OpenContext<'_>, kind: crate::vfs::FileType) -> KResult<Self> {
        if ctx.flags.contains(Oflags::PATH) {
            return Ok(Self::regular(false, false));
        }
        if kind == crate::vfs::FileType::NamedPipe {
            let options = ctx.flags.to_open_options();
            let end = pipe::PipeEnd::open_fifo(
                ctx.node.clone(),
                options.contains(FileOpenOption::READ),
                options.contains(FileOpenOption::WRITE),
                ctx.flags.contains(Oflags::NONBLOCK),
            )
            .await?;
            return Ok(Self::Pipe(end));
        }
        ctx.node.clone().open(ctx)
    }

    pub fn readiness(&self, process: &Process) -> (PollStatus, bool) {
        let status = match self {
            Self::Regular(status) => *status,
            Self::Pipe(end) => return end.readiness(),
            Self::Event(event) => event.status(),
            Self::Signal(signals) => PollStatus {
                read: signals.readable(process),
                ..PollStatus::default()
            },
            Self::Console(tty) => tty.status(),
            Self::Pty(pty) => return pty.readiness(),
            Self::Control { ready, .. } => *ready,
        };
        (status, false)
    }

    pub fn subscribe(&self, process: &Process, events: u16, poller: &Poller) {
        match self {
            Self::Signal(_) => process.signal_pollers.lock().add(poller, events),
            Self::Pipe(end) => end.subscribe(events, poller),
            Self::Event(event) => event.subscribe(events, poller),
            Self::Console(tty) => tty.subscribe(events, poller),
            Self::Pty(pty) => pty.subscribe(events, poller),
            Self::Regular(_) | Self::Control { .. } => poller.tick(),
        }
    }

    pub fn is_stream(&self) -> bool {
        matches!(self, Self::Pipe(_) | Self::Event(_) | Self::Signal(_))
    }
}

#[derive(Debug)]
pub struct FileOption {
    /// How the file is opened.
    pub open_option: FileOpenOption,
    /// Owned by the open description until unlock or the last close.
    pub(crate) flock: Option<super::flock::Lock>,
    pub cursor: Cursor,
    /// Advisory write lifetime for this open file description, shared by dup and fork.
    pub(crate) write_hint: u64,
}

/// A descriptor holds its own close-on-exec flag. The cursor, endpoint
/// and status flags are shared across dup and fork.
#[derive(Clone)]
pub struct File {
    /// The Inode `File` points to.
    pub inode: Arc<dyn Inode>,
    /// Immutable open-time name. Pinning the file for a syscall must not
    /// allocate and copy the path on every read or write.
    pub path: Arc<str>,
    /// None for objects that are in no mount, such as pipes.
    pub mount: Option<Mounted>,
    path_only: bool,
    pub fd_cloexec: bool,
    pub file_option: Arc<RwLock<FileOption>>,
    pub io: OpenFile,
}

impl File {
    pub fn new(
        inode: Arc<dyn Inode>,
        path: &str,
        fd_cloexec: bool,
        open_option: FileOpenOption,
        io: OpenFile,
    ) -> Self {
        Self::with_cursor(
            inode,
            path.into(),
            Cursor::default(),
            fd_cloexec,
            open_option,
            io,
        )
    }

    pub(crate) fn with_cursor(
        inode: Arc<dyn Inode>,
        path: Arc<str>,
        cursor: Cursor,
        fd_cloexec: bool,
        open_option: FileOpenOption,
        io: OpenFile,
    ) -> Self {
        Self {
            mount: None,
            path_only: !open_option.intersects(FileOpenOption::READ | FileOpenOption::WRITE),
            path,
            fd_cloexec,
            file_option: Arc::new(RwLock::new(FileOption {
                cursor,
                flock: None,
                open_option,
                write_hint: 0,
            })),
            inode,
            io,
        }
    }

    pub fn clone(&self, fd_cloexec: bool) -> Self {
        Self {
            fd_cloexec,
            ..Clone::clone(self)
        }
    }

    /// What a link to this file leads to.
    pub fn opened(&self) -> Opened {
        Opened {
            node: self.inode.clone(),
            path: self.path.clone(),
            mount: self.mount,
        }
    }

    /// The access mode, as in the permission bits of a file.
    pub fn access(&self) -> u16 {
        let options = self.file_option.read().open_option;
        let bit = |option, bit| if options.contains(option) { bit } else { 0 };
        bit(FileOpenOption::READ, READ) | bit(FileOpenOption::WRITE, WRITE)
    }

    fn noexec(&self) -> bool {
        self.mount.is_some_and(|mount| mount.flags & NOEXEC != 0)
    }

    pub fn path_only(&self) -> bool {
        self.path_only
    }

    pub fn terminal(&self) -> Option<(&Arc<Tty>, bool)> {
        match &self.io {
            OpenFile::Console(tty) => Some((tty, false)),
            OpenFile::Pty(pty) => Some(pty.endpoint()),
            _ => None,
        }
    }

    pub fn pipe(&self) -> Option<&pipe::PipeEnd> {
        if let OpenFile::Pipe(end) = &self.io {
            Some(end)
        } else {
            None
        }
    }

    fn terminal_flags(&self, want: FileOpenOption) -> KResult<bool> {
        let flags = self.file_option.read().open_option;
        if !flags.contains(want) {
            return Err(Errno::EBADF);
        }
        Ok(flags.contains(FileOpenOption::NON_BLOCKING))
    }

    pub fn nonblocking(&self) -> bool {
        self.file_option
            .read()
            .open_option
            .contains(FileOpenOption::NON_BLOCKING)
    }

    /// Finish all file operations before taking the VM lock. The caller
    /// chooses a free address and installs this mapping in a single edit.
    pub fn prepare_mmap(
        &self,
        length: u64,
        offset: u64,
        prot: crate::sys::Prot,
        flags: u64,
    ) -> KResult<impl FnOnce(u64) -> Arena> {
        if self.io.is_stream() {
            return Err(Errno::ENODEV);
        }
        let options = self.file_option.read().open_option;
        if !options.contains(FileOpenOption::READ)
            || (flags & crate::sys::MAP_SHARED != 0
                && prot.contains(crate::sys::Prot::PROT_WRITE)
                && !options.contains(FileOpenOption::WRITE))
            || self.inode.metadata()?.type_ != crate::vfs::FileType::File
        {
            return Err(Errno::EACCES);
        }
        if self.noexec() && prot.contains(crate::sys::Prot::PROT_EXEC) {
            return Err(Errno::EPERM);
        }

        let writable = options.contains(FileOpenOption::WRITE);
        let (shared, mode) = if flags & crate::sys::MAP_SHARED == 0 {
            (None, FileMapMode::Private)
        } else {
            let shared = SharedFile::open(&self.inode, writable);
            // A seal can forbid what the descriptor allows.
            if shared.as_ref().map_or(writable, |shared| shared.writable()) {
                (shared, FileMapMode::SharedWritable)
            } else if prot.contains(crate::sys::Prot::PROT_WRITE) {
                return Err(Errno::EPERM);
            } else {
                (shared, FileMapMode::SharedReadOnly)
            }
        };
        let name = self.path.to_string().into();
        let mut backing = Box::new(FileArenaCallback {
            shared,
            file: self.inode.clone(),
            mode,
            noexec: self.noexec(),
            mem_start: 0,
            file_start: offset,
            file_end: offset.checked_add(length).ok_or(Errno::EOVERFLOW)?,
            frame_allocator: KernelFrameAllocator,
        });
        Ok(move |addr| {
            backing.mem_start = addr;
            Arena {
                range: addr..addr + length,
                flags: prot.into(),
                backing: Backing::File(backing),
                ty: ArenaType::Heap,
                name,
            }
        })
    }

    pub fn set_option(&self, option: FileOpenOption) {
        let mut current = self.file_option.write();
        let mutable =
            FileOpenOption::NON_BLOCKING | FileOpenOption::APPEND | FileOpenOption::DIRECT;
        current.open_option.remove(mutable);
        current.open_option.insert(option & mutable);
    }

    /// A positioned read never uses or moves the shared file offset.
    pub async fn read_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        self.read_inner(Some(offset), buf).await
    }

    async fn read_inner(&self, position: Option<usize>, buf: &mut [u8]) -> KResult<usize> {
        if position.is_some() && (self.io.is_stream() || matches!(self.io, OpenFile::Pty(_))) {
            return Err(Errno::ESPIPE);
        }
        match &self.io {
            OpenFile::Signal(signals) => return signals.read(buf, self.nonblocking()).await,
            OpenFile::Event(event) => return event.read(buf, self.nonblocking()).await,
            OpenFile::Pipe(end) => return end.read(buf, self.nonblocking()).await,
            OpenFile::Pty(pty) => {
                return pty
                    .read(buf, self.terminal_flags(FileOpenOption::READ)?)
                    .await
            }
            OpenFile::Console(tty) => {
                return tty
                    .read(buf, self.terminal_flags(FileOpenOption::READ)?)
                    .await
            }
            OpenFile::Regular(_) | OpenFile::Control { .. } => (),
        }
        loop {
            let mut options = self.file_option.write();
            if !options.open_option.contains(FileOpenOption::READ) {
                return Err(Errno::EBADF);
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let offset = position.unwrap_or(options.cursor.offset as usize);
            let len = if let OpenFile::Control { ops: control, .. } = &self.io {
                drop(options);
                let len = control.read(offset, buf)?;
                if position.is_some() {
                    return Ok(len);
                }
                options = self.file_option.write();
                if options.cursor.offset != offset as u64 {
                    continue;
                }
                len
            } else {
                let direct = options.open_option.contains(FileOpenOption::DIRECT);
                shared::read(&*self.inode, offset, buf, |buf| {
                    self.inode.read(offset, buf, direct)
                })?
            };
            if position.is_none() {
                options.cursor.offset += len as u64;
            }
            drop(options);
            accessed(&*self.inode);
            return Ok(len);
        }
    }

    pub fn write_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        self.write_inner(Some(offset), buf)
    }

    fn write_inner(&self, position: Option<usize>, buf: &[u8]) -> KResult<usize> {
        if self.io.is_stream() || matches!(self.io, OpenFile::Pty(_)) {
            return Err(Errno::ESPIPE);
        }
        let mut options = self.file_option.write();
        if !options.open_option.contains(FileOpenOption::WRITE) {
            return Err(Errno::EBADF);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let offset = match position {
            Some(offset) => offset,
            None if options.open_option.contains(FileOpenOption::APPEND) => {
                self.inode.metadata()?.size
            }
            None => options.cursor.offset as usize,
        };
        if offset.checked_add(buf.len()).ok_or(Errno::EFBIG)? > i64::MAX as usize {
            return Err(Errno::EFBIG);
        }
        let len = match &self.io {
            OpenFile::Control { ops: control, .. } => {
                drop(options);
                let len = control.write(offset, buf)?;
                if position.is_none() && len != 0 {
                    self.file_option.write().cursor.offset += len as u64;
                }
                return Ok(len);
            }
            OpenFile::Console(tty) => tty.write(buf)?,
            _ => {
                let direct = options.open_option.contains(FileOpenOption::DIRECT);
                shared::write(&*self.inode, offset, || {
                    self.inode.write(offset, buf, direct)
                })?
            }
        };
        if position.is_none() && len != 0 {
            options.cursor.offset = (offset + len) as u64;
        }
        let flags = options.open_option;
        drop(options);
        if len != 0 {
            modified(&*self.inode);
            if flags.intersects(FileOpenOption::SYNC | FileOpenOption::DSYNC) {
                self.sync()?;
            }
        }
        Ok(len)
    }

    pub fn seek(&self, seek: Seek) -> KResult<usize> {
        if self.io.is_stream() || matches!(self.io, OpenFile::Pty(_)) {
            return Err(Errno::ESPIPE);
        }
        self.file_option.write().cursor.seek(&*self.inode, seek)
    }

    pub fn resize(&self, size: usize) -> KResult<()> {
        if self.io.is_stream() {
            return Err(Errno::EINVAL);
        }
        if !self
            .file_option
            .read()
            .open_option
            .contains(FileOpenOption::WRITE)
        {
            return Err(Errno::EBADF);
        }
        shared::resize(&*self.inode, size)?;
        modified(&*self.inode);
        Ok(())
    }

    pub fn metadata(&self) -> KResult<Metadata> {
        self.inode.metadata()
    }

    pub fn sync(&self) -> KResult<()> {
        if self.io.is_stream() {
            return Err(Errno::EINVAL);
        }
        self.inode.sync()
    }

    pub fn inode(&self) -> Arc<dyn Inode> {
        self.inode.clone()
    }

    pub fn fcntl(
        &mut self,
        fd: u64,
        thread: &Arc<Thread>,
        raw_cmd: u64,
        arg: u64,
    ) -> KResult<usize> {
        let cmd = FcntlCommand::from(raw_cmd);

        match cmd {
            FcntlCommand::FGetpipeSz => {
                if self.pipe().is_some() {
                    Ok(pipe::CAPACITY)
                } else {
                    Err(Errno::EBADF)
                }
            }
            FcntlCommand::FSetfd => {
                self.fd_cloexec = arg & 0x1 != 0;
                Ok(0)
            }
            FcntlCommand::FGetfd => Ok(self.fd_cloexec as _),
            FcntlCommand::FGetfl if self.path_only => Ok(Oflags::PATH.bits() as usize),
            FcntlCommand::FGetfl => {
                let options = self.file_option.read().open_option;
                let mut flags = if options.contains(FileOpenOption::READ | FileOpenOption::WRITE) {
                    Oflags::O_RDWR
                } else if options.contains(FileOpenOption::WRITE) {
                    Oflags::O_WRONLY
                } else {
                    Oflags::O_RDONLY
                };
                flags.set(Oflags::APPEND, options.contains(FileOpenOption::APPEND));
                flags.set(Oflags::DIRECT, options.contains(FileOpenOption::DIRECT));
                if options.contains(FileOpenOption::SYNC) {
                    flags.insert(Oflags::SYNC);
                } else if options.contains(FileOpenOption::DSYNC) {
                    flags.insert(Oflags::DSYNC);
                }
                flags.set(
                    Oflags::NONBLOCK,
                    options.contains(FileOpenOption::NON_BLOCKING),
                );
                Ok(flags.bits() as usize)
            }
            FcntlCommand::FSetfl if self.path_only => Err(Errno::EBADF),
            FcntlCommand::FSetfl => {
                self.set_option(Oflags::from_bits_truncate(arg).to_open_options());
                Ok(0)
            }
            _ => {
                kwarn!("{raw_cmd} is not implemented and is simply ignored.");
                Ok(0)
            }
        }
    }
}

/// Anything that looks like a `file`.
#[derive(Clone)]
pub enum FileObject {
    /// A regular file object.
    File(File),
    /// A socket.
    Socket(Box<dyn Socket>),
    /// An epoll instance.
    Epoll(EpollInstance),
}

impl FileObject {
    pub fn fcntl(&mut self, thread: &Arc<Thread>, fd: u64, cmd: u64, arg: u64) -> KResult<usize> {
        match self {
            FileObject::File(file) => file.fcntl(fd, thread, cmd, arg),
            FileObject::Socket(socket) => match FcntlCommand::from(cmd) {
                FcntlCommand::FGetfd => Ok(socket.cloexec() as usize),
                FcntlCommand::FGetpipeSz => Err(Errno::EBADF),
                FcntlCommand::FSetfd => {
                    socket.set_cloexec(arg & 1 != 0);
                    Ok(0)
                }
                FcntlCommand::FSetfl => socket.set_nonblocking(arg & 0x800 != 0).map(|_| 0),
                FcntlCommand::FGetfl => Ok(2 | if socket.nonblocking() { 0x800 } else { 0 }),
                _ => Ok(0),
            },
            FileObject::Epoll(e) => match FcntlCommand::from(cmd) {
                FcntlCommand::FGetfd => Ok(e.epoll_cloexec as usize),
                FcntlCommand::FSetfd => {
                    e.epoll_cloexec = arg & 1 != 0;
                    Ok(0)
                }
                FcntlCommand::FGetfl => Ok(2),
                _ => Err(Errno::EINVAL),
            },
        }
    }

    pub async fn write(&self, buf: &[u8]) -> KResult<usize> {
        match self {
            FileObject::File(file) => {
                match &file.io {
                    OpenFile::Signal(_) => return Err(Errno::EBADF),
                    OpenFile::Event(event) => return event.write(buf, file.nonblocking()).await,
                    OpenFile::Pipe(pipe) => {
                        let result = pipe.write(buf, file.nonblocking()).await;
                        if result == Err(Errno::EPIPE) {
                            let thread = current()?;
                            send_signal(
                                thread.parent.clone(),
                                thread.id() as i64,
                                SigInfo::new(Signal::SIGPIPE as i32, 0),
                            );
                        }
                        return result;
                    }
                    OpenFile::Pty(pty) => {
                        return pty
                            .write(buf, file.terminal_flags(FileOpenOption::WRITE)?)
                            .await
                    }
                    OpenFile::Console(tty) => {
                        tty.check_job(false, None).await?;
                        if !buf.is_empty() {
                            tty.wait_output(file.nonblocking()).await?;
                        }
                    }
                    OpenFile::Regular(_) | OpenFile::Control { .. } => (),
                }
                file.write_inner(None, buf)
            }
            FileObject::Socket(socket) => {
                crate::net::retry(&**socket, 0, true, || {
                    crate::syscall::write_socket(&**socket, buf, None, 0)
                })
                .await
            }

            _ => Err(Errno::EBADF),
        }
    }

    pub async fn read(&self, buf: &mut [u8]) -> KResult<usize> {
        match self {
            FileObject::File(file) => file.read_inner(None, buf).await,
            FileObject::Socket(socket) => {
                crate::net::retry(&**socket, 0, false, || socket.read(buf))
                    .await
                    .map(|(len, _)| len)
            }
            FileObject::Epoll(_) => Err(Errno::EBADF),
        }
    }

    pub async fn read_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        match self {
            FileObject::File(file) => file.read_at(offset, buf).await,
            // Ignored.
            FileObject::Socket(socket) => {
                crate::net::retry(&**socket, 0, false, || socket.read(buf))
                    .await
                    .map(|(len, _)| len)
            }
            FileObject::Epoll(_) => Err(Errno::EBADF),
        }
    }

    /// Duplicates this file.
    pub fn dup(&self, o_cloexec: u64) -> KResult<Self> {
        match self {
            Self::File(file) => Ok(Self::File(file.clone(o_cloexec != 0))),
            Self::Socket(s) => {
                let mut copy = s.clone();
                copy.set_cloexec(o_cloexec != 0);
                Ok(Self::Socket(copy))
            }
            Self::Epoll(e) => {
                let mut copy = e.clone();
                copy.epoll_cloexec = o_cloexec != 0;
                Ok(Self::Epoll(copy))
            }
        }
    }
}

/// Duplicates the file descriptor and assigns a new fd to the new file.
pub fn do_dup(thread: &Arc<Thread>, oldfd: u64, newfd: u64, flags: Option<u64>) -> KResult<usize> {
    let mut proc = thread.parent.lock();
    let files = thread.files.read();
    let source = files.get(&oldfd).ok_or(Errno::EBADF)?;
    if oldfd == newfd {
        return Ok(oldfd as _);
    }
    if newfd >= proc.limits.nofile() {
        return Err(Errno::EBADF);
    }
    let file_clone = source.dup(flags.unwrap_or_default())?;
    // Publish dup2 as one replacement, never a transient missing slot.
    drop(files);
    proc.install_fd(newfd, file_clone);

    Ok(newfd as _)
}
