//! This module implementes a Unix-like file handle.
//!
//! In Linux, a file handle is implemented as a data structure that contains information about a file. This information
//! includes the file's inode number, which is a unique identifier for the file within the file system, as well as various
//! flags and pointers that are used to manage the file.

use alloc::{
    boxed::Box,
    string::{String, ToString},
    sync::Arc,
};
use bitflags::bitflags;
use rcore_fs::vfs::{INode, Metadata, PollStatus, Result};
use spin::RwLock;

use crate::{
    error::{fserror_to_kerror, Errno, KResult},
    function, kwarn,
    memory::KernelFrameAllocator,
    mm::{
        callback::{Backing, FileArenaCallback, FileMapMode},
        shared::{self, SharedFile},
        Arena, ArenaType,
    },
    net::Socket,
    process::thread::{current, Thread},
    signal::{send_signal, SigInfo, Signal},
    sys::FcntlCommand,
    syscall::Oflags,
    utils::update_inode_time,
};

use super::{epoll::EpollInstance, pipe, InodeOpType};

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

#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(C)]
pub enum FileType {
    CONVENTIONAL = 0,
    PIPE = 1,
    SOCKET = 2,
    EVENTFD = 3,
    SIGNALFD = 4,
}

impl FileType {
    /// Anonymous handles with no file offset or backing file.
    pub fn is_stream(&self) -> bool {
        matches!(self, Self::PIPE | Self::EVENTFD | Self::SIGNALFD)
    }
}

#[derive(Debug)]
pub struct FileOption {
    /// How the file is opened.
    pub open_option: FileOpenOption,
    /// Owned by the open description until unlock or the last close.
    pub(crate) flock: Option<super::flock::Lock>,
    /// Offset.
    pub offset: u64,
    /// Advisory write lifetime for this open file description, shared by dup and fork.
    pub(crate) write_hint: u64,
}

/// Seek direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seek {
    Start(i64),
    Cur(i64),
    End(i64),
}

/// A handle to the file object.
///
/// When a process opens a file, the kernel creates a file handle and assigns it to the process. The process can then
/// use the file handle to read from or write to the file, or to perform other operations on the file, such as seeking
/// to a specific location within the file or changing the file's permissions.
#[derive(Clone)]
pub struct File {
    /// The INode `File` points to.
    pub inode: Arc<dyn INode>,
    /// Immutable open-time name. Pinning the file for a syscall must not
    /// allocate and copy the path on every read or write.
    pub path: Arc<str>,
    pub mount_id: Option<u64>,
    path_only: bool,
    /// File descriptor flags are miscellaneous attributes of a file descriptor. These flags are associated with particular
    /// file descriptors, so that if you have created duplicate file descriptors from a single opening of a file, each
    /// descriptor has its own set of flags.
    ///
    /// This flag specifies that the file descriptor should be closed when an exec function is invoked.
    pub fd_cloexec: bool,
    /// The file option. Multiple processes may try to modify the file.
    /// We may need a read-write lock to guard the status.
    pub file_option: Arc<RwLock<FileOption>>,
    /// The file type.
    pub ty: FileType,
    /// A pre-loaded array of entries if this File is a directory.
    pub entries: Option<Arc<[(usize, String)]>>,
}

impl File {
    pub fn new(
        inode: Arc<dyn INode>,
        path: &str,
        fd_cloexec: bool,
        open_option: FileOpenOption,
        ty: FileType,
    ) -> Self {
        let is_dir =
            matches!(inode.metadata(), Ok(meta) if meta.type_ == rcore_fs::vfs::FileType::Dir);
        Self::opened(inode, path.to_string(), is_dir, fd_cloexec, open_option, ty)
    }

    pub(crate) fn opened(
        inode: Arc<dyn INode>,
        path: String,
        is_dir: bool,
        fd_cloexec: bool,
        open_option: FileOpenOption,
        ty: FileType,
    ) -> Self {
        Self {
            mount_id: None,
            path_only: !open_option.intersects(FileOpenOption::READ | FileOpenOption::WRITE),
            entries: if is_dir && open_option.contains(FileOpenOption::READ) {
                match inode.list() {
                    Ok(entries) => Some(entries.into()),
                    Err(_) => None,
                }
            } else {
                None
            },
            inode,
            path: path.into(),
            fd_cloexec,
            file_option: Arc::new(RwLock::new(FileOption {
                flock: None,
                open_option,
                offset: 0,
                write_hint: 0,
            })),
            ty,
        }
    }

    pub fn clone(&self, fd_cloexec: bool) -> Self {
        Self {
            inode: self.inode.clone(),
            path: self.path.clone(),
            mount_id: self.mount_id,
            path_only: self.path_only,
            fd_cloexec,
            file_option: self.file_option.clone(),
            ty: self.ty.clone(),
            entries: self.entries.clone(),
        }
    }

    pub fn path_only(&self) -> bool {
        self.path_only
    }

    pub fn pty(&self) -> Option<&crate::fs::devfs::tty::Pty> {
        if self.path_only() {
            return None;
        }
        self.inode.as_any_ref().downcast_ref()
    }

    pub fn terminal(&self) -> Option<(&Arc<crate::fs::devfs::tty::TtyInode>, bool)> {
        use crate::fs::devfs::tty::{TtyInode, TTY};
        if self.path_only() {
            return None;
        }
        if let Some(pty) = self.pty() {
            Some(pty.endpoint())
        } else if self.inode.as_any_ref().is::<TtyInode>() {
            Some((&TTY, false))
        } else {
            None
        }
    }

    pub(crate) fn eventfd(&self) -> Option<&super::eventfd::EventFd> {
        self.inode.as_any_ref().downcast_ref()
    }

    pub(crate) fn signalfd(&self) -> Option<&super::signalfd::SignalFd> {
        self.inode.as_any_ref().downcast_ref()
    }

    pub fn pipe(&self) -> Option<&pipe::PipeEnd> {
        self.inode.as_any_ref().downcast_ref()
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
        if self.ty.is_stream() {
            return Err(Errno::ENODEV);
        }
        let options = self.file_option.read().open_option;
        if !options.contains(FileOpenOption::READ)
            || (flags & crate::sys::MAP_SHARED != 0
                && prot.contains(crate::sys::Prot::PROT_WRITE)
                && !options.contains(FileOpenOption::WRITE))
            || self.inode.metadata().map_err(fserror_to_kerror)?.type_
                != rcore_fs::vfs::FileType::File
        {
            return Err(Errno::EACCES);
        }

        let mode = if flags & crate::sys::MAP_SHARED == 0 {
            FileMapMode::Private
        } else if options.contains(FileOpenOption::WRITE) {
            FileMapMode::SharedWritable
        } else {
            FileMapMode::SharedReadOnly
        };
        let name = self.path.to_string().into();
        let mut backing = Box::new(FileArenaCallback {
            shared: match mode {
                FileMapMode::Private => None,
                _ => SharedFile::open(&self.inode, mode == FileMapMode::SharedWritable),
            },
            file: self.inode.clone(),
            mode,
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

    pub async fn read_buf(&self, buf: &mut [u8]) -> KResult<usize> {
        self.read_inner(None, buf).await
    }

    /// A positioned read never uses or moves the shared file offset.
    pub async fn read_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        self.read_inner(Some(offset), buf).await
    }

    async fn read_inner(&self, position: Option<usize>, buf: &mut [u8]) -> KResult<usize> {
        if let Some(signals) = self.signalfd() {
            if position.is_some() {
                return Err(Errno::ESPIPE);
            }
            return signals.read(buf, self.nonblocking()).await;
        }
        if let Some(event) = self.eventfd() {
            if position.is_some() {
                return Err(Errno::ESPIPE);
            }
            return event.read(buf, self.nonblocking()).await;
        }
        if let Some(node) = super::cgroup::node(&*self.inode) {
            let offset = position.unwrap_or_else(|| self.file_option.read().offset as usize);
            node.refresh(offset)?;
        }
        if let Some(pipe) = self.pipe() {
            if position.is_some() {
                return Err(Errno::ESPIPE);
            }
            return pipe.read(buf, self.nonblocking()).await;
        }
        if let Some(pty) = self.pty() {
            if position.is_some() {
                return Err(Errno::ESPIPE);
            }
            if !self
                .file_option
                .read()
                .open_option
                .contains(FileOpenOption::READ)
            {
                return Err(Errno::EBADF);
            }
            return pty.read(buf, self.nonblocking()).await;
        }
        if let Some(tty) = self
            .inode
            .as_any_ref()
            .downcast_ref::<crate::fs::devfs::tty::TtyInode>()
        {
            let flags = self.file_option.read().open_option;
            if !flags.contains(FileOpenOption::READ) {
                return Err(Errno::EBADF);
            }
            return tty
                .read(buf, flags.contains(FileOpenOption::NON_BLOCKING))
                .await;
        }
        loop {
            // Duplicated descriptors share the cursor. Drop its guard before waiting.
            {
                let mut options = self.file_option.write();
                if !options.open_option.contains(FileOpenOption::READ) {
                    return Err(Errno::EBADF);
                }
                if buf.is_empty() {
                    return Ok(0);
                }
                let offset = position.unwrap_or(options.offset as usize);
                match self
                    .read_inode(options.open_option, offset, buf)
                    .map_err(fserror_to_kerror)
                {
                    Ok(len) => {
                        if position.is_none() {
                            options.offset += len as u64;
                        }
                        drop(options);
                        update_inode_time(&self.inode, InodeOpType::ACCESS);
                        return Ok(len);
                    }
                    Err(Errno::EAGAIN)
                        if !options.open_option.contains(FileOpenOption::NON_BLOCKING) => {}
                    Err(errno) => return Err(errno),
                }
            }
            self.inode.async_poll().await.map_err(fserror_to_kerror)?;
        }
    }

    pub fn write_buf(&self, buf: &[u8]) -> KResult<usize> {
        self.write_inner(None, buf)
    }

    pub fn write_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        self.write_inner(Some(offset), buf)
    }

    #[cfg(feature = "apfs")]
    fn direct_inode(&self, flags: FileOpenOption) -> Option<&super::apfs::AppleFileSystemInode> {
        if !flags.contains(FileOpenOption::DIRECT) {
            return None;
        }
        self.inode.as_any_ref().downcast_ref()
    }

    fn read_inode(&self, flags: FileOpenOption, offset: usize, buf: &mut [u8]) -> Result<usize> {
        shared::read(&*self.inode, offset, buf, |buf| {
            #[cfg(feature = "apfs")]
            if let Some(inode) = self.direct_inode(flags) {
                return inode.read_direct_at(offset, buf);
            }
            self.inode.read_at(offset, buf)
        })
    }

    fn write_inode(&self, flags: FileOpenOption, offset: usize, buf: &[u8]) -> Result<usize> {
        shared::write(&*self.inode, offset, || {
            #[cfg(feature = "apfs")]
            if let Some(inode) = self.direct_inode(flags) {
                return inode.write_direct_at(offset, buf);
            }
            self.inode.write_at(offset, buf)
        })
    }

    fn write_inner(&self, position: Option<usize>, buf: &[u8]) -> KResult<usize> {
        if self.ty.is_stream() || self.pty().is_some() {
            return Err(Errno::ESPIPE);
        }
        let map = self
            .inode
            .as_any_ref()
            .downcast_ref::<super::proc::ProcInode>()
            .filter(|node| node.is_id_map());
        let writer = if let Some(node) = map {
            let task = current()?;
            let creds = task.parent.lock().creds.clone();
            let caps = task.inner.lock().caps;
            Some((node, creds, caps))
        } else {
            None
        };
        if let Some(node) = super::cgroup::node(&*self.inode) {
            let options = self.file_option.read().open_option;
            if !options.contains(FileOpenOption::WRITE) {
                return Err(Errno::EBADF);
            }
            let len = node.write(buf)?;
            if position.is_none() {
                self.file_option.write().offset += len as u64;
            }
            return Ok(len);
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
                self.inode.metadata().map_err(fserror_to_kerror)?.size
            }
            None => options.offset as usize,
        };
        if offset.checked_add(buf.len()).ok_or(Errno::EFBIG)? > i64::MAX as usize {
            return Err(Errno::EFBIG);
        }
        let len = if let Some((node, creds, caps)) = writer {
            node.write_id_map(offset, buf, &creds, caps)?
        } else {
            self.write_inode(options.open_option, offset, buf)
                .map_err(fserror_to_kerror)?
        };
        if position.is_none() && len != 0 {
            options.offset = (offset + len) as u64;
        }
        let flags = options.open_option;
        drop(options);
        if len != 0 {
            update_inode_time(&self.inode, InodeOpType::MODIFY);
            if flags.contains(FileOpenOption::SYNC) {
                self.sync_all()?;
            } else if flags.contains(FileOpenOption::DSYNC) {
                self.sync_data()?;
            }
        }
        Ok(len)
    }

    pub fn seek(&mut self, seek: Seek) -> KResult<usize> {
        if self.ty.is_stream() || self.pty().is_some() {
            return Err(Errno::ESPIPE);
        }
        let mut options = self.file_option.write();
        let (base, delta) = match seek {
            Seek::Start(offset) => (0, offset),
            Seek::Cur(offset) => (options.offset, offset),
            Seek::End(offset) => (
                self.inode.metadata().map_err(fserror_to_kerror)?.size as u64,
                offset,
            ),
        };
        let new_offset = base.checked_add_signed(delta).ok_or(Errno::EINVAL)?;
        if new_offset > i64::MAX as u64 {
            return Err(Errno::EOVERFLOW);
        }
        options.offset = new_offset;
        Ok(new_offset as usize)
    }

    pub fn resize(&self, size: usize) -> KResult<()> {
        if self.ty.is_stream() {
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
        shared::resize(&*self.inode, size).map_err(fserror_to_kerror)?;
        update_inode_time(&self.inode, InodeOpType::MODIFY);
        Ok(())
    }

    pub fn metadata(&self) -> Result<Metadata> {
        self.inode.metadata()
    }

    pub fn sync_all(&self) -> KResult<()> {
        if self.ty.is_stream() {
            return Err(Errno::EINVAL);
        }
        self.inode.sync_all().map_err(fserror_to_kerror)
    }

    pub fn sync_data(&self) -> KResult<()> {
        if self.ty.is_stream() {
            return Err(Errno::EINVAL);
        }
        self.inode.sync_data().map_err(fserror_to_kerror)
    }

    pub fn inode(&self) -> Arc<dyn INode> {
        self.inode.clone()
    }

    pub fn poll(&self) -> KResult<PollStatus> {
        if self.path_only() {
            return Err(Errno::EBADF);
        }
        self.inode.poll().map_err(fserror_to_kerror)
    }

    pub async fn async_poll(&self) -> KResult<PollStatus> {
        if self.path_only {
            return Err(Errno::EBADF);
        }
        self.inode.async_poll().await.map_err(fserror_to_kerror)
    }

    pub fn io_control(&self, cmd: u64, arg: u64) -> KResult<usize> {
        if self.path_only() {
            return Err(Errno::EBADF);
        }
        self.inode
            .io_control(cmd as _, arg as _)
            .map_err(fserror_to_kerror)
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
                if self.ty == FileType::PIPE {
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
    /// Io control interface. This function dispatches the request to each file.
    pub fn ioctl(&self, cmd: u64, args: [u64; 3]) -> KResult<usize> {
        match self {
            FileObject::File(file) => file.io_control(cmd, args[0]),
            _ => Err(Errno::ENOTTY),
        }
    }

    pub fn poll(&self) -> KResult<PollStatus> {
        match self {
            FileObject::File(file) => file.poll(),
            FileObject::Socket(socket) => socket.poll(),
            // Polling an epoll instance is meaningless.
            _ => Err(Errno::EINVAL),
        }
    }

    pub async fn async_poll(&self) -> KResult<PollStatus> {
        match self {
            FileObject::File(file) => file.async_poll().await,
            FileObject::Socket(socket) => socket.poll(),
            // Polling an epoll instance is meaningless.
            _ => Err(Errno::EINVAL),
        }
    }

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
                if file.ty == FileType::SIGNALFD {
                    return Err(Errno::EBADF);
                }
                if let Some(event) = file.eventfd() {
                    return event.write(buf, file.nonblocking()).await;
                }
                if let Some(pipe) = file.pipe() {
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
                if let Some(pty) = file.pty() {
                    if !file
                        .file_option
                        .read()
                        .open_option
                        .contains(FileOpenOption::WRITE)
                    {
                        return Err(Errno::EBADF);
                    }
                    return pty.write(buf, file.nonblocking()).await;
                }
                if let Some(tty) = file
                    .inode
                    .as_any_ref()
                    .downcast_ref::<crate::fs::devfs::tty::TtyInode>()
                {
                    tty.check_job(false, None).await?;
                    if !buf.is_empty() {
                        tty.wait_output(file.nonblocking()).await?;
                    }
                }
                file.write_buf(buf)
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
            FileObject::File(file) => file.read_buf(buf).await,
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
