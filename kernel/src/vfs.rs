//! Inodes are shared by path lookup, open files and file-backed mappings.
use crate::error::{Errno, KResult};
use alloc::{borrow::Cow, format, string::String, sync::Arc, vec::Vec};
use core::any::Any;

pub trait FileSystem: Send + Sync {
    fn root_inode(&self) -> Arc<dyn Inode>;
    fn info(&self) -> FsInfo;
    fn sync(&self) -> KResult<()>;
}

#[derive(Debug, Default)]
pub struct FsInfo {
    /// The value of f_type in statfs.
    pub magic: u32,
    pub bsize: usize,
    pub frsize: usize,
    pub blocks: usize,
    pub bfree: usize,
    pub bavail: usize,
    pub files: usize,
    pub ffree: usize,
    pub namemax: usize,
}

impl FsInfo {
    /// For filesystems that do not store any files.
    pub fn without_blocks(magic: u32) -> Self {
        Self {
            magic,
            bsize: 4096,
            frsize: 4096,
            namemax: 255,
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileType {
    File,
    Dir,
    SymLink,
    NamedPipe,
    Socket,
    CharDevice,
    BlockDevice,
}

/// Signed Unix time with a fractional part in 0..1_000_000_000.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp {
    pub sec: i64,
    pub nsec: u32,
}

impl Timestamp {
    /// Implicit file updates use whole seconds. Preserve explicit utimensat values.
    pub fn whole_seconds(self) -> Self {
        Self {
            sec: self.sec,
            nsec: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Metadata {
    pub dev: usize,
    pub inode: usize,
    pub type_: FileType,
    pub mode: u16,
    pub nlinks: usize,
    pub uid: u32,
    pub gid: u32,
    pub rdev: usize,
    pub size: usize,
    pub blocks: usize,
    pub blk_size: usize,
    pub atime: Timestamp,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
}

impl From<core::time::Duration> for Timestamp {
    fn from(time: core::time::Duration) -> Self {
        Self {
            sec: time.as_secs() as i64,
            nsec: time.subsec_nanos(),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Permissions {
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub kind: FileType,
}

impl Metadata {
    pub fn permissions(&self) -> Permissions {
        Permissions {
            uid: self.uid,
            gid: self.gid,
            mode: self.mode,
            kind: self.type_,
        }
    }
}

/// None preserves the value held under the inode lock.
#[derive(Default)]
pub struct Patch {
    pub mode: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub atime: Option<Timestamp>,
    pub mtime: Option<Timestamp>,
    pub ctime: Option<Timestamp>,
}

impl Patch {
    pub fn chown(current: Permissions, uid: Option<u32>, gid: Option<u32>, now: Timestamp) -> Self {
        Self {
            mode: (current.kind != FileType::Dir).then_some(current.mode & !0o6000),
            uid,
            gid,
            ctime: Some(now),
            ..Self::default()
        }
    }

    /// For filesystems that keep their metadata in memory.
    pub fn apply(self, meta: &mut Metadata) {
        meta.ctime = self.change_time(meta.ctime);
        meta.mode = self.mode.unwrap_or(meta.mode);
        meta.uid = self.uid.unwrap_or(meta.uid);
        meta.gid = self.gid.unwrap_or(meta.gid);
        meta.atime = self.atime.unwrap_or(meta.atime);
        meta.mtime = self.mtime.unwrap_or(meta.mtime);
    }

    pub fn change_time(&self, old: Timestamp) -> Timestamp {
        self.ctime.map_or(old, |time| time.max(old))
    }
}

/// Checked edits run under the inode lock. Capture credentials and read
/// user memory before calling update. The callback must not block.
pub enum Change<'a> {
    Accessed(Timestamp),
    Modified(Timestamp),
    Checked(&'a dyn Fn(Permissions) -> KResult<Patch>),
}

impl Change<'_> {
    pub fn resolve(self, current: Permissions) -> KResult<Patch> {
        Ok(match self {
            Self::Accessed(time) => Patch {
                atime: Some(time),
                ..Patch::default()
            },
            Self::Modified(time) => Patch {
                mtime: Some(time),
                ctime: Some(time),
                ..Patch::default()
            },
            Self::Checked(check) => check(current)?,
        })
    }
}

/// The mount that an object was found in, with its flags at that time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mounted {
    pub id: u64,
    pub flags: u64,
}

/// An open file or a running program.
#[derive(Clone)]
pub struct Opened {
    pub node: Arc<dyn Inode>,
    /// The name at that time.
    pub path: Arc<str>,
    pub mount: Option<Mounted>,
}

impl Opened {
    /// Whether the mount has the given flag. Objects without one have none.
    pub fn flag(&self, flag: u64) -> bool {
        self.mount.is_some_and(|mount| mount.flags & flag != 0)
    }
}

pub enum Link<'a> {
    Path(Cow<'a, str>),
    /// The name can be gone by now, or belong to another file.
    Object(Opened),
}

impl Link<'_> {
    /// The text for readlink.
    pub fn text(&self) -> Cow<'_, str> {
        match self {
            Self::Path(path) => Cow::Borrowed(path),
            Self::Object(Opened { node, path, .. }) => {
                let gone = || node.metadata().is_ok_and(|meta| meta.nlinks == 0);
                if path.starts_with('/') && gone() {
                    format!("{path} (deleted)").into()
                } else {
                    Cow::Borrowed(path)
                }
            }
        }
    }
}

/// All attributes needed before publishing a directory entry.
#[derive(Clone, Copy)]
pub struct Create<'a> {
    pub kind: FileType,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    /// The device number of a device node.
    pub rdev: usize,
    pub target: Option<&'a str>,
    pub time: Option<Timestamp>,
}

impl<'a> Create<'a> {
    pub fn root(kind: FileType, mode: u16) -> Self {
        Self {
            kind,
            mode,
            uid: 0,
            gid: 0,
            rdev: 0,
            target: None,
            time: None,
        }
    }

    pub fn symlink(target: &'a str, uid: u32, gid: u32) -> Self {
        Self {
            uid,
            gid,
            target: Some(target),
            ..Self::root(FileType::SymLink, 0o777)
        }
    }

    pub fn validate(&self) -> KResult<()> {
        if (self.kind == FileType::SymLink) != self.target.is_some()
            || self
                .target
                .is_some_and(|s| s.is_empty() || s.contains('\0'))
        {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct DirEntry {
    pub inode: usize,
    pub kind: FileType,
    pub name: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Seek {
    Start(i64),
    Cur(i64),
    End(i64),
}

/// Keep the directory snapshot and its position under the same lock.
#[derive(Debug, Default)]
pub struct Cursor {
    pub offset: u64,
    entries: Option<Vec<DirEntry>>,
}

impl Cursor {
    pub fn directory(node: &dyn Inode) -> KResult<Self> {
        Ok(Self {
            offset: 0,
            entries: Some(node.list()?),
        })
    }

    pub fn entries(&self) -> KResult<&[DirEntry]> {
        self.entries.as_deref().ok_or(Errno::ENOTDIR)
    }

    pub fn seek(&mut self, node: &dyn Inode, seek: Seek) -> KResult<usize> {
        let (base, delta) = match seek {
            Seek::Start(offset) => (0, offset),
            Seek::Cur(offset) => (self.offset, offset),
            Seek::End(offset) => (node.metadata()?.size as u64, offset),
        };
        let offset = base.checked_add_signed(delta).ok_or(Errno::EINVAL)?;
        if offset > i64::MAX as u64 {
            return Err(Errno::EOVERFLOW);
        }
        if seek == Seek::Start(0) && self.entries.is_some() {
            self.entries = Some(node.list()?);
        }
        self.offset = offset;
        Ok(offset as usize)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PollStatus {
    pub read: bool,
    pub write: bool,
    pub error: bool,
}

/// Lookup, directory operations, metadata and symlink reads may run under
/// the caller's process lock. None of them may acquire a process lock.
pub trait Inode: Any + Send + Sync {
    fn metadata(&self) -> KResult<Metadata>;

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    fn open(&self, _ctx: &mut crate::fs::file::OpenContext) -> KResult<crate::fs::file::OpenFile> {
        Ok(crate::fs::file::OpenFile::regular(true, true))
    }

    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        None
    }

    /// Pinned by the inode handle, including through links and read-only views.
    fn identity(&self) -> Option<usize> {
        None
    }

    fn read_link(&self) -> KResult<Link<'_>> {
        Err(Errno::EINVAL)
    }

    fn read(&self, _offset: usize, _buf: &mut [u8], _direct: bool) -> KResult<usize> {
        Err(Errno::EOPNOTSUPP)
    }

    fn write(&self, _offset: usize, _buf: &[u8], _direct: bool) -> KResult<usize> {
        Err(Errno::EOPNOTSUPP)
    }

    fn resize(&self, _size: usize) -> KResult<()> {
        Err(Errno::EOPNOTSUPP)
    }

    fn update(&self, change: Change<'_>) -> KResult<()> {
        if let Change::Checked(check) = change {
            check(self.metadata()?.permissions())?;
        }
        Err(Errno::EOPNOTSUPP)
    }

    fn sync(&self) -> KResult<()> {
        Err(Errno::EOPNOTSUPP)
    }

    fn find(&self, _name: &str) -> KResult<Arc<dyn Inode>> {
        Err(directory_error(self))
    }

    fn list(&self) -> KResult<Vec<DirEntry>> {
        Err(directory_error(self))
    }

    fn create(&self, _name: &str, _attrs: Create<'_>) -> KResult<Arc<dyn Inode>> {
        Err(directory_error(self))
    }

    fn unlink(&self, _name: &str) -> KResult<()> {
        Err(directory_error(self))
    }

    fn link(&self, _name: &str, _other: &Arc<dyn Inode>) -> KResult<()> {
        Err(directory_error(self))
    }

    fn rename(&self, _old: &str, _to: &Arc<dyn Inode>, _new: &str) -> KResult<()> {
        Err(directory_error(self))
    }
}

fn directory_error(node: &(impl Inode + ?Sized)) -> Errno {
    match node.metadata() {
        Ok(meta) if meta.type_ == FileType::Dir => Errno::EOPNOTSUPP,
        Ok(_) => Errno::ENOTDIR,
        Err(error) => error,
    }
}

/// Immutable stat record for a descriptor with no filesystem name.
pub struct Anonymous(pub Metadata);

impl Inode for Anonymous {
    fn metadata(&self) -> KResult<Metadata> {
        Ok(self.0.clone())
    }

    /// A link in /proc leads here, but only the descriptor has the object.
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    fn open(&self, _: &mut crate::fs::file::OpenContext) -> KResult<crate::fs::file::OpenFile> {
        Err(Errno::ENXIO)
    }
}

impl dyn Inode {
    pub fn read_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        self.read(offset, buf, false)
    }

    pub fn write_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        self.write(offset, buf, false)
    }

    pub fn downcast_ref<T: Inode>(&self) -> Option<&T> {
        (self as &dyn Any).downcast_ref()
    }

    /// Host image checks need no permissions, mounts or symlink traversal.
    #[cfg(test)]
    pub fn lookup(self: &Arc<Self>, path: &str) -> KResult<Arc<Self>> {
        path.split('/')
            .filter(|s| !s.is_empty())
            .try_fold(self.clone(), |dir, name| dir.find(name))
    }
}

// Linux dev_t stores the low 12:8 bits in their traditional positions.
pub const fn make_dev(major: usize, minor: usize) -> usize {
    ((major & 0xfff) << 8)
        | (minor & 0xff)
        | ((major & 0xfffff000) << 32)
        | ((minor & 0xffffff00) << 12)
}

pub const fn major(dev: usize) -> u32 {
    ((dev >> 8) & 0xfff | (dev >> 32) & 0xfffff000) as u32
}

pub const fn minor(dev: usize) -> u32 {
    (dev & 0xff | (dev >> 12) & 0xffffff00) as u32
}
