//! Filesystems in memory. File contents live in page frames and everything
//! else in the kernel heap. An instance lasts as long as a mount, an open
//! file or a mapping refers to one of its inodes.
//!
//! The frames of a file are the only copy of its contents. Shared mappings
//! use the same frames, so they never have to be written back. An index keeps
//! its frame for as long as anybody else holds a handle to it. Files can have
//! holes, which read as zeros.
//!
//! /dev is an instance with the device nodes of the kernel in it. Another one
//! has the files of memfd_create, which have no name.
use crate::{
    error::{Errno, KResult},
    memory::physical_memory_bytes,
    mm::Frame,
    sync::{LazyLock, OnceLock},
    vfs::{
        Change, Create, DirEntry, FileSystem, FileType, FsInfo, Inode, Link, Metadata, Timestamp,
    },
};
use alloc::{
    boxed::Box,
    collections::{btree_map::Entry, BTreeMap},
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    mem,
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};
use spin::RwLock;

const PAGE: usize = 4096;
const NAME_MAX: usize = 255;
pub const MAGIC: u32 = 0x0102_1994;
/// Changes that are no longer possible. The values are those of fcntl.
pub mod seal {
    /// Nobody can add more seals.
    pub const SEAL: u32 = 1;
    pub const SHRINK: u32 = 2;
    pub const GROW: u32 = 4;
    pub const WRITE: u32 = 8;
    /// As WRITE, but present writable mappings stay as they are.
    pub const FUTURE_WRITE: u32 = 0x10;
    /// The mode keeps its execute bits.
    pub const EXEC: u32 = 0x20;
    pub const ALL: u32 = 0x3f;
}

/// An estimate of the heap memory for an inode and its name.
const NODE_COST: usize = 1024;

/// Memory of all instances together. The limits of a single instance do not
/// stop a caller from mounting another one.
static USED: AtomicUsize = AtomicUsize::new(0);

/// Half of the physical memory.
fn capacity() -> usize {
    static CAPACITY: AtomicUsize = AtomicUsize::new(0);
    match CAPACITY.load(Relaxed) {
        0 => {
            let bytes = physical_memory_bytes().0 / 2;
            CAPACITY.store(bytes, Relaxed);
            bytes
        }
        bytes => bytes,
    }
}

/// Bytes in the files of all instances, for /proc/meminfo.
pub fn used() -> usize {
    USED.load(Relaxed)
}

fn take(counter: &AtomicUsize, n: usize, limit: usize) -> bool {
    let add = |used: usize| used.checked_add(n).filter(|&used| used <= limit);
    counter.try_update(Relaxed, Relaxed, add).is_ok()
}

fn now() -> Timestamp {
    crate::time::realtime().map_or_else(|_| Timestamp::default(), Timestamp::from)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    /// In bytes. Zero means that only the limit of all instances counts.
    pub size: Option<usize>,
    pub inodes: Option<usize>,
}

impl Options {
    pub fn new(mode: u16, uid: u32, gid: u32) -> Self {
        Self {
            mode,
            uid,
            gid,
            size: None,
            inodes: None,
        }
    }

    /// Apply the data argument of mount. `id` translates a user ID, or a
    /// group ID if its second argument is true.
    pub fn parse(&mut self, text: &str, id: impl Fn(u32, bool) -> KResult<u32>) -> KResult<()> {
        for option in text.split(',').filter(|s| !s.is_empty()) {
            let (key, value) = option.split_once('=').ok_or(Errno::EINVAL)?;
            let number = || value.parse::<u32>().map_err(|_| Errno::EINVAL);
            match key {
                "size" => self.size = Some(size(value)?.next_multiple_of(PAGE)),
                "nr_blocks" => {
                    let bytes = size(value)?.checked_mul(PAGE).ok_or(Errno::EINVAL)?;
                    self.size = Some(bytes);
                }
                "nr_inodes" => self.inodes = Some(size(value)?),
                "mode" => {
                    self.mode = u16::from_str_radix(value, 8)
                        .ok()
                        .filter(|&mode| mode <= 0o7777)
                        .ok_or(Errno::EINVAL)?
                }
                "uid" => self.uid = id(number()?, false)?,
                "gid" => self.gid = id(number()?, true)?,
                _ => return Err(Errno::EINVAL),
            }
        }
        Ok(())
    }
}

/// A number with an optional unit, or a percentage of the physical memory.
fn size(text: &str) -> KResult<usize> {
    let digits = text.trim_end_matches(|c: char| !c.is_ascii_digit());
    let n = digits.parse::<usize>().map_err(|_| Errno::EINVAL)?;
    let unit = match &text[digits.len()..] {
        "" => 1,
        "k" | "K" => 1 << 10,
        "m" | "M" => 1 << 20,
        "g" | "G" => 1 << 30,
        "t" | "T" => 1 << 40,
        "%" => physical_memory_bytes().0 / 100,
        _ => return Err(Errno::EINVAL),
    };
    n.checked_mul(unit)
        // Leave room for rounding up to whole pages.
        .filter(|&n| n <= isize::MAX as usize)
        .ok_or(Errno::EINVAL)
}

fn limit(option: Option<usize>) -> usize {
    option.filter(|&n| n != 0).unwrap_or(usize::MAX)
}

pub struct TmpFs {
    dev: usize,
    // The inodes hold the filesystem, which cannot hold its root in turn.
    root: OnceLock<Weak<Node>>,
    // usize::MAX if there is no limit.
    max_bytes: AtomicUsize,
    max_nodes: AtomicUsize,
    bytes: AtomicUsize,
    nodes: AtomicUsize,
}

/// Create an instance and return its root directory.
pub fn mount(options: &Options) -> KResult<Arc<dyn Inode>> {
    let root = mount_at(super::mount::anonymous_device(), options)?;
    Ok(root)
}

/// The same, with a fixed device number.
pub fn mount_at(dev: usize, options: &Options) -> KResult<Arc<Node>> {
    let fs = TmpFs::new(dev, options);
    let attrs = Create {
        uid: options.uid,
        gid: options.gid,
        ..Create::root(FileType::Dir, options.mode)
    };
    let root = Node::new(&fs, None, attrs, None)?;
    let _ = fs.root.set(Arc::downgrade(&root));
    Ok(root)
}

/// Create a file without a name. It lasts until the last reference is gone.
pub fn anonymous(attrs: Create<'_>, seals: u32) -> KResult<Arc<Node>> {
    static FILES: LazyLock<Arc<TmpFs>> = LazyLock::new(|| {
        let options = Options::new(0, 0, 0);
        TmpFs::new(super::mount::anonymous_device(), &options)
    });
    let node = Node::new(&FILES, None, attrs, None)?;
    {
        let mut inner = node.inner.write();
        inner.meta.nlinks = 0;
        inner.seals = seals;
    }
    Ok(node)
}

impl TmpFs {
    fn new(dev: usize, options: &Options) -> Arc<Self> {
        Arc::new(Self {
            dev,
            root: OnceLock::new(),
            max_bytes: AtomicUsize::new(limit(options.size)),
            max_nodes: AtomicUsize::new(limit(options.inodes)),
            bytes: AtomicUsize::new(0),
            nodes: AtomicUsize::new(0),
        })
    }

    /// Change the limits of a mounted instance. The owner and mode of the
    /// root directory only apply to a new one.
    pub fn configure(&self, text: &str, id: impl Fn(u32, bool) -> KResult<u32>) -> KResult<()> {
        let mut options = Options::new(0, 0, 0);
        options.parse(text, id)?;
        let limits = [
            (options.size, &self.max_bytes, &self.bytes),
            (options.inodes, &self.max_nodes, &self.nodes),
        ];
        let limits = limits.map(|(new, max, used)| (new.map(|n| limit(Some(n))), max, used));
        if limits
            .iter()
            .any(|(new, _, used)| new.is_some_and(|n| n < used.load(Relaxed)))
        {
            return Err(Errno::EINVAL);
        }
        for (new, max, _) in limits {
            if let Some(new) = new {
                max.store(new, Relaxed);
            }
        }
        Ok(())
    }

    fn charge_page(&self) -> KResult<()> {
        if !take(&self.bytes, PAGE, self.max_bytes.load(Relaxed)) {
            return Err(Errno::ENOSPC);
        }
        if !take(&USED, PAGE, capacity()) {
            self.bytes.fetch_sub(PAGE, Relaxed);
            return Err(Errno::ENOSPC);
        }
        Ok(())
    }

    fn uncharge_pages(&self, n: usize) {
        self.bytes.fetch_sub(n * PAGE, Relaxed);
        USED.fetch_sub(n * PAGE, Relaxed);
    }

    fn charge_node(&self) -> KResult<()> {
        if !take(&self.nodes, 1, self.max_nodes.load(Relaxed)) {
            return Err(Errno::ENOSPC);
        }
        if !take(&USED, NODE_COST, capacity()) {
            self.nodes.fetch_sub(1, Relaxed);
            return Err(Errno::ENOSPC);
        }
        Ok(())
    }

    fn uncharge_node(&self) {
        self.nodes.fetch_sub(1, Relaxed);
        USED.fetch_sub(NODE_COST, Relaxed);
    }
}

impl FileSystem for TmpFs {
    fn sync(&self) -> KResult<()> {
        Ok(())
    }

    /// Only for a caller that holds the root directory already.
    fn root_inode(&self) -> Arc<dyn Inode> {
        let root = self.root.get().and_then(Weak::upgrade);
        root.expect("root of a mounted tmpfs")
    }

    fn info(&self) -> FsInfo {
        let free = |max: &AtomicUsize, used: &AtomicUsize, unit: usize| {
            let max = max.load(Relaxed).min(capacity() / unit);
            (max, max.saturating_sub(used.load(Relaxed)))
        };
        let (size, bytes) = free(&self.max_bytes, &self.bytes, 1);
        let (files, ffree) = free(&self.max_nodes, &self.nodes, NODE_COST);
        // Other instances can use up the memory for this one.
        let left = capacity().saturating_sub(used());
        FsInfo {
            magic: MAGIC,
            bsize: PAGE,
            frsize: PAGE,
            blocks: size / PAGE,
            bfree: bytes / PAGE,
            bavail: bytes.min(left) / PAGE,
            files,
            ffree,
            namemax: NAME_MAX,
        }
    }
}

pub struct Node {
    this: Weak<Node>,
    fs: Arc<TmpFs>,
    kind: FileType,
    target: Option<Box<str>>,
    driver: Option<Arc<dyn Inode>>,
    // Lock a directory before its entries, and never fault or allocate page
    // frames with the lock held. A fault on a mapped file needs it as well.
    inner: RwLock<Contents>,
}

struct Contents {
    meta: Metadata,
    parent: Weak<Node>,
    entries: BTreeMap<String, Arc<Node>>,
    pages: BTreeMap<usize, Arc<Frame>>,
    seals: u32,
}

impl Contents {
    /// The bytes from `start` are no longer part of the file, or not yet.
    /// Return the frames that nobody uses. The others stay in place with
    /// zeros in them, so that a mapping sees what is written there later.
    fn cut(&mut self, start: usize) -> BTreeMap<usize, Arc<Frame>> {
        let mut tail = self.pages.split_off(&(start / PAGE));
        tail.retain(|&index, frame| {
            let keep = start.saturating_sub(index * PAGE);
            if keep == 0 && Arc::strong_count(frame) == 1 {
                return true;
            }
            frame.clear(keep..PAGE);
            self.pages.insert(index, frame.clone());
            false
        });
        tail
    }

    fn touch(&mut self, time: Timestamp) {
        let time = time.whole_seconds();
        self.meta.mtime = time;
        self.meta.ctime = self.meta.ctime.max(time);
    }

    /// Check that a directory can get new entries.
    fn writable_directory(&self) -> KResult<()> {
        match self.meta {
            Metadata { nlinks: 0, .. } => Err(Errno::ENOENT),
            Metadata { type_, .. } if type_ != FileType::Dir => Err(Errno::ENOTDIR),
            _ => Ok(()),
        }
    }

    /// Account for the loss of a name. Fails for directories in use.
    fn unlinked(&mut self, time: Timestamp) -> KResult<()> {
        if !self.entries.is_empty() {
            return Err(Errno::ENOTEMPTY);
        }
        self.meta.nlinks = match self.meta.type_ {
            FileType::Dir => 0,
            _ => self.meta.nlinks - 1,
        };
        self.meta.ctime = self.meta.ctime.max(time.whole_seconds());
        Ok(())
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.fs.uncharge_pages(self.inner.get_mut().pages.len());
        self.fs.uncharge_node();
        // The last reference to a tree can go with its mount. Take it apart
        // here, since the kernel stack is too small to recurse into it.
        let mut doomed = Vec::new();
        doomed.extend(mem::take(&mut self.inner.get_mut().entries).into_values());
        while let Some(node) = doomed.pop() {
            if let Some(mut node) = Arc::into_inner(node) {
                doomed.extend(mem::take(&mut node.inner.get_mut().entries).into_values());
            }
        }
    }
}

/// Split a range of a file into pages. Yields the index, the offset within
/// the page and the matching part of the buffer.
fn pieces(offset: usize, len: usize) -> impl Iterator<Item = (usize, usize, Range<usize>)> {
    let mut done = 0;
    core::iter::from_fn(move || {
        let (index, at) = ((offset + done) / PAGE, (offset + done) % PAGE);
        let part = done..len.min(done + PAGE - at);
        done = part.end;
        (!part.is_empty()).then_some((index, at, part))
    })
}

fn check_name(name: &str) -> KResult<()> {
    if name.len() > NAME_MAX {
        return Err(Errno::ENAMETOOLONG);
    }
    if matches!(name, "" | "." | "..") || name.contains('/') {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

pub fn instance(node: &dyn Inode) -> Option<&TmpFs> {
    Some(&node.downcast_ref::<Node>()?.fs)
}

/// The driver behind a device node.
pub fn driver(node: &dyn Inode) -> Option<&dyn Inode> {
    let node = super::mount::underlying(node).downcast_ref::<Node>()?;
    node.driver.as_deref()
}

impl Node {
    fn new(
        fs: &Arc<TmpFs>,
        parent: Option<Weak<Node>>,
        attrs: Create<'_>,
        driver: Option<Arc<dyn Inode>>,
    ) -> KResult<Arc<Self>> {
        fs.charge_node()?;
        let time = attrs.time.unwrap_or_else(now).whole_seconds();
        let meta = Metadata {
            dev: fs.dev,
            inode: super::INODE_COUNT.fetch_add(1, Relaxed) as usize,
            type_: attrs.kind,
            mode: attrs.mode,
            nlinks: if attrs.kind == FileType::Dir { 2 } else { 1 },
            uid: attrs.uid,
            gid: attrs.gid,
            rdev: attrs.rdev,
            size: attrs.target.map_or(0, str::len),
            blocks: 0,
            blk_size: PAGE,
            atime: time,
            mtime: time,
            ctime: time,
        };
        Ok(Arc::new_cyclic(|this| Self {
            this: this.clone(),
            fs: fs.clone(),
            kind: attrs.kind,
            target: attrs.target.map(Box::from),
            driver,
            inner: RwLock::new(Contents {
                meta,
                parent: parent.unwrap_or_else(|| this.clone()),
                entries: BTreeMap::new(),
                pages: BTreeMap::new(),
                seals: seal::SEAL,
            }),
        }))
    }

    fn is_device(&self) -> bool {
        matches!(self.kind, FileType::CharDevice | FileType::BlockDevice)
    }

    fn insert(
        &self,
        name: &str,
        attrs: Create<'_>,
        driver: Option<Arc<dyn Inode>>,
    ) -> KResult<Arc<Self>> {
        check_name(name)?;
        attrs.validate()?;
        let mut inner = self.inner.write();
        inner.writable_directory()?;
        if inner.entries.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        let child = Self::new(&self.fs, Some(self.this.clone()), attrs, driver)?;
        inner.entries.insert(name.into(), child.clone());
        if attrs.kind == FileType::Dir {
            inner.meta.nlinks += 1;
        }
        inner.touch(attrs.time.unwrap_or_else(now));
        Ok(child)
    }

    /// Add a node for a driver of the kernel, with the attributes that the
    /// driver reports.
    pub fn add_device(&self, name: &str, driver: Arc<dyn Inode>) -> KResult<()> {
        let meta = driver.metadata()?;
        let attrs = Create {
            uid: meta.uid,
            gid: meta.gid,
            rdev: meta.rdev,
            ..Create::root(meta.type_, meta.mode)
        };
        let node = self.insert(name, attrs, Some(driver))?;
        // A terminal compares the two to find its own name.
        node.inner.write().meta.inode = meta.inode;
        Ok(())
    }

    /// The frame for a shared mapping. It may lie behind the end of the file,
    /// which can still grow.
    pub(crate) fn page(&self, index: usize) -> KResult<Arc<Frame>> {
        if self.kind != FileType::File {
            return Err(Errno::EINVAL);
        }
        match self.frame(index) {
            Some(frame) => Ok(frame),
            None => self.install(index, 0, &[]),
        }
    }

    pub(crate) fn seals(&self) -> KResult<u32> {
        match self.kind {
            FileType::File => Ok(self.inner.read().seals),
            _ => Err(Errno::EINVAL),
        }
    }

    /// The caller excludes writers and mappings.
    pub(crate) fn seal(&self, mut seals: u32, mapped: bool) -> KResult<()> {
        let mut inner = self.inner.write();
        if inner.seals & seal::SEAL != 0 {
            return Err(Errno::EPERM);
        }
        // What can be executed stays as it is.
        if seals & seal::EXEC != 0 && inner.meta.mode & 0o111 != 0 {
            seals |= seal::SHRINK | seal::GROW | seal::WRITE | seal::FUTURE_WRITE;
        }
        if mapped && seals & !inner.seals & seal::WRITE != 0 {
            return Err(Errno::EBUSY);
        }
        inner.seals |= seals;
        Ok(())
    }

    fn frame(&self, index: usize) -> Option<Arc<Frame>> {
        self.inner.read().pages.get(&index).cloned()
    }

    /// Fill a hole. Another writer may have been faster.
    fn install(&self, index: usize, at: usize, data: &[u8]) -> KResult<Arc<Frame>> {
        self.fs.charge_page()?;
        let Some(frame) = Frame::filled(at, data) else {
            self.fs.uncharge_pages(1);
            return Err(Errno::ENOSPC);
        };
        let existing = match self.inner.write().pages.entry(index) {
            Entry::Vacant(slot) => return Ok(slot.insert(Arc::new(frame)).clone()),
            Entry::Occupied(slot) => slot.get().clone(),
        };
        self.fs.uncharge_pages(1);
        existing.write(at, data);
        Ok(existing)
    }

    fn peer(&self, other: &Arc<dyn Inode>) -> KResult<Arc<Self>> {
        other
            .downcast_ref::<Self>()
            .filter(|node| Arc::ptr_eq(&node.fs, &self.fs))
            .and_then(|node| node.this.upgrade())
            .ok_or(Errno::EXDEV)
    }

    fn parent(&self) -> Option<Arc<Self>> {
        self.inner.read().parent.upgrade()
    }

    fn is_below(self: Arc<Self>, dir: &Arc<Self>) -> bool {
        let mut node = self;
        loop {
            if Arc::ptr_eq(&node, dir) {
                return true;
            }
            node = match node.parent() {
                Some(parent) if !Arc::ptr_eq(&parent, &node) => parent,
                _ => return false,
            };
        }
    }
}

impl Inode for Node {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    fn open(&self, ctx: &mut super::file::OpenContext) -> KResult<super::file::OpenFile> {
        if self.is_device() {
            return self.driver.as_ref().ok_or(Errno::ENXIO)?.open(ctx);
        }
        Ok(super::file::OpenFile::regular(true, true))
    }

    fn read(&self, offset: usize, buf: &mut [u8], direct: bool) -> KResult<usize> {
        if let Some(driver) = &self.driver {
            return driver.read(offset, buf, direct);
        }
        match self.kind {
            FileType::File => (),
            FileType::Dir => return Err(Errno::EISDIR),
            _ => return Err(Errno::EINVAL),
        }
        let size = self.inner.read().meta.size;
        let len = buf.len().min(size.saturating_sub(offset));
        for (index, at, part) in pieces(offset, len) {
            match self.frame(index) {
                Some(frame) => frame.read(at, &mut buf[part]),
                None => buf[part].fill(0),
            }
        }
        Ok(len)
    }

    fn write(&self, offset: usize, buf: &[u8], direct: bool) -> KResult<usize> {
        if let Some(driver) = &self.driver {
            return driver.write(offset, buf, direct);
        }
        match self.kind {
            FileType::File => (),
            FileType::Dir => return Err(Errno::EISDIR),
            _ => return Err(Errno::EINVAL),
        }
        let end = offset.checked_add(buf.len()).ok_or(Errno::EFBIG)?;
        let (size, seals) = {
            let inner = self.inner.read();
            (inner.meta.size, inner.seals)
        };
        if seals & (seal::WRITE | seal::FUTURE_WRITE) != 0
            || (seals & seal::GROW != 0 && end > size)
        {
            return Err(Errno::EPERM);
        }
        if offset > size {
            self.resize(offset)?;
        }
        let mut written = 0;
        for (index, at, part) in pieces(offset, buf.len()) {
            let data = &buf[part.clone()];
            let result = match self.frame(index) {
                Some(frame) => Ok(frame.write(at, data)),
                None => self.install(index, at, data).map(|_| ()),
            };
            match result {
                Err(error) if written == 0 => return Err(error),
                Err(_) => break,
                Ok(()) => written = part.end,
            }
        }
        let mut inner = self.inner.write();
        inner.meta.size = inner.meta.size.max(offset + written);
        Ok(written)
    }

    fn resize(&self, size: usize) -> KResult<()> {
        match self.kind {
            FileType::File => (),
            FileType::Dir => return Err(Errno::EISDIR),
            _ => return Err(Errno::EINVAL),
        }
        let unused = {
            let mut inner = self.inner.write();
            let old = inner.meta.size;
            if (size < old && inner.seals & seal::SHRINK != 0)
                || (size > old && inner.seals & seal::GROW != 0)
            {
                return Err(Errno::EPERM);
            }
            inner.meta.size = size;
            // A mapping can have left bytes behind the old end.
            inner.cut(old.min(size))
        };
        self.fs.uncharge_pages(unused.len());
        Ok(())
    }

    fn metadata(&self) -> KResult<Metadata> {
        let inner = self.inner.read();
        let mut meta = inner.meta.clone();
        meta.blocks = inner.pages.len();
        if self.kind == FileType::Dir {
            meta.size = inner.entries.len();
        }
        Ok(meta)
    }

    fn identity(&self) -> Option<usize> {
        // Writing to a device must not wait for other writers.
        (!self.is_device()).then_some(self as *const Self as usize)
    }

    fn read_link(&self) -> KResult<Link<'_>> {
        let target = self.target.as_deref().ok_or(Errno::EINVAL)?;
        Ok(Link::Path(target.into()))
    }

    fn update(&self, change: Change<'_>) -> KResult<()> {
        // All processes share /dev/null. Do not make them wait for the time.
        if self.is_device() && !matches!(change, Change::Checked(_)) {
            return Ok(());
        }
        if let Change::Accessed(time) = change {
            if self.inner.read().meta.atime.sec != time.sec {
                self.inner.write().meta.atime = time.whole_seconds();
            }
            return Ok(());
        }
        let inner = &mut *self.inner.write();
        let meta = &mut inner.meta;
        let patch = change.resolve(meta.permissions())?;
        let executable = |mode| mode & 0o111;
        if inner.seals & seal::EXEC != 0
            && patch
                .mode
                .is_some_and(|mode| executable(mode) != executable(meta.mode))
        {
            return Err(Errno::EPERM);
        }
        patch.apply(meta);
        Ok(())
    }

    fn create(&self, name: &str, attrs: Create<'_>) -> KResult<Arc<dyn Inode>> {
        let driver = match attrs.kind {
            FileType::CharDevice => super::devfs::driver(attrs.rdev),
            _ => None,
        };
        Ok(self.insert(name, attrs, driver)?)
    }

    fn link(&self, name: &str, other: &Arc<dyn Inode>) -> KResult<()> {
        check_name(name)?;
        let node = self.peer(other)?;
        if node.kind == FileType::Dir {
            return Err(Errno::EPERM);
        }
        let time = now();
        let mut inner = self.inner.write();
        inner.writable_directory()?;
        if inner.entries.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        {
            let meta = &mut node.inner.write().meta;
            if meta.nlinks == 0 {
                return Err(Errno::ENOENT);
            }
            meta.nlinks += 1;
            meta.ctime = meta.ctime.max(time.whole_seconds());
        }
        inner.entries.insert(name.into(), node);
        inner.touch(time);
        Ok(())
    }

    fn unlink(&self, name: &str) -> KResult<()> {
        let time = now();
        let mut inner = self.inner.write();
        if self.kind != FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        let node = inner.entries.get(name).ok_or(Errno::ENOENT)?.clone();
        node.inner.write().unlinked(time)?;
        inner.entries.remove(name);
        if node.kind == FileType::Dir {
            inner.meta.nlinks -= 1;
        }
        inner.touch(time);
        // A large file takes a while to free.
        drop(inner);
        Ok(())
    }

    /// The caller serializes changes to the tree, so that neither directory
    /// can move in the meantime.
    fn rename(&self, old: &str, to: &Arc<dyn Inode>, new: &str) -> KResult<()> {
        let to = self.peer(to)?;
        check_name(new)?;
        let node = {
            let inner = self.inner.read();
            inner.entries.get(old).ok_or(Errno::ENOENT)?.clone()
        };
        let directory = node.kind == FileType::Dir;
        if directory && to.clone().is_below(&node) {
            return Err(Errno::EINVAL);
        }
        let same = core::ptr::eq(self, &*to);
        let time = now();
        // Other lookups must find the file under one name or the other. Add
        // the new name first.
        let replaced = {
            let mut inner = to.inner.write();
            inner.writable_directory()?;
            if let Some(victim) = inner.entries.get(new) {
                if Arc::ptr_eq(victim, &node) {
                    return Ok(());
                }
                match (victim.kind == FileType::Dir, directory) {
                    (true, false) => return Err(Errno::EISDIR),
                    (false, true) => return Err(Errno::ENOTDIR),
                    _ => victim.inner.write().unlinked(time)?,
                }
            }
            if same {
                inner.entries.remove(old);
            }
            let replaced = inner.entries.insert(new.into(), node.clone());
            if directory {
                inner.meta.nlinks += usize::from(!same);
                inner.meta.nlinks -= usize::from(replaced.is_some());
            }
            inner.touch(time);
            replaced
        };
        if !same {
            let mut inner = self.inner.write();
            inner.entries.remove(old);
            inner.meta.nlinks -= usize::from(directory);
            inner.touch(time);
        }
        let mut inner = node.inner.write();
        inner.parent = to.this.clone();
        inner.meta.ctime = inner.meta.ctime.max(time.whole_seconds());
        drop(inner);
        drop(replaced);
        Ok(())
    }

    fn find(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        if self.kind != FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        let node = match name {
            "." | "" => self.this.upgrade(),
            ".." => self.parent(),
            _ => self.inner.read().entries.get(name).cloned(),
        };
        Ok(node.ok_or(Errno::ENOENT)?)
    }

    fn list(&self) -> KResult<Vec<DirEntry>> {
        let parent = self.find("..")?.metadata()?.inode;
        let inner = self.inner.read();
        let special = [(".", inner.meta.inode), ("..", parent)];
        let mut entries: Vec<_> = special
            .map(|(name, inode)| DirEntry {
                inode,
                name: name.into(),
                kind: FileType::Dir,
            })
            .into();
        entries.extend(inner.entries.iter().map(|(name, node)| DirEntry {
            inode: node.inner.read().meta.inode,
            name: name.clone(),
            kind: node.kind,
        }));
        Ok(entries)
    }

    fn sync(&self) -> KResult<()> {
        Ok(())
    }

    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        Some(self.fs.clone())
    }
}
