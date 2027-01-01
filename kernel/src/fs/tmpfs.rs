//! Volatile filesystems. Those in private mount namespaces share one budget,
//! so a caller cannot multiply it by creating namespaces.
use crate::{
    arch::PAGE_SIZE as CHUNK,
    hal::PhysAddr,
    memory::{allocate_frame, deallocate_frame, phys_to_virt},
};
use alloc::{
    collections::{btree_map::Entry, BTreeMap},
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicUsize, Ordering},
};
use lazy_static::lazy_static;
use rcore_fs::vfs::{
    FileSystem, FileType, FsError, FsInfo, INode, Metadata, PollStatus, Result, Timespec,
};
use spin::{Mutex, Once, RwLock};

const PRIVATE_LIMIT: usize = 16 * 1024 * 1024;
const NODE_COST: usize = 1024;
static DEVICE: AtomicUsize = AtomicUsize::new(0x1000);
/// Held while more than one node changes. Only then may a thread wait for the
/// lock of a node while it holds another one.
static TREE: Mutex<()> = Mutex::new(());

struct Budget {
    limit: usize,
    used: AtomicUsize,
}

lazy_static! {
    static ref PRIVATE: Arc<Budget> = Arc::new(Budget::new(PRIVATE_LIMIT));
}

impl Budget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
        }
    }

    fn reserve(&self, bytes: usize) -> Result<()> {
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_add(bytes).filter(|&n| n <= self.limit)
            })
            .map(|_| ())
            .map_err(|_| FsError::NoDeviceSpace)
    }

    fn release(&self, bytes: usize) {
        self.used.fetch_sub(bytes, Ordering::Relaxed);
    }
}

/// A filesystem for a private mount namespace.
pub fn root(uid: usize, gid: usize, mode: u16) -> Result<Arc<dyn INode>> {
    Ok(TmpFs::create(PRIVATE.clone(), mode, uid, gid)?)
}

/// A filesystem for the whole machine that can take up to `limit` bytes.
pub fn volume(limit: usize, mode: u16) -> Result<Arc<dyn FileSystem>> {
    let root = TmpFs::create(Arc::new(Budget::new(limit)), mode, 0, 0)?;
    let fs = root.fs.clone();
    // Nothing unmounts it, and the filesystem itself does not own the root.
    core::mem::forget(root);
    Ok(fs)
}

/// A page of file data. Unlike heap memory, it goes back to the system when
/// the file shrinks.
struct Chunk(PhysAddr);

impl Chunk {
    fn zeroed(budget: &Budget) -> Result<Self> {
        budget.reserve(CHUNK)?;
        let Ok(frame) = allocate_frame() else {
            budget.release(CHUNK);
            return Err(FsError::NoDeviceSpace);
        };
        let mut chunk = Self(frame);
        // SAFETY: The new frame is part of the direct map.
        unsafe { chunk.as_mut_ptr().write_bytes(0, CHUNK) };
        Ok(chunk)
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        phys_to_virt(self.0.as_u64()) as *mut u8
    }
}

impl Deref for Chunk {
    type Target = [u8; CHUNK];

    fn deref(&self) -> &Self::Target {
        // SAFETY: The chunk owns its initialized frame.
        unsafe { &*(phys_to_virt(self.0.as_u64()) as *const Self::Target) }
    }
}

impl DerefMut for Chunk {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: As above, and the borrow is exclusive.
        unsafe { &mut *(self.as_mut_ptr() as *mut Self::Target) }
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        deallocate_frame(self.0.as_u64()).unwrap();
    }
}

struct Node {
    this: Weak<Node>,
    fs: Arc<TmpFs>,
    inner: RwLock<Contents>,
}

struct Contents {
    meta: Metadata,
    /// The root is its own parent.
    parent: Weak<Node>,
    entries: BTreeMap<String, Arc<Node>>,
    /// The chunks of a file by index. Missing ones read as zeros.
    data: BTreeMap<usize, Chunk>,
}

impl Contents {
    fn is_dir(&self) -> bool {
        self.meta.type_ == FileType::Dir
    }

    fn set_size(&mut self, size: usize) {
        self.meta.size = size;
        // In units of blk_size.
        self.meta.blocks = self.data.len();
    }

    fn truncate(&mut self, size: usize, budget: &Budget) -> Result<()> {
        if self.is_dir() {
            return Err(FsError::NotFile);
        }
        let cut = self.data.split_off(&size.div_ceil(CHUNK));
        budget.release(cut.len() * CHUNK);
        // The tail must read as zeros if the file grows again.
        if let Some(last) = self.data.get_mut(&(size / CHUNK)) {
            last[size % CHUNK..].fill(0);
        }
        self.set_size(size);
        Ok(())
    }
}

/// Split a range of a file into parts of one chunk each: its index, the start
/// inside of it and the length.
fn chunks(mut offset: usize, mut len: usize) -> impl Iterator<Item = (usize, usize, usize)> {
    core::iter::from_fn(move || {
        let start = offset % CHUNK;
        let part = len.min(CHUNK - start);
        let index = offset / CHUNK;
        offset += part;
        len -= part;
        (part != 0).then_some((index, start, part))
    })
}

impl Drop for Node {
    fn drop(&mut self) {
        let chunks = self.inner.get_mut().data.len();
        self.fs.budget.release(NODE_COST + chunks * CHUNK);
    }
}

impl Node {
    fn new(
        parent: Option<Weak<Node>>,
        fs: Arc<TmpFs>,
        type_: FileType,
        mode: u16,
        uid: usize,
        gid: usize,
    ) -> Result<Arc<Self>> {
        fs.budget.reserve(NODE_COST)?;
        let time = Timespec { sec: 0, nsec: 0 };
        let meta = Metadata {
            dev: fs.dev,
            inode: super::INODE_COUNT.fetch_add(1, Ordering::Relaxed) as usize,
            size: 0,
            blk_size: CHUNK,
            blocks: 0,
            atime: time,
            mtime: time,
            ctime: time,
            type_,
            mode,
            nlinks: if type_ == FileType::Dir { 2 } else { 1 },
            uid,
            gid,
            rdev: 0,
        };
        Ok(Arc::new_cyclic(|this| Self {
            this: this.clone(),
            fs,
            inner: RwLock::new(Contents {
                meta,
                parent: parent.unwrap_or_else(|| this.clone()),
                entries: BTreeMap::new(),
                data: BTreeMap::new(),
            }),
        }))
    }

    fn same_fs<'a>(&self, other: &'a Arc<dyn INode>) -> Result<&'a Self> {
        other
            .downcast_ref::<Self>()
            .filter(|node| Arc::ptr_eq(&node.fs, &self.fs))
            .ok_or(FsError::NotSameFs)
    }

    /// The directory above, or None at the root and in removed directories.
    fn above(&self) -> Option<Arc<Self>> {
        let parent = self.inner.read().parent.clone();
        if parent.ptr_eq(&self.this) {
            return None;
        }
        parent.upgrade()
    }

    /// Drop the entry of a node that is a file or an empty directory. The
    /// caller holds TREE.
    fn remove(&self, name: &str) -> Result<()> {
        let mut inner = self.inner.write();
        let child = inner
            .entries
            .get(name)
            .ok_or(FsError::EntryNotFound)?
            .clone();
        let mut c = child.inner.write();
        if !c.entries.is_empty() {
            return Err(FsError::DirNotEmpty);
        }
        if c.is_dir() {
            inner.meta.nlinks -= 1;
            c.meta.nlinks = 0;
        } else {
            c.meta.nlinks -= 1;
        }
        inner.entries.remove(name);
        Ok(())
    }
}

fn check_name(name: &str) -> Result<()> {
    if name.len() > 255 || matches!(name, "" | "." | "..") || name.contains('/') {
        return Err(FsError::InvalidParam);
    }
    Ok(())
}

impl INode for Node {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> Result<usize> {
        let inner = self.inner.read();
        if inner.is_dir() {
            return Err(FsError::NotFile);
        }
        let len = buf.len().min(inner.meta.size.saturating_sub(offset));
        let mut rest = &mut buf[..len];
        for (index, start, part) in chunks(offset, len) {
            let (now, later) = rest.split_at_mut(part);
            match inner.data.get(&index) {
                Some(chunk) => now.copy_from_slice(&chunk[start..start + part]),
                None => now.fill(0),
            }
            rest = later;
        }
        Ok(len)
    }
    fn write_at(&self, offset: usize, buf: &[u8]) -> Result<usize> {
        // The size has to fit into off_t.
        offset
            .checked_add(buf.len())
            .filter(|&end| end <= isize::MAX as usize)
            .ok_or(FsError::NoDeviceSpace)?;
        let mut inner = self.inner.write();
        if inner.is_dir() {
            return Err(FsError::NotFile);
        }
        let mut done = 0;
        for (index, start, part) in chunks(offset, buf.len()) {
            let chunk = match inner.data.entry(index) {
                Entry::Occupied(chunk) => chunk.into_mut(),
                Entry::Vacant(slot) => match Chunk::zeroed(&self.fs.budget) {
                    Ok(chunk) => slot.insert(chunk),
                    Err(err) if done == 0 => return Err(err),
                    Err(_) => break,
                },
            };
            chunk[start..start + part].copy_from_slice(&buf[done..done + part]);
            done += part;
        }
        if done != 0 {
            let size = inner.meta.size.max(offset + done);
            inner.set_size(size);
        }
        Ok(done)
    }
    fn resize(&self, size: usize) -> Result<()> {
        self.inner.write().truncate(size, &self.fs.budget)
    }
    fn metadata(&self) -> Result<Metadata> {
        Ok(self.inner.read().meta.clone())
    }
    fn set_metadata(&self, m: &Metadata) -> Result<()> {
        let mut inner = self.inner.write();
        let meta = &mut inner.meta;
        meta.mode = m.mode;
        meta.uid = m.uid;
        meta.gid = m.gid;
        meta.atime = m.atime;
        meta.mtime = m.mtime;
        meta.ctime = m.ctime;
        Ok(())
    }
    fn create(&self, name: &str, kind: FileType, mode: u32) -> Result<Arc<dyn INode>> {
        check_name(name)?;
        let mut inner = self.inner.write();
        if !inner.is_dir() {
            return Err(FsError::NotDir);
        }
        if inner.meta.nlinks == 0 {
            return Err(FsError::DirRemoved);
        }
        if inner.entries.contains_key(name) {
            return Err(FsError::EntryExist);
        }
        let child = Self::new(
            Some(self.this.clone()),
            self.fs.clone(),
            kind,
            mode as u16,
            inner.meta.uid,
            inner.meta.gid,
        )?;
        inner.entries.insert(name.into(), child.clone());
        if kind == FileType::Dir {
            inner.meta.nlinks += 1;
        }
        Ok(child)
    }
    fn link(&self, name: &str, other: &Arc<dyn INode>) -> Result<()> {
        check_name(name)?;
        let other = self.same_fs(other)?;
        let _tree = TREE.lock();
        let mut inner = self.inner.write();
        if !inner.is_dir() {
            return Err(FsError::NotDir);
        }
        if inner.meta.nlinks == 0 {
            return Err(FsError::DirRemoved);
        }
        if inner.entries.contains_key(name) {
            return Err(FsError::EntryExist);
        }
        if self.this.ptr_eq(&other.this) {
            return Err(FsError::IsDir);
        }
        let child = other.this.upgrade().ok_or(FsError::EntryNotFound)?;
        let mut c = child.inner.write();
        if c.is_dir() {
            return Err(FsError::IsDir);
        }
        c.meta.nlinks += 1;
        drop(c);
        inner.entries.insert(name.into(), child);
        Ok(())
    }
    fn unlink(&self, name: &str) -> Result<()> {
        let _tree = TREE.lock();
        self.remove(name)
    }
    fn move_(&self, old: &str, target: &Arc<dyn INode>, new: &str) -> Result<()> {
        check_name(new)?;
        let target = self.same_fs(target)?;
        let _tree = TREE.lock();
        let lookup = |dir: &Self, name| {
            let inner = dir.inner.read();
            (inner.entries.get(name).cloned(), inner.meta.clone())
        };
        let (Some(node), _) = lookup(self, old) else {
            return Err(FsError::EntryNotFound);
        };
        let (replaced, to) = lookup(target, new);
        if to.type_ != FileType::Dir {
            return Err(FsError::NotDir);
        }
        if to.nlinks == 0 {
            return Err(FsError::DirRemoved);
        }
        let is_dir = node.inner.read().is_dir();
        if is_dir {
            // A directory cannot move into itself.
            let mut above = target.this.upgrade();
            while let Some(dir) = above {
                if Arc::ptr_eq(&dir, &node) {
                    return Err(FsError::InvalidParam);
                }
                above = dir.above();
            }
        }
        if let Some(replaced) = replaced {
            if Arc::ptr_eq(&replaced, &node) {
                return Ok(());
            }
            match (is_dir, replaced.inner.read().is_dir()) {
                (true, false) => return Err(FsError::NotDir),
                (false, true) => return Err(FsError::IsDir),
                _ => (),
            }
            target.remove(new)?;
        }
        {
            let mut inner = self.inner.write();
            inner.entries.remove(old);
            inner.meta.nlinks -= usize::from(is_dir);
        }
        node.inner.write().parent = target.this.clone();
        let mut inner = target.inner.write();
        inner.meta.nlinks += usize::from(is_dir);
        inner.entries.insert(new.into(), node);
        Ok(())
    }
    fn find(&self, name: &str) -> Result<Arc<dyn INode>> {
        let inner = self.inner.read();
        if !inner.is_dir() {
            return Err(FsError::NotDir);
        }
        let node = match name {
            "." | "" => self.this.upgrade(),
            ".." => inner.parent.upgrade(),
            _ => inner.entries.get(name).cloned(),
        };
        Ok(node.ok_or(FsError::EntryNotFound)?)
    }
    fn list(&self) -> Result<Vec<(usize, String)>> {
        let parent = self.find("..")?.metadata()?.inode;
        let mut entries = alloc::vec![(self.metadata()?.inode, ".".into()), (parent, "..".into())];
        // See TREE. The children are read after this lock is gone.
        let children = self.inner.read().entries.clone();
        entries.extend(
            children
                .into_iter()
                .map(|(name, node)| (node.inner.read().meta.inode, name)),
        );
        Ok(entries)
    }
    fn poll(&self) -> Result<PollStatus> {
        Ok(PollStatus {
            read: true,
            write: true,
            error: false,
        })
    }
    fn sync_all(&self) -> Result<()> {
        Ok(())
    }
    fn sync_data(&self) -> Result<()> {
        Ok(())
    }
    fn as_any_ref(&self) -> &dyn Any {
        self
    }
    fn fs(&self) -> Arc<dyn FileSystem> {
        self.fs.clone()
    }
}

struct TmpFs {
    dev: usize,
    budget: Arc<Budget>,
    root: Once<Weak<Node>>,
}

impl TmpFs {
    /// Returns the root directory, which keeps everything else alive.
    fn create(budget: Arc<Budget>, mode: u16, uid: usize, gid: usize) -> Result<Arc<Node>> {
        let fs = Arc::new(Self {
            dev: DEVICE.fetch_add(1, Ordering::Relaxed),
            budget,
            root: Once::new(),
        });
        let root = Node::new(None, fs.clone(), FileType::Dir, mode, uid, gid)?;
        fs.root.call_once(|| root.this.clone());
        Ok(root)
    }
}

impl FileSystem for TmpFs {
    fn sync(&self) -> Result<()> {
        Ok(())
    }
    fn root_inode(&self) -> Arc<dyn INode> {
        // Only mounted filesystems are asked for it, and a mount has the root.
        self.root.get().and_then(Weak::upgrade).expect("mounted")
    }
    fn info(&self) -> FsInfo {
        let Budget { limit, used } = &*self.budget;
        let free = limit.saturating_sub(used.load(Ordering::Relaxed));
        FsInfo {
            bsize: CHUNK,
            frsize: CHUNK,
            blocks: limit / CHUNK,
            bfree: free / CHUNK,
            bavail: free / CHUNK,
            files: limit / NODE_COST,
            ffree: free / NODE_COST,
            namemax: 255,
        }
    }
}
