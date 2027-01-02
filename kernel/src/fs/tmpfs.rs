//! Small volatile filesystems for private mount namespaces. The budget is
//! shared across mounts so a caller cannot multiply it by creating namespaces.
use crate::error::{Errno, KResult};
use crate::vfs::{
    Change, Create, DirEntry, FileSystem, FileType, FsInfo, Inode, Link, Metadata, Timestamp,
};
use alloc::{
    collections::BTreeMap,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicUsize, Ordering};
use spin::RwLock;

const LIMIT: usize = 16 * 1024 * 1024;
const NODE_COST: usize = 1024;
static USED: AtomicUsize = AtomicUsize::new(0);
static DEVICE: AtomicUsize = AtomicUsize::new(0x1000);

fn reserve(bytes: usize) -> KResult<()> {
    USED.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        n.checked_add(bytes).filter(|&n| n <= LIMIT)
    })
    .map(|_| ())
    .map_err(|_| Errno::ENOSPC)
}

pub fn root(uid: u32, gid: u32, mode: u16) -> KResult<Arc<dyn Inode>> {
    let dev = DEVICE.fetch_add(1, Ordering::Relaxed);
    Node::new(None, dev, FileType::Dir, mode, uid, gid).map(|n| n as Arc<dyn Inode>)
}

struct Node {
    this: Weak<Node>,
    parent: Weak<Node>,
    inner: RwLock<Contents>,
}

struct Contents {
    meta: Metadata,
    entries: BTreeMap<String, Arc<Node>>,
    data: Vec<u8>,
}

impl Contents {
    fn resize(&mut self, n: usize) -> KResult<()> {
        if self.meta.type_ == FileType::Dir {
            return Err(Errno::EISDIR);
        }
        let old = self.data.len();
        if n > old {
            reserve(n - old)?;
            if self.data.try_reserve_exact(n - old).is_err() {
                USED.fetch_sub(n - old, Ordering::Relaxed);
                return Err(Errno::ENOSPC);
            }
        }
        self.data.resize(n, 0);
        if old > n {
            self.data.shrink_to_fit();
            USED.fetch_sub(old - n, Ordering::Relaxed);
        }
        self.meta.size = n;
        self.meta.blocks = n.div_ceil(512);
        Ok(())
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        USED.fetch_sub(
            NODE_COST + self.inner.get_mut().data.len(),
            Ordering::Relaxed,
        );
    }
}

impl Node {
    fn new(
        parent: Option<Weak<Node>>,
        dev: usize,
        type_: FileType,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> KResult<Arc<Self>> {
        reserve(NODE_COST)?;
        let time = Timestamp { sec: 0, nsec: 0 };
        let meta = Metadata {
            dev,
            inode: super::INODE_COUNT.fetch_add(1, Ordering::Relaxed) as usize,
            size: 0,
            blk_size: 4096,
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
            parent: parent.unwrap_or_else(|| this.clone()),
            inner: RwLock::new(Contents {
                meta,
                entries: BTreeMap::new(),
                data: Vec::new(),
            }),
        }))
    }
}

impl Inode for Node {
    fn read(&self, offset: usize, buf: &mut [u8], _direct: bool) -> KResult<usize> {
        let inner = self.inner.read();
        if inner.meta.type_ == FileType::Dir {
            return Err(Errno::EISDIR);
        }
        let n = buf.len().min(inner.data.len().saturating_sub(offset));
        if n != 0 {
            buf[..n].copy_from_slice(&inner.data[offset..offset + n]);
        }
        Ok(n)
    }
    fn write(&self, offset: usize, buf: &[u8], _direct: bool) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let end = offset.checked_add(buf.len()).ok_or(Errno::ENOSPC)?;
        let mut inner = self.inner.write();
        if end > inner.data.len() {
            inner.resize(end)?;
        }
        inner.data[offset..end].copy_from_slice(buf);
        Ok(buf.len())
    }
    fn resize(&self, size: usize) -> KResult<()> {
        self.inner.write().resize(size)
    }
    fn metadata(&self) -> KResult<Metadata> {
        Ok(self.inner.read().meta.clone())
    }
    fn identity(&self) -> Option<usize> {
        Some(self as *const Self as usize)
    }

    fn read_link(&self) -> KResult<Link<'_>> {
        let inner = self.inner.read();
        if inner.meta.type_ != FileType::SymLink {
            return Err(Errno::EINVAL);
        }
        let target = core::str::from_utf8(&inner.data).map_err(|_| Errno::EINVAL)?;
        Ok(Link::Path(String::from(target).into()))
    }

    fn update(&self, change: Change<'_>) -> KResult<()> {
        let mut inner = self.inner.write();
        let meta = &mut inner.meta;
        if let Change::Accessed(time) = change {
            if time.sec != meta.atime.sec {
                meta.atime = time.whole_seconds();
            }
            return Ok(());
        }
        change.resolve(meta.permissions())?.apply(meta);
        Ok(())
    }
    fn create(&self, name: &str, attrs: Create<'_>) -> KResult<Arc<dyn Inode>> {
        let mut inner = self.inner.write();
        if inner.meta.type_ != FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        attrs.validate()?;
        let kind = attrs.kind;
        if name.len() > 255 || matches!(name, "" | "." | "..") || name.contains('/') {
            return Err(Errno::EINVAL);
        }
        if inner.entries.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        let child = Self::new(
            Some(self.this.clone()),
            inner.meta.dev,
            kind,
            attrs.mode,
            attrs.uid,
            attrs.gid,
        )?;
        if let Some(target) = attrs.target {
            child.write(0, target.as_bytes(), false)?;
        }
        if let Some(time) = attrs.time.map(Timestamp::whole_seconds) {
            let mut data = child.inner.write();
            data.meta.atime = time;
            data.meta.mtime = time;
            data.meta.ctime = time;
            inner.meta.atime = time;
            inner.meta.mtime = time;
            inner.meta.ctime = inner.meta.ctime.max(time);
        }
        inner.entries.insert(name.into(), child.clone());
        if kind == FileType::Dir {
            inner.meta.nlinks += 1;
        }
        Ok(child)
    }
    fn unlink(&self, name: &str) -> KResult<()> {
        let mut inner = self.inner.write();
        if inner.meta.type_ != FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        let child = inner.entries.get(name).ok_or(Errno::ENOENT)?.clone();
        let mut c = child.inner.write();
        if !c.entries.is_empty() {
            return Err(Errno::ENOTEMPTY);
        }
        if c.meta.type_ == FileType::Dir {
            inner.meta.nlinks -= 1;
        }
        c.meta.nlinks = 0;
        inner.entries.remove(name);
        Ok(())
    }
    fn find(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        let inner = self.inner.read();
        if inner.meta.type_ != FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        let node = match name {
            "." | "" => self.this.upgrade(),
            ".." => self.parent.upgrade(),
            _ => inner.entries.get(name).cloned(),
        };
        Ok(node.ok_or(Errno::ENOENT)?)
    }
    fn list(&self) -> KResult<Vec<DirEntry>> {
        let parent = self.find("..")?.metadata()?.inode;
        let inner = self.inner.read();
        let mut entries = alloc::vec![
            DirEntry {
                inode: inner.meta.inode,
                name: ".".into(),
                kind: FileType::Dir
            },
            DirEntry {
                inode: parent,
                name: "..".into(),
                kind: FileType::Dir
            },
        ];
        entries.extend(inner.entries.iter().map(|(name, n)| {
            let child = n.inner.read();
            DirEntry {
                inode: child.meta.inode,
                name: name.clone(),
                kind: child.meta.type_,
            }
        }));
        Ok(entries)
    }
    fn sync(&self) -> KResult<()> {
        Ok(())
    }
    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        let mut n = self.this.upgrade()?;
        while !n.parent.ptr_eq(&n.this) {
            let Some(parent) = n.parent.upgrade() else {
                break;
            };
            n = parent;
        }
        Some(Arc::new(TmpFs(n)))
    }
}

struct TmpFs(Arc<Node>);
impl FileSystem for TmpFs {
    fn sync(&self) -> KResult<()> {
        Ok(())
    }
    fn root_inode(&self) -> Arc<dyn Inode> {
        self.0.clone()
    }
    fn info(&self) -> FsInfo {
        let free = LIMIT.saturating_sub(USED.load(Ordering::Relaxed));
        FsInfo {
            bsize: 4096,
            frsize: 4096,
            blocks: LIMIT / 4096,
            bfree: free / 4096,
            bavail: free / 4096,
            files: LIMIT / NODE_COST,
            ffree: free / NODE_COST,
            namemax: 255,
        }
    }
}
