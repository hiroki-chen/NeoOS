//! Small volatile filesystems for private mount namespaces. The budget is
//! shared across mounts so a caller cannot multiply it by creating namespaces.
use alloc::{
    collections::BTreeMap,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    sync::atomic::{AtomicUsize, Ordering},
};
use rcore_fs::vfs::{
    FileSystem, FileType, FsError, FsInfo, INode, Metadata, PollStatus, Result, Timespec,
};
use spin::RwLock;

const LIMIT: usize = 16 * 1024 * 1024;
const NODE_COST: usize = 1024;
static USED: AtomicUsize = AtomicUsize::new(0);
static DEVICE: AtomicUsize = AtomicUsize::new(0x1000);

fn reserve(bytes: usize) -> Result<()> {
    USED.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        n.checked_add(bytes).filter(|&n| n <= LIMIT)
    })
    .map(|_| ())
    .map_err(|_| FsError::NoDeviceSpace)
}

pub fn root(uid: usize, gid: usize, mode: u16) -> Result<Arc<dyn INode>> {
    let dev = DEVICE.fetch_add(1, Ordering::Relaxed);
    Node::new(None, dev, FileType::Dir, mode, uid, gid).map(|n| n as Arc<dyn INode>)
}

pub fn is_node(object: &dyn Any) -> bool {
    object.is::<Node>()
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
    fn resize(&mut self, n: usize) -> Result<()> {
        if self.meta.type_ == FileType::Dir {
            return Err(FsError::NotFile);
        }
        let old = self.data.len();
        if n > old {
            reserve(n - old)?;
            if self.data.try_reserve_exact(n - old).is_err() {
                USED.fetch_sub(n - old, Ordering::Relaxed);
                return Err(FsError::NoDeviceSpace);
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
        uid: usize,
        gid: usize,
    ) -> Result<Arc<Self>> {
        reserve(NODE_COST)?;
        let time = Timespec { sec: 0, nsec: 0 };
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

impl INode for Node {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> Result<usize> {
        let inner = self.inner.read();
        if inner.meta.type_ == FileType::Dir {
            return Err(FsError::NotFile);
        }
        let n = buf.len().min(inner.data.len().saturating_sub(offset));
        if n != 0 {
            buf[..n].copy_from_slice(&inner.data[offset..offset + n]);
        }
        Ok(n)
    }
    fn write_at(&self, offset: usize, buf: &[u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let end = offset
            .checked_add(buf.len())
            .ok_or(FsError::NoDeviceSpace)?;
        let mut inner = self.inner.write();
        if end > inner.data.len() {
            inner.resize(end)?;
        }
        inner.data[offset..end].copy_from_slice(buf);
        Ok(buf.len())
    }
    fn resize(&self, size: usize) -> Result<()> {
        self.inner.write().resize(size)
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
        if name.len() > 255 || matches!(name, "" | "." | "..") || name.contains('/') {
            return Err(FsError::InvalidParam);
        }
        let mut inner = self.inner.write();
        if inner.meta.type_ != FileType::Dir {
            return Err(FsError::NotDir);
        }
        if inner.entries.contains_key(name) {
            return Err(FsError::EntryExist);
        }
        let child = Self::new(
            Some(self.this.clone()),
            inner.meta.dev,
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
    fn unlink(&self, name: &str) -> Result<()> {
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
        if c.meta.type_ == FileType::Dir {
            inner.meta.nlinks -= 1;
        }
        c.meta.nlinks = 0;
        inner.entries.remove(name);
        Ok(())
    }
    fn find(&self, name: &str) -> Result<Arc<dyn INode>> {
        let inner = self.inner.read();
        if inner.meta.type_ != FileType::Dir {
            return Err(FsError::NotDir);
        }
        let node = match name {
            "." | "" => self.this.upgrade(),
            ".." => self.parent.upgrade(),
            _ => inner.entries.get(name).cloned(),
        };
        Ok(node.ok_or(FsError::EntryNotFound)?)
    }
    fn list(&self) -> Result<Vec<(usize, String)>> {
        let parent = self.find("..")?.metadata()?.inode;
        let inner = self.inner.read();
        let mut entries = alloc::vec![(inner.meta.inode, ".".into()), (parent, "..".into())];
        entries.extend(
            inner
                .entries
                .iter()
                .map(|(name, n)| (n.inner.read().meta.inode, name.clone())),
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
        let mut n = self.this.upgrade().unwrap();
        while !n.parent.ptr_eq(&n.this) {
            let Some(parent) = n.parent.upgrade() else {
                break;
            };
            n = parent;
        }
        Arc::new(TmpFs(n))
    }
}

struct TmpFs(Arc<Node>);
impl FileSystem for TmpFs {
    fn sync(&self) -> Result<()> {
        Ok(())
    }
    fn root_inode(&self) -> Arc<dyn INode> {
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
