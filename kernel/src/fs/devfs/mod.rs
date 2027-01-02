//! Devfs is an alternative to "real" character and block special devices on your root filesystem. Kernel device
//! drivers can register devices by name rather than major and minor numbers. These devices will appear in devfs
//! automatically, with whatever default ownership and protection the driver specified.

use core::sync::atomic::Ordering;

use crate::error::{Errno, KResult};
use crate::vfs::{FileSystem, FileType, FsInfo, Inode, Metadata, Timestamp};
use alloc::{
    collections::BTreeMap,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use spin::RwLock;

use crate::{
    fs::devfs::{null::NullINode, random::Random, serial::SerialINode, zero::ZeroINode},
    function, kinfo,
    sync::LazyLock,
};

use super::INODE_COUNT;

pub(crate) const DEVICE_ID: usize = 1;
pub(crate) const DEVPTS_ID: usize = 5;

pub mod null;
pub mod random;
pub mod serial;
pub mod tty;
pub mod zero;

pub static DEV_PTS: LazyLock<Arc<DeviceFilesystem>> =
    LazyLock::new(|| DeviceFilesystem::new(DEVPTS_ID));
pub static DEV_FS: LazyLock<Arc<DeviceFilesystem>> = LazyLock::new(|| {
    let fs = DeviceFilesystem::new(DEVICE_ID);
    let mut devices = Vec::<(String, Arc<dyn Inode>)>::new();
    devices.push(("null".into(), Arc::new(NullINode::new())));
    devices.push(("zero".into(), Arc::new(ZeroINode::new(false))));
    devices.push(("full".into(), Arc::new(ZeroINode::new(true))));
    devices.push(("random".into(), Arc::new(Random::new(8))));
    devices.push(("urandom".into(), Arc::new(Random::new(9))));
    // /dev/tty is an alias resolved in the opening process's session.
    // The boot descriptors have a concrete, reopenable console name.
    devices.push(("tty".into(), Arc::new(tty::TerminalNode::Controlling)));
    devices.push(("console".into(), Arc::new(tty::TerminalNode::Console)));
    devices.push((
        "ptmx".into(),
        Arc::new(tty::TerminalNode::Multiplexer(Arc::downgrade(&DEV_PTS))),
    ));
    let pts = DeviceINode::new(DEVICE_ID, Some(Arc::downgrade(&fs.mount_point)));
    *pts.fs.write() = Arc::downgrade(&fs);
    devices.push(("pts".into(), pts));
    devices.extend(SerialINode::get_all_device_inodes().into_iter());

    fs.add_all_devices(devices);
    fs
});

/// /dev is the location of special or device files. It is a very interesting directory that highlights one important
/// aspect of the Linux filesystem - everything is a file or a directory.
pub struct DeviceFilesystem {
    /// The mount point directory. Should be at `/dev`.
    mount_point: Arc<DeviceINode>,
}

impl DeviceFilesystem {
    pub(crate) fn has_device(&self, name: &str) -> bool {
        self.mount_point.children.read().contains_key(name)
    }

    /// Publish a new device atomically. An extension must never replace an
    /// existing node, including one registered during boot.
    pub(crate) fn add_extension(
        &self,
        name: String,
        device: Arc<dyn Inode>,
    ) -> crate::error::KResult<()> {
        use alloc::collections::btree_map::Entry;
        match self.mount_point.children.write().entry(name) {
            Entry::Vacant(slot) => {
                slot.insert(device);
                Ok(())
            }
            Entry::Occupied(_) => Err(crate::error::Errno::EEXIST),
        }
    }

    pub(crate) fn private_pts() -> Arc<Self> {
        let fs = Self::new(DEVPTS_ID);
        fs.mount_point.children.write().insert(
            "ptmx".into(),
            Arc::new(tty::TerminalNode::Multiplexer(Arc::downgrade(&fs))),
        );
        fs
    }
    fn new(dev: usize) -> Arc<Self> {
        let fs = Arc::new(Self {
            mount_point: DeviceINode::new(dev, None),
        });
        *fs.mount_point.fs.write() = Arc::downgrade(&fs);
        fs
    }

    /// Mounts the whole filesystem under `mount_point`.
    pub fn add_all_devices(&self, devices: Vec<(String, Arc<dyn Inode>)>) {
        let mut lock = self.mount_point.children.write();

        for (name, device) in devices.into_iter() {
            kinfo!("adding device {} into device filesystem", name);

            lock.insert(name, device);
        }
    }
}

impl FileSystem for DeviceFilesystem {
    fn sync(&self) -> KResult<()> {
        Ok(())
    }

    fn root_inode(&self) -> Arc<dyn Inode> {
        self.mount_point.clone()
    }

    fn info(&self) -> FsInfo {
        FsInfo {
            bsize: crate::arch::PAGE_SIZE,
            frsize: crate::arch::PAGE_SIZE,
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 0,
            ffree: 0,
            namemax: 255,
        }
    }
}

/// The Inode which is the child of `mount_point`.
pub struct DeviceINode {
    dev: usize,
    this: Weak<DeviceINode>,
    id: u64,
    parent_ptr: Weak<DeviceINode>,
    fs: RwLock<Weak<DeviceFilesystem>>,
    children: RwLock<BTreeMap<String, Arc<dyn Inode>>>,
}

impl DeviceINode {
    /// Creates a new device inode with an opiton of a parent pointer.
    fn new(dev: usize, parent: Option<Weak<DeviceINode>>) -> Arc<Self> {
        let id = INODE_COUNT.fetch_add(1, Ordering::SeqCst);
        let parent_ptr = parent.unwrap_or_default();

        Arc::new_cyclic(|this| Self {
            this: this.clone(),
            dev,
            id,
            parent_ptr,
            fs: RwLock::new(Weak::default()),
            children: RwLock::new(BTreeMap::new()),
        })
    }
}

impl Inode for DeviceINode {
    fn read(&self, offset: usize, buf: &mut [u8], _direct: bool) -> KResult<usize> {
        Err(Errno::EISDIR)
    }

    fn list(&self) -> KResult<Vec<crate::vfs::DirEntry>> {
        self.children
            .read()
            .iter()
            .map(|(name, child)| {
                let meta = child.metadata()?;
                Ok(crate::vfs::DirEntry {
                    inode: meta.inode,
                    kind: meta.type_,
                    name: name.clone(),
                })
            })
            .collect()
    }

    fn write(&self, offset: usize, buf: &[u8], _direct: bool) -> KResult<usize> {
        Err(Errno::EISDIR)
    }

    fn open(&self, _: &mut crate::fs::file::OpenContext) -> KResult<crate::fs::file::OpenFile> {
        Ok(crate::fs::file::OpenFile::Regular(crate::vfs::PollStatus {
            error: true,
            ..Default::default()
        }))
    }

    fn metadata(&self) -> KResult<Metadata> {
        Ok(Metadata {
            dev: self.dev,
            inode: if self.dev == DEVPTS_ID {
                1
            } else {
                self.id as _
            },
            size: self.children.read().len(),
            blk_size: 0,
            blocks: 0,
            atime: Timestamp { sec: 0, nsec: 0 },
            mtime: Timestamp { sec: 0, nsec: 0 },
            ctime: Timestamp { sec: 0, nsec: 0 },
            type_: FileType::Dir,
            mode: 0o755,
            nlinks: 2,
            uid: 0,
            gid: 0,
            rdev: 0,
        })
    }

    fn find(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        Ok(match name {
            ".." => self
                .parent_ptr
                .upgrade()
                .or_else(|| self.this.upgrade())
                .ok_or(Errno::ENOENT)?,
            "." => self.this.upgrade().ok_or(Errno::ENOENT)?,
            name => self
                .children
                .read()
                .get(name)
                .cloned()
                .ok_or(Errno::ENOENT)?,
        })
    }

    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        Some(self.fs.read().upgrade()?)
    }

    fn sync(&self) -> KResult<()> {
        Ok(())
    }
}
