//! A special filesystem for yielding process information.

use core::sync::atomic::Ordering;

use alloc::{
    collections::BTreeMap,
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use lazy_static::lazy_static;
use rcore_fs::vfs::{
    FileSystem, FileType, FsError, FsInfo, INode, Metadata, PollStatus, Result, Timespec,
};
use spin::RwLock;

use crate::{function, kdebug};

use self::{maps::Maps, selfdir::SelfDir};

use super::INODE_COUNT;

pub(crate) const PROC_ID: usize = 2;
pub(crate) const SYS_ID: usize = 3;

fn mounts() -> String {
    super::MOUNTS.get().cloned().unwrap_or_default()
}

fn net_dev() -> String {
    use core::fmt::Write;
    let mut text = String::from(
        "Inter-|   Receive                                                |  Transmit\n\
         \x20face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
    );
    for dev in crate::drivers::NETWORK_DRIVERS.read().iter() {
        let s = dev.statistics();
        let _ = writeln!(
            text,
            "{:>6}: {} {} {} {} 0 0 0 0 {} {} 0 {} 0 0 0 0",
            dev.name(),
            s.rx_bytes,
            s.rx_packets,
            s.rx_errors,
            s.rx_dropped,
            s.tx_bytes,
            s.tx_packets,
            s.tx_dropped
        );
    }
    text
}

pub mod maps;
mod meminfo;
pub mod selfdir;

lazy_static! {
    // Both pseudo-filesystems use the same read-only directory implementation.
    pub static ref SYS_FS: Arc<ProcFileSystem> = ProcFileSystem::sysfs();
    pub static ref PROC_FS: Arc<ProcFileSystem> = ProcFileSystem::new();
}

pub struct ProcFileSystem {
    dev: usize,
    /// The root of a synthetic directory tree.
    mount_point: Arc<ProcInode>,
}

impl ProcFileSystem {
    fn empty(dev: usize) -> Arc<Self> {
        let fs = Arc::new(Self {
            dev,
            mount_point: ProcInode::new(None, None),
        });
        *fs.mount_point.fs.write() = Arc::downgrade(&fs);
        fs
    }

    fn sysfs() -> Arc<Self> {
        let fs = Self::empty(SYS_ID);
        use crate::process::Embedded;
        let neoos = fs.mount_point.child("neoos", None);
        for (name, program) in [("sudo", Embedded::Auth), ("launcher", Embedded::Launcher)] {
            neoos
                .children
                .write()
                .insert(name.into(), Entry::Node(Arc::new(program)));
        }
        let cpus = crate::arch::cpu::CPU_NUM.get().copied().unwrap_or(1);
        let cpu = fs
            .mount_point
            .child("devices", None)
            .child("system", None)
            .child("cpu", None);
        for id in 0..cpus {
            cpu.child(&format!("cpu{id}"), None);
        }
        let range = if cpus == 1 {
            String::from("0\n")
        } else {
            format!("0-{}\n", cpus - 1)
        };
        for name in ["online", "present", "possible"] {
            cpu.child(name, Some(range.clone()));
        }
        fs
    }

    pub fn new() -> Arc<Self> {
        let fs = Self::empty(PROC_ID);
        fs.mount_point.generated_file("mounts", mounts);
        fs.mount_point.generated_file("meminfo", meminfo::render);
        fs.mount_point
            .child("net", None)
            .generated_file("dev", net_dev);
        // Add the self directory.
        fs.mount_point.children.write().insert(
            "self".into(),
            Entry::Node(SelfDir::new(Arc::downgrade(&fs.mount_point))),
        );
        fs
    }

    pub fn remove_pid(&self, pid: u64) {
        self.mount_point.children.write().remove(&format!("{pid}"));
    }

    /// Inserts a new device inode. Should be called when a new process is created.
    pub fn add_new(
        &self,
        pid: u64,
        process: Weak<crate::sync::mutex::SpinLockNoInterrupt<crate::process::Process>>,
    ) {
        let pid_dir = ProcInode::new(Some(&self.mount_point), None);
        pid_dir.generated_file("mounts", mounts);

        // Create some files.
        let mut children = pid_dir.children.write();
        children.insert(
            "maps".into(),
            Entry::Node(Arc::new(Maps::new(
                process,
                INODE_COUNT.fetch_add(0x1, Ordering::SeqCst),
            ))),
        );
        drop(children);

        // Add to the parent.
        self.mount_point
            .children
            .write()
            .insert(format!("{pid}"), Entry::Node(pid_dir));
        kdebug!("added {pid} into the /proc filesystem");
    }
}

impl FileSystem for ProcFileSystem {
    fn sync(&self) -> Result<()> {
        Ok(())
    }

    fn root_inode(&self) -> Arc<dyn INode> {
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

#[derive(Clone)]
enum Entry {
    Node(Arc<dyn INode>),
    Generated { id: u64, render: fn() -> String },
}

pub struct ProcInode {
    id: u64,
    parent_ptr: Weak<Self>,
    self_ptr: Weak<Self>,
    contents: Option<String>,
    fs: RwLock<Weak<ProcFileSystem>>,
    children: RwLock<BTreeMap<String, Entry>>,
}

impl ProcInode {
    fn new(parent: Option<&Arc<Self>>, contents: Option<String>) -> Arc<Self> {
        Self::with_id(parent, contents, INODE_COUNT.fetch_add(1, Ordering::SeqCst))
    }

    fn with_id(parent: Option<&Arc<Self>>, contents: Option<String>, id: u64) -> Arc<Self> {
        Arc::new_cyclic(|this| Self {
            id,
            parent_ptr: parent.map(Arc::downgrade).unwrap_or_else(|| this.clone()),
            self_ptr: this.clone(),
            contents,
            fs: RwLock::new(parent.map(|p| p.fs.read().clone()).unwrap_or_default()),
            children: RwLock::new(BTreeMap::new()),
        })
    }

    fn child(self: &Arc<Self>, name: &str, contents: Option<String>) -> Arc<Self> {
        let child = Self::new(Some(self), contents);
        self.children
            .write()
            .insert(name.into(), Entry::Node(child.clone()));
        child
    }

    fn generated_file(&self, name: &str, render: fn() -> String) {
        let id = INODE_COUNT.fetch_add(1, Ordering::SeqCst);
        self.children
            .write()
            .insert(name.into(), Entry::Generated { id, render });
    }
}

impl INode for ProcInode {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> Result<usize> {
        let data = self.contents.as_ref().ok_or(FsError::IsDir)?.as_bytes();
        let n = buf.len().min(data.len().saturating_sub(offset));
        if n > 0 {
            buf[..n].copy_from_slice(&data[offset..offset + n]);
        }
        Ok(n)
    }

    fn list(&self) -> Result<Vec<(usize, String)>> {
        if self.contents.is_some() {
            return Err(FsError::NotDir);
        }
        self.children
            .read()
            .iter()
            .map(|(name, child)| {
                let ino = match child {
                    Entry::Node(node) => node.metadata()?.inode,
                    Entry::Generated { id, .. } => *id as usize,
                };
                Ok((ino, name.clone()))
            })
            .collect()
    }

    fn write_at(&self, offset: usize, buf: &[u8]) -> Result<usize> {
        Err(FsError::IsDir)
    }

    fn poll(&self) -> Result<PollStatus> {
        Err(FsError::IsDir)
    }

    fn as_any_ref(&self) -> &dyn core::any::Any {
        self
    }

    fn fs(&self) -> Arc<dyn FileSystem> {
        self.fs.read().upgrade().unwrap()
    }

    fn sync_all(&self) -> Result<()> {
        Ok(())
    }

    fn sync_data(&self) -> Result<()> {
        Ok(())
    }

    fn find(&self, name: &str) -> Result<Arc<dyn INode>> {
        Ok(match name {
            ".." => self.parent_ptr.upgrade().ok_or(FsError::EntryNotFound)?,
            "." => self.self_ptr.upgrade().ok_or(FsError::EntryNotFound)?,
            name => {
                let entry = self
                    .children
                    .read()
                    .get(name)
                    .cloned()
                    .ok_or(FsError::EntryNotFound)?;
                match entry {
                    Entry::Node(node) => node,
                    // Keep a consistent snapshot for short reads on one fd.
                    // Another lookup gets fresh contents with the same inode id.
                    Entry::Generated { id, render } => {
                        let parent = self.self_ptr.upgrade().ok_or(FsError::EntryNotFound)?;
                        Self::with_id(Some(&parent), Some(render()), id)
                    }
                }
            }
        })
    }

    fn metadata(&self) -> Result<Metadata> {
        Ok(Metadata {
            dev: self.fs.read().upgrade().ok_or(FsError::NoDevice)?.dev,
            inode: self.id as _,
            size: self
                .contents
                .as_ref()
                .map(|s| s.len())
                .unwrap_or_else(|| self.children.read().len()),
            blk_size: 0,
            blocks: 0,
            atime: Timespec { sec: 0, nsec: 0 },
            mtime: Timespec { sec: 0, nsec: 0 },
            ctime: Timespec { sec: 0, nsec: 0 },
            type_: if self.contents.is_some() {
                FileType::File
            } else {
                FileType::Dir
            },
            mode: if self.contents.is_some() {
                0o444
            } else {
                0o555
            },
            nlinks: if self.contents.is_some() { 1 } else { 2 },
            uid: 0,
            gid: 0,
            rdev: 0,
        })
    }
}
