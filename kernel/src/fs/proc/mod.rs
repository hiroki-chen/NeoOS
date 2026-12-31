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

use crate::{
    error::{Errno, KResult},
    fs::file::FileObject,
    process::{thread::current, Process, KERNEL_PROCESS_LIST},
    sync::mutex::SpinLockNoInterrupt as Mutex,
};

use self::task::{Task, TaskFile};

use super::INODE_COUNT;

pub(crate) const PROC_ID: usize = 2;
pub(crate) const SYS_ID: usize = 3;
pub(crate) const JOURNAL_ID: usize = 7;

// Only a successfully recovered, writable APFS root has a journal.
fn journal_info() -> Option<FsInfo> {
    #[cfg(all(feature = "mount_apfs", feature = "apfs_write"))]
    if let Some(fs) = super::WRITEBACK_FS.get() {
        return fs.journal_info();
    }
    None
}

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

mod meminfo;
mod system;
pub(crate) use system::mount_id;
mod task;

lazy_static! {
    // Only the mount's presence is fixed at boot. statfs reads live counters.
    pub(super) static ref JOURNAL_FS: Option<Arc<ProcFileSystem>> =
        journal_info().map(|_| ProcFileSystem::empty(JOURNAL_ID));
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
        if JOURNAL_FS.is_some() {
            neoos.child("apfs-journal", None);
        }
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
        fs.mount_point.generated_file("uptime", system::uptime);
        fs.mount_point.generated_file("loadavg", system::loadavg);
        fs.mount_point.generated_file("stat", system::stat);
        fs.mount_point.generated_file("cpuinfo", system::cpuinfo);
        fs.mount_point
            .generated_file("filesystems", system::filesystems);
        fs.mount_point
            .child("net", None)
            .generated_file("dev", net_dev);
        // Resolve the symlink in the calling process on every lookup.
        fs.mount_point.children.write().insert(
            "self".into(),
            Entry::SelfLink(INODE_COUNT.fetch_add(1, Ordering::Relaxed)),
        );
        fs
    }

    pub fn remove_pid(&self, pid: u64) {
        self.mount_point.children.write().remove(&format!("{pid}"));
    }

    pub fn add_new(&self, pid: u64, process: Weak<Mutex<Process>>) {
        let dir = ProcInode::with_id(
            Some(&self.mount_point),
            Content::Directory,
            INODE_COUNT.fetch_add(1, Ordering::Relaxed),
            Some(Arc::new(Task::new(process.clone()))),
        );
        let fds = ProcInode::with_id(
            Some(&dir),
            Content::Descriptors,
            INODE_COUNT.fetch_add(1, Ordering::Relaxed),
            dir.task.clone(),
        );
        if let Some(p) = process.upgrade() {
            let mut p = p.lock();
            p.fd_dir = Arc::downgrade(&fds);
            for (&fd, file) in &p.opened_files {
                fds.set_fd(fd, file);
            }
        }
        dir.children.write().insert("fd".into(), Entry::Node(fds));
        dir.generated_file("mounts", mounts);
        dir.generated_file("mountinfo", system::mountinfo);
        for &(name, kind) in TaskFile::FILES {
            let id = INODE_COUNT.fetch_add(1, Ordering::Relaxed);
            dir.children
                .write()
                .insert(name.into(), Entry::Task { id, kind });
        }
        self.mount_point
            .children
            .write()
            .insert(format!("{pid}"), Entry::Node(dir));
        system::registered(pid);
    }

    // Lookup and stat already hold the caller lock. Keep ownership and link
    // targets separately so these paths never need to lock a second process.
    pub fn refresh(&self, proc: &Process) {
        let children = self.mount_point.children.read();
        if let Some(Entry::Node(node)) = children.get(&format!("{}", proc.process_id)) {
            if let Some(dir) = node.as_any_ref().downcast_ref::<ProcInode>() {
                if let Some(task) = &dir.task {
                    task.refresh(proc);
                }
            }
        }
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
        if self.dev == JOURNAL_ID {
            if let Some(info) = journal_info() {
                return info;
            }
        }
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
    SelfLink(u64),
    Descriptor { id: u64, path: String },
    Task { id: u64, kind: TaskFile },
}

enum Content {
    Directory,
    Descriptors,
    File(String),
    Link(String),
    Task(TaskFile, spin::Once<String>),
    Generated(fn() -> String, spin::Once<String>),
}

impl Content {
    fn is_dir(&self) -> bool {
        matches!(self, Self::Directory | Self::Descriptors)
    }
}

/// The caller may inspect its own private data. Other processes' mappings,
/// command arguments and links are only available to root.
pub(crate) fn check_access(inode: &dyn INode, root: bool) -> KResult<()> {
    if root {
        return Ok(());
    }
    if let Some(node) = inode.as_any_ref().downcast_ref::<ProcInode>() {
        if let Some(task) = &node.task {
            let private = matches!(
                node.contents,
                Content::Link(_)
                    | Content::Descriptors
                    | Content::Task(TaskFile::Maps | TaskFile::Cmdline, _)
            );
            if private && !task.is_self(&current()?.parent) {
                return Err(Errno::EACCES);
            }
        }
    }
    Ok(())
}

pub struct ProcInode {
    id: u64,
    parent_ptr: Weak<Self>,
    self_ptr: Weak<Self>,
    contents: Content,
    task: Option<Arc<Task>>,
    fs: RwLock<Weak<ProcFileSystem>>,
    children: RwLock<BTreeMap<String, Entry>>,
}

impl ProcInode {
    fn new(parent: Option<&Arc<Self>>, contents: Option<String>) -> Arc<Self> {
        let content = contents.map_or(Content::Directory, Content::File);
        Self::with_id(
            parent,
            content,
            INODE_COUNT.fetch_add(1, Ordering::Relaxed),
            None,
        )
    }

    fn with_id(
        parent: Option<&Arc<Self>>,
        contents: Content,
        id: u64,
        task: Option<Arc<Task>>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|this| Self {
            id,
            parent_ptr: parent.map(Arc::downgrade).unwrap_or_else(|| this.clone()),
            self_ptr: this.clone(),
            contents,
            task,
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

    // Directory lookup already holds the caller's process lock. Maintain
    // links as descriptors change, without keeping open files alive.
    pub(crate) fn set_fd(self: &Arc<Self>, fd: u64, file: &FileObject) {
        let id = INODE_COUNT.fetch_add(1, Ordering::Relaxed);
        let path = match file {
            FileObject::File(f) => String::from(f.path.as_ref()),
            FileObject::Socket(socket) => {
                let ino = socket
                    .as_any_ref()
                    .downcast_ref::<crate::net::unix::UnixSocket>()
                    .map_or(id as usize, |s| s.inode());
                format!("socket:[{ino}]")
            }
            FileObject::Epoll(_) => "anon_inode:[eventpoll]".into(),
        };
        // Most links are never looked up. Build a ProcInode only on find().
        self.children
            .write()
            .insert(format!("{fd}"), Entry::Descriptor { id, path });
    }

    pub(crate) fn remove_fd(&self, fd: u64) {
        self.children.write().remove(&format!("{fd}"));
    }

    pub(crate) fn clear_fds(&self) {
        self.children.write().clear();
    }

    /// Capture once for the open file description. Concurrent exits and PID
    /// reuse cannot retarget an open file or tear a series of short reads.
    pub(crate) fn snapshot(&self) -> Result<()> {
        if let Content::Task(kind, data) = &self.contents {
            let task = self.task.as_ref().ok_or(FsError::EntryNotFound)?;
            let text = task.render(*kind)?;
            data.call_once(|| text);
        } else if let Content::Generated(render, data) = &self.contents {
            data.call_once(*render);
        }
        Ok(())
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
        let data = match &self.contents {
            Content::Directory | Content::Descriptors => return Err(FsError::IsDir),
            Content::File(text) | Content::Link(text) => text,
            Content::Task(_, data) | Content::Generated(_, data) => {
                data.get().ok_or(FsError::NotFile)?
            }
        }
        .as_bytes();
        let n = buf.len().min(data.len().saturating_sub(offset));
        if n > 0 {
            buf[..n].copy_from_slice(&data[offset..offset + n]);
        }
        Ok(n)
    }

    fn list(&self) -> Result<Vec<(usize, String)>> {
        if !self.contents.is_dir() {
            return Err(FsError::NotDir);
        }
        self.children
            .read()
            .iter()
            .map(|(name, child)| {
                let ino = match child {
                    Entry::Node(node) => node.metadata()?.inode,
                    Entry::Descriptor { id, .. }
                    | Entry::Generated { id, .. }
                    | Entry::Task { id, .. }
                    | Entry::SelfLink(id) => *id as usize,
                };
                Ok((ino, name.clone()))
            })
            .collect()
    }

    fn write_at(&self, offset: usize, buf: &[u8]) -> Result<usize> {
        Err(FsError::NotSupported)
    }

    fn poll(&self) -> Result<PollStatus> {
        Ok(PollStatus {
            read: true,
            write: false,
            error: false,
        })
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
                let (id, content) = match entry {
                    Entry::Node(node) => return Ok(node),
                    Entry::Descriptor { id, path } => (id, Content::Link(path)),
                    Entry::Generated { id, render } => {
                        (id, Content::Generated(render, spin::Once::new()))
                    }
                    Entry::SelfLink(id) => {
                        let thread = current().map_err(|_| FsError::EntryNotFound)?;
                        let pid = KERNEL_PROCESS_LIST
                            .read()
                            .iter()
                            .find_map(|(&pid, p)| Arc::ptr_eq(p, &thread.parent).then_some(pid))
                            .ok_or(FsError::EntryNotFound)?;
                        (id, Content::Link(format!("{pid}")))
                    }
                    Entry::Task { id, kind } => {
                        let task = self.task.as_ref().ok_or(FsError::EntryNotFound)?;
                        let content = match task.link(kind) {
                            Some(path) => Content::Link(path),
                            None => Content::Task(kind, spin::Once::new()),
                        };
                        (id, content)
                    }
                };
                let parent = self.self_ptr.upgrade().ok_or(FsError::EntryNotFound)?;
                Self::with_id(Some(&parent), content, id, self.task.clone())
            }
        })
    }

    fn metadata(&self) -> Result<Metadata> {
        let (type_, mode, nlinks, size) = match &self.contents {
            Content::Descriptors => (FileType::Dir, 0o500, 2, self.children.read().len()),
            Content::Directory => (FileType::Dir, 0o555, 2, self.children.read().len()),
            Content::Link(text) => (FileType::SymLink, 0o777, 1, text.len()),
            Content::File(text) => (FileType::File, 0o444, 1, text.len()),
            Content::Task(..) | Content::Generated(..) => (FileType::File, 0o444, 1, 0),
        };
        let (uid, gid) = self.task.as_ref().map_or((0, 0), |task| task.owner());
        Ok(Metadata {
            dev: self.fs.read().upgrade().ok_or(FsError::NoDevice)?.dev,
            inode: self.id as _,
            size,
            blk_size: 0,
            blocks: 0,
            atime: Timespec { sec: 0, nsec: 0 },
            mtime: Timespec { sec: 0, nsec: 0 },
            ctime: Timespec { sec: 0, nsec: 0 },
            type_,
            mode,
            nlinks,
            uid,
            gid,
            rdev: 0,
        })
    }
}
