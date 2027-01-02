//! A special filesystem for yielding process information.

use core::sync::atomic::Ordering;

use crate::vfs::{DirEntry, FileSystem, FileType, FsInfo, Inode, Link, Metadata, Timestamp};
use alloc::{
    collections::BTreeMap,
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use spin::RwLock;

use crate::{
    error::{Errno, KResult},
    fs::file::{Control, FileObject, OpenContext, OpenFile},
    process::{
        credentials::Credentials,
        namespace::{MapFile, UserNamespace},
        thread::current,
        Process, KERNEL_PROCESS_LIST,
    },
    sync::{mutex::SpinLockNoInterrupt as Mutex, LazyLock},
};

use self::task::{Task, TaskFile};

use super::INODE_COUNT;

pub(crate) const PROC_ID: usize = 2;
pub(crate) const SYS_ID: usize = 3;
pub(crate) const JOURNAL_ID: usize = 7;
pub(crate) const NAMESPACE_ID: usize = 9;

// Only a successfully recovered, writable APFS root has a journal.
fn journal_info() -> Option<FsInfo> {
    #[cfg(all(feature = "mount_apfs", feature = "apfs_write"))]
    if let Some(fs) = super::WRITEBACK_FS.get() {
        return fs.journal_info();
    }
    None
}

fn mounts() -> String {
    super::boot_tree().render(false)
}

fn hostname() -> String {
    let name = current().map_or_else(
        |_| *crate::sys::NODENAME.read(),
        |t| t.parent.lock().creds.hostname(),
    );
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    let mut text = String::from_utf8_lossy(&name[..end]).into_owned();
    text.push('\n');
    text
}

fn net_dev() -> String {
    use core::fmt::Write;
    let mut text = String::from(
        "Inter-|   Receive                                                |  Transmit\n\
         \x20face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
    );
    for dev in current()
        .map(|t| t.parent.lock().creds.net_ns.clone())
        .unwrap_or_default()
        .devices()
    {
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
mod net;
mod system;
pub(crate) use system::mount_id;
mod task;

// Only the mount's presence is fixed at boot. statfs reads live counters.
pub(super) static JOURNAL_FS: LazyLock<Option<Arc<ProcFileSystem>>> =
    LazyLock::new(|| journal_info().map(|_| ProcFileSystem::empty(JOURNAL_ID)));
pub static SYS_FS: LazyLock<Arc<ProcFileSystem>> = LazyLock::new(ProcFileSystem::sysfs);
pub static PROC_FS: LazyLock<Arc<ProcFileSystem>> = LazyLock::new(ProcFileSystem::new);

pub struct ProcFileSystem {
    dev: usize,
    /// The root of a synthetic directory tree.
    mount_point: Arc<ProcInode>,
}

impl ProcFileSystem {
    fn empty(dev: usize) -> Arc<Self> {
        let fs = Arc::new(Self {
            dev,
            // Programs recognize a real procfs by this inode number.
            mount_point: ProcInode::with_id(None, Content::Directory, 1, None),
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
        fs.mount_point.child("fs", None).child("cgroup", None);
        net::populate(&fs.mount_point);
        fs
    }

    pub fn new() -> Arc<Self> {
        let fs = Self::empty(PROC_ID);
        fs.mount_point.generated_file("mounts", || {
            let ns = current()
                .ok()
                .and_then(|t| t.parent.lock().creds.mount_ns.clone());
            ns.map_or_else(mounts, |ns| ns.tree.read().render(false))
        });
        fs.mount_point.generated_file("meminfo", meminfo::render);
        fs.mount_point
            .generated_file("next", crate::drivers::next::list);
        fs.mount_point
            .generated_file("next_tracepoints", crate::drivers::next::trace::list);
        fs.mount_point.generated_file("uptime", system::uptime);
        fs.mount_point.generated_file("loadavg", system::loadavg);
        fs.mount_point.generated_file("stat", system::stat);
        fs.mount_point.generated_file("cpuinfo", system::cpuinfo);
        fs.mount_point
            .generated_file("diskstats", system::diskstats);
        let kernel = fs.mount_point.child("sys", None).child("kernel", None);
        kernel.generated_file("hostname", hostname);
        // Match the nobody/nogroup entries shipped in the initial user database.
        for name in ["overflowuid", "overflowgid"] {
            kernel.child(name, Some("65534\n".into()));
        }
        kernel.child(
            "cap_last_cap",
            Some(format!("{}\n", crate::process::capabilities::LAST_CAP)),
        );
        fs.mount_point
            .generated_file("filesystems", system::filesystems);
        fs.mount_point
            .generated_file("cgroups", crate::process::cgroup::controllers);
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
            for (&fd, file) in p.files.read().iter() {
                fds.set_fd(fd, file);
            }
        }
        dir.children.write().insert("fd".into(), Entry::Node(fds));
        let namespaces = ProcInode::with_id(
            Some(&dir),
            Content::Directory,
            INODE_COUNT.fetch_add(1, Ordering::Relaxed),
            dir.task.clone(),
        );
        for (name, kind) in [
            ("user", TaskFile::UserNs),
            ("mnt", TaskFile::MountNs),
            ("pid", TaskFile::PidNs),
            ("net", TaskFile::NetNs),
            ("ipc", TaskFile::IpcNs),
            ("uts", TaskFile::UtsNs),
            ("cgroup", TaskFile::CgroupNs),
        ] {
            let id = INODE_COUNT.fetch_add(1, Ordering::Relaxed);
            namespaces
                .children
                .write()
                .insert(name.into(), Entry::Task { id, kind });
        }
        dir.children
            .write()
            .insert("ns".into(), Entry::Node(namespaces));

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
            if let Some(dir) = node.downcast_ref::<ProcInode>() {
                if let Some(task) = &dir.task {
                    task.refresh(proc);
                }
            }
        }
    }
}

impl FileSystem for ProcFileSystem {
    fn sync(&self) -> KResult<()> {
        Ok(())
    }

    fn root_inode(&self) -> Arc<dyn Inode> {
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

type Render = Arc<dyn Fn() -> String + Send + Sync>;

#[derive(Clone)]
enum Entry {
    Node(Arc<dyn Inode>),
    Generated { id: u64, render: Render },
    SelfLink(u64),
    Descriptor { id: u64, path: String },
    Task { id: u64, kind: TaskFile },
}

enum Content {
    Directory,
    NetDevices,
    Descriptors,
    File(String),
    IdMap(MapFile, Option<Arc<UserNamespace>>, String),
    Link(String),
    /// A link to an object rather than a path.
    Namespace(String, u64),
    Exe {
        path: String,
        reader: Option<(u32, u32)>,
    },
    Cmdline {
        args: Arc<str>,
        reader: Option<u32>,
    },
    Auxv {
        bytes: Arc<[u8]>,
        reader: Option<(u32, u32)>,
    },
    Task(TaskFile, Option<String>),
    Generated(Render, Option<String>),
}

impl Content {
    fn is_dir(&self) -> bool {
        matches!(self, Self::Directory | Self::NetDevices | Self::Descriptors)
    }
}

/// Use the credentials selected by the path walk (including access(2)).
/// Self and root may also inspect mappings, descriptors, cwd and root.
pub(crate) fn check_access(inode: &dyn Inode, creds: &Credentials) -> KResult<()> {
    if creds.capable(crate::process::capabilities::SYS_PTRACE) {
        return Ok(());
    }
    if let Some(node) = super::mount::underlying(inode).downcast_ref::<ProcInode>() {
        if let Some(task) = &node.task {
            let allowed = match node.contents {
                Content::Cmdline { reader, .. } => reader == Some(creds.uid.effective),
                Content::Task(TaskFile::Io, _) => task.io_visible(creds),
                Content::Exe { reader, .. } | Content::Auxv { reader, .. } => {
                    reader == Some((creds.uid.effective, creds.gid.effective))
                }
                Content::Link(_)
                | Content::Namespace(..)
                | Content::Descriptors
                | Content::Task(TaskFile::Maps, _) => false,
                _ => true,
            };
            if !allowed && !task.is_self(&current()?.parent) {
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
    // Path lookup may already own the caller's process lock.
    fn pid_view(&self) -> Option<crate::process::namespace::PidNamespace> {
        if !self.self_ptr.ptr_eq(&self.parent_ptr) || self.fs.read().upgrade()?.dev != PROC_ID {
            return None;
        }
        let t = current().ok()?;
        t.pid_ns.isolated().then(|| t.pid_ns.clone())
    }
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

    fn generated_file(&self, name: &str, render: impl Fn() -> String + Send + Sync + 'static) {
        let id = INODE_COUNT.fetch_add(1, Ordering::SeqCst);
        let render = Arc::new(render);
        self.children
            .write()
            .insert(name.into(), Entry::Generated { id, render });
    }
}

/// The object behind /proc/PID/ns/NAME. It identifies a namespace by its
/// device and inode number, as in comparisons by stat(2).
struct NamespaceFile(u64);

impl Inode for NamespaceFile {
    fn read(&self, _: usize, _: &mut [u8], _: bool) -> KResult<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _: usize, _: &[u8], _: bool) -> KResult<usize> {
        Err(Errno::EINVAL)
    }

    fn metadata(&self) -> KResult<Metadata> {
        Ok(Metadata {
            dev: NAMESPACE_ID,
            mode: 0o444,
            ..super::eventfd::anonymous_metadata(self.0 as usize)
        })
    }

    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        Some(PROC_FS.clone())
    }
}

struct IdMap {
    file: MapFile,
    ns: Option<Arc<UserNamespace>>,
    text: String,
}

impl Control for IdMap {
    fn read(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        let data = self.text.as_bytes().get(offset..).unwrap_or_default();
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }

    fn write(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        let ns = self.ns.as_ref().ok_or(Errno::EPERM)?;
        if offset != 0 {
            return Err(Errno::EINVAL);
        }
        let task = current()?;
        let creds = task.parent.lock().creds.clone();
        let caps = task.inner.lock().caps;
        ns.write(self.file, buf, &creds, caps)
    }
}

impl Inode for ProcInode {
    fn read_link(&self) -> KResult<Link<'_>> {
        match &self.contents {
            Content::Namespace(name, id) => Ok(Link::Object {
                name: name.as_str().into(),
                node: Arc::new(NamespaceFile(*id)),
            }),
            Content::Link(text) | Content::Exe { path: text, .. } => {
                Ok(Link::Path(text.as_str().into()))
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn open(&self, ctx: &mut OpenContext) -> KResult<OpenFile> {
        let contents = match &self.contents {
            Content::Task(kind, _) => {
                let task = self.task.as_ref().ok_or(Errno::ENOENT)?;
                Content::Task(*kind, Some(task.render(*kind)?))
            }
            Content::Generated(render, _) => Content::Generated(render.clone(), Some(render())),
            Content::IdMap(file, ns, text) => {
                return Ok(OpenFile::Control {
                    ops: Arc::new(IdMap {
                        file: *file,
                        ns: ns.clone(),
                        text: text.clone(),
                    }),
                    ready: crate::vfs::PollStatus {
                        read: true,
                        ..Default::default()
                    },
                })
            }
            _ => return Ok(OpenFile::regular(true, false)),
        };
        // Even a bind mount of a generated file gets a fresh snapshot.
        ctx.node = Arc::new_cyclic(|this| Self {
            id: self.id,
            self_ptr: this.clone(),
            parent_ptr: self.parent_ptr.clone(),
            task: self.task.clone(),
            contents,
            fs: RwLock::new(self.fs.read().clone()),
            children: RwLock::new(BTreeMap::new()),
        });
        Ok(OpenFile::regular(true, false))
    }

    fn read(&self, offset: usize, buf: &mut [u8], _direct: bool) -> KResult<usize> {
        let data: &[u8] = match &self.contents {
            Content::Directory | Content::NetDevices | Content::Descriptors => {
                return Err(Errno::EISDIR)
            }
            Content::File(text)
            | Content::IdMap(_, _, text)
            | Content::Namespace(text, _)
            | Content::Link(text)
            | Content::Exe { path: text, .. } => text.as_bytes(),
            Content::Cmdline { args, .. } => args.as_bytes(),
            Content::Auxv { bytes, .. } => bytes,
            Content::Task(_, data) | Content::Generated(_, data) => {
                data.as_ref().ok_or(Errno::EISDIR)?.as_bytes()
            }
        };
        let n = buf.len().min(data.len().saturating_sub(offset));
        if n > 0 {
            buf[..n].copy_from_slice(&data[offset..offset + n]);
        }
        Ok(n)
    }

    fn list(&self) -> KResult<Vec<DirEntry>> {
        if !self.contents.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let view = self.pid_view();
        let private = matches!(self.contents, Content::NetDevices) && net::isolated();
        self.children
            .read()
            .iter()
            .filter(|(name, _)| !private || name.as_str() == "lo")
            .filter_map(|(name, child)| {
                let name = if let (Some(ns), Ok(pid)) = (&view, name.parse::<u64>()) {
                    let local = ns.local(pid);
                    if local == 0 {
                        return None;
                    }
                    format!("{local}")
                } else {
                    name.clone()
                };
                Some((name, child))
            })
            .map(|(name, child)| {
                let (inode, kind) = match child {
                    Entry::Node(node) => {
                        let meta = node.metadata()?;
                        (meta.inode, meta.type_)
                    }
                    Entry::Descriptor { id, .. } | Entry::SelfLink(id) => {
                        (*id as usize, FileType::SymLink)
                    }
                    Entry::Generated { id, .. } => (*id as usize, FileType::File),
                    Entry::Task { id, kind } => {
                        let ty = match kind {
                            TaskFile::Cwd
                            | TaskFile::Root
                            | TaskFile::Exe
                            | TaskFile::UserNs
                            | TaskFile::NetNs
                            | TaskFile::PidNs
                            | TaskFile::IpcNs
                            | TaskFile::MountNs
                            | TaskFile::UtsNs => FileType::SymLink,
                            _ => FileType::File,
                        };
                        (*id as usize, ty)
                    }
                };
                Ok(DirEntry { inode, name, kind })
            })
            .collect()
    }

    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        Some(self.fs.read().upgrade()?)
    }

    fn sync(&self) -> KResult<()> {
        Ok(())
    }

    fn find(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        if !self.contents.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        Ok(match name {
            ".." => self.parent_ptr.upgrade().ok_or(Errno::ENOENT)?,
            "." => self.self_ptr.upgrade().ok_or(Errno::ENOENT)?,
            name => {
                if matches!(self.contents, Content::NetDevices) && name != "lo" && net::isolated() {
                    return Err(Errno::ENOENT);
                }
                let key;
                let name = if let (Ok(pid), Some(ns)) = (name.parse::<u64>(), self.pid_view()) {
                    key = format!("{}", ns.global(pid).map_err(|_| Errno::ENOENT)?);
                    key.as_str()
                } else {
                    name
                };
                let entry = self
                    .children
                    .read()
                    .get(name)
                    .cloned()
                    .ok_or(Errno::ENOENT)?;
                let (id, content) = match entry {
                    Entry::Node(node) => return Ok(node),
                    Entry::Descriptor { id, path } => (id, Content::Link(path)),
                    Entry::Generated { id, render } => (id, Content::Generated(render, None)),
                    Entry::SelfLink(id) => {
                        let thread = current().map_err(|_| Errno::ENOENT)?;
                        let pid = KERNEL_PROCESS_LIST
                            .read()
                            .iter()
                            .find_map(|(&pid, p)| Arc::ptr_eq(p, &thread.parent).then_some(pid))
                            .ok_or(Errno::ENOENT)?;
                        (id, Content::Link(format!("{}", thread.pid_ns.local(pid))))
                    }
                    Entry::Task { id, kind } => {
                        let task = self.task.as_ref().ok_or(Errno::ENOENT)?;
                        (id, task.content(kind))
                    }
                };
                let parent = self.self_ptr.upgrade().ok_or(Errno::ENOENT)?;
                Self::with_id(Some(&parent), content, id, self.task.clone())
            }
        })
    }

    fn metadata(&self) -> KResult<Metadata> {
        let (type_, mode, nlinks, size) = match &self.contents {
            Content::Descriptors => (FileType::Dir, 0o500, 2, self.children.read().len()),
            Content::Directory | Content::NetDevices => {
                (FileType::Dir, 0o555, 2, self.children.read().len())
            }
            Content::Link(text) | Content::Exe { path: text, .. } => {
                (FileType::SymLink, 0o777, 1, text.len())
            }
            Content::Namespace(..) => (FileType::SymLink, 0o777, 1, 0),
            Content::File(text) => (FileType::File, 0o444, 1, text.len()),
            Content::IdMap(..) => (FileType::File, 0o644, 1, 0),
            Content::Auxv { .. } | Content::Task(TaskFile::Io, _) => (FileType::File, 0o400, 1, 0),
            Content::Cmdline { .. } | Content::Task(..) | Content::Generated(..) => {
                (FileType::File, 0o444, 1, 0)
            }
        };
        let (uid, gid) = self.task.as_ref().map_or((0, 0), |task| task.owner());
        Ok(Metadata {
            dev: self.fs.read().upgrade().ok_or(Errno::ENODEV)?.dev,
            inode: self.id as _,
            size,
            blk_size: 0,
            blocks: 0,
            atime: Timestamp { sec: 0, nsec: 0 },
            mtime: Timestamp { sec: 0, nsec: 0 },
            ctime: Timestamp { sec: 0, nsec: 0 },
            type_,
            mode,
            nlinks,
            uid,
            gid,
            rdev: 0,
        })
    }
}
