//! The cgroup2 filesystem. Path walks hold the caller's process lock, so
//! directory operations never take one. A control file produces its text
//! on a read at offset 0 and keeps it for the rest of this open file.
use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{any::Any, fmt::Write};
use rcore_fs::vfs::{
    FileSystem, FileType, FsError, FsInfo, INode, Metadata, PollStatus, Result, Timespec,
};

use crate::{
    error::{Errno, KResult},
    fs::mount::underlying,
    process::{
        cgroup::{Cgroup, Owner, ROOT},
        credentials::{Credentials, WRITE},
        search_by_thread,
        thread::current,
    },
    sync::{mutex::SpinLockNoInterrupt as Mutex, OnceLock},
};

pub(crate) const DEVICE_ID: usize = 8;
pub(crate) const MAGIC: u32 = 0x6367_7270;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Control {
    Type,
    Procs,
    Threads,
    Controllers,
    SubtreeControl,
    Events,
    Freeze,
    Kill,
    Stat,
    CpuStat,
    PidsMax,
    PidsCurrent,
    PidsPeak,
    PidsEvents,
}

struct ControlFile {
    name: &'static str,
    mode: u16,
    control: Control,
}

const fn file(name: &'static str, mode: u16, control: Control) -> ControlFile {
    ControlFile {
        name,
        mode,
        control,
    }
}

const FILES: [ControlFile; 14] = [
    file("cgroup.type", 0o644, Control::Type),
    file("cgroup.procs", 0o644, Control::Procs),
    file("cgroup.threads", 0o644, Control::Threads),
    file("cgroup.controllers", 0o444, Control::Controllers),
    file("cgroup.subtree_control", 0o644, Control::SubtreeControl),
    file("cgroup.events", 0o444, Control::Events),
    file("cgroup.freeze", 0o644, Control::Freeze),
    file("cgroup.kill", 0o200, Control::Kill),
    file("cgroup.stat", 0o444, Control::Stat),
    file("cpu.stat", 0o444, Control::CpuStat),
    file("pids.max", 0o644, Control::PidsMax),
    file("pids.current", 0o444, Control::PidsCurrent),
    file("pids.peak", 0o444, Control::PidsPeak),
    file("pids.events", 0o444, Control::PidsEvents),
];

const PROCS: &ControlFile = &FILES[1];

impl Control {
    fn available(self, group: &Cgroup) -> bool {
        match self {
            Self::Type | Self::Events | Self::Freeze | Self::Kill => !group.is_root(),
            Self::PidsMax | Self::PidsCurrent | Self::PidsPeak | Self::PidsEvents => {
                !group.is_root() && group.has_pids()
            }
            _ => true,
        }
    }
}

pub(crate) struct Node {
    group: Arc<Cgroup>,
    /// None for the directory of the group.
    file: Option<&'static ControlFile>,
    opener: OnceLock<Credentials>,
    text: Mutex<Option<Arc<str>>>,
}

/// The cgroupfs node below a read-only mount, if any.
pub(crate) fn node(inode: &dyn INode) -> Option<&Node> {
    underlying(inode).as_any_ref().downcast_ref()
}

pub(crate) fn directory(group: Arc<Cgroup>) -> Arc<dyn INode> {
    Arc::new(Node::new(group, None))
}

fn owner(group: &Cgroup, file: Option<&ControlFile>) -> Owner {
    match file {
        Some(file) => group.owner(file.name, file.mode),
        None => group.owner("", 0o755),
    }
}

fn metadata(group: &Cgroup, file: Option<&'static ControlFile>) -> Metadata {
    let time = Timespec { sec: 0, nsec: 0 };
    let Owner { uid, gid, mode } = owner(group, file);
    let index = file.map_or(0, |file| {
        let position = FILES.iter().position(|f| f.control == file.control);
        position.unwrap_or(0) + 1
    });
    Metadata {
        dev: DEVICE_ID,
        inode: group.id as usize * (FILES.len() + 1) + index,
        size: 0,
        blk_size: crate::arch::PAGE_SIZE,
        blocks: 0,
        atime: time,
        mtime: time,
        ctime: time,
        type_: if file.is_some() {
            FileType::File
        } else {
            FileType::Dir
        },
        mode,
        nlinks: if file.is_some() {
            1
        } else {
            2 + group.children().len()
        },
        uid,
        gid,
        rdev: 0,
    }
}

impl Node {
    fn new(group: Arc<Cgroup>, file: Option<&'static ControlFile>) -> Self {
        Self {
            group,
            file,
            opener: OnceLock::new(),
            text: Mutex::new(None),
        }
    }

    /// The cgroup of a directory.
    pub fn group(&self) -> Option<&Arc<Cgroup>> {
        self.file.is_none().then_some(&self.group)
    }

    /// Access depends on the task that opened the file. Otherwise a user
    /// could have a privileged program write to a descriptor they supply.
    pub fn open(&self, creds: &Credentials) {
        if self.file.is_some() {
            self.opener.get_or_init(|| creds.for_opener());
        }
    }

    pub fn mkdir(&self, name: &str, kind: FileType, owner: Owner) -> KResult<Arc<dyn INode>> {
        let group = self.group().ok_or(Errno::ENOTDIR)?;
        if kind != FileType::Dir {
            return Err(Errno::EPERM);
        }
        if FILES.iter().any(|f| f.name == name) {
            return Err(Errno::EEXIST);
        }
        group.create(name, owner).map(directory)
    }

    /// Produce the text for a read at this offset. Takes process locks, so
    /// the caller must not hold the lock of the open file.
    pub fn refresh(&self, offset: usize) -> KResult<()> {
        let Some(file) = self.file else { return Ok(()) };
        if offset == 0 || self.text.lock().is_none() {
            let text = self.render(file.control)?;
            *self.text.lock() = Some(text.into());
        }
        Ok(())
    }

    fn render(&self, control: Control) -> KResult<String> {
        let group = &self.group;
        if group.dead() {
            return Err(Errno::ENODEV);
        }
        let pids = |enabled| if enabled { "pids\n" } else { "\n" };
        let number = |n: u64| format!("{n}\n");
        Ok(match control {
            Control::Type => "domain\n".into(),
            Control::Procs | Control::Threads => {
                let mut out = String::new();
                let ns = self.opener.get().map(|creds| &creds.pid_ns);
                for pid in group.members() {
                    let threads = match control {
                        Control::Procs => alloc::vec![pid],
                        _ => crate::process::search_by_id(pid)
                            .map(|p| p.lock().threads.clone())
                            .unwrap_or_default(),
                    };
                    for id in threads {
                        let _ = writeln!(out, "{}", ns.map_or(id, |ns| ns.local(id)));
                    }
                }
                out
            }
            Control::Controllers => pids(group.has_pids()).into(),
            Control::SubtreeControl => pids(group.subtree_pids()).into(),
            Control::Events => group.events(),
            Control::Freeze => number(group.freeze_requested().into()),
            Control::Kill => return Err(Errno::EINVAL),
            Control::Stat => group.stat(),
            Control::CpuStat => group.cpu_stat(),
            Control::PidsMax => group.pids_limit().map_or("max\n".to_string(), number),
            Control::PidsCurrent => number(group.pids_current()),
            Control::PidsPeak => number(group.pids_peak()),
            Control::PidsEvents => format!("max {}\n", group.pids_refused()),
        })
    }

    /// One write is one command, whatever the file offset.
    pub fn write(&self, data: &[u8]) -> KResult<usize> {
        let file = self.file.ok_or(Errno::EISDIR)?;
        if data.len() > crate::arch::PAGE_SIZE {
            return Err(Errno::E2BIG);
        }
        let text = core::str::from_utf8(data)
            .map_err(|_| Errno::EINVAL)?
            .trim_ascii();
        let group = &self.group;
        if group.dead() {
            return Err(Errno::ENODEV);
        }
        match file.control {
            Control::Procs => self.attach(text)?,
            Control::SubtreeControl => group.control_subtree(text)?,
            Control::Freeze => match text {
                "0" => group.freeze(false),
                "1" => group.freeze(true),
                _ => return Err(Errno::EINVAL),
            },
            Control::Kill if text == "1" => group.kill(),
            Control::PidsMax => group.limit_pids(text)?,
            // A process always moves as a whole.
            Control::Threads | Control::Type => return Err(Errno::EOPNOTSUPP),
            _ => return Err(Errno::EINVAL),
        }
        Ok(data.len())
    }

    fn attach(&self, text: &str) -> KResult<()> {
        let opener = self.opener.get().ok_or(Errno::EBADF)?;
        let process = match text.parse::<u32>().map_err(|_| Errno::EINVAL)? {
            0 => current()?.parent.clone(),
            pid => search_by_thread(opener.pid_ns.global(pid.into())?)?,
        };
        let root = opener.cgroup_root();
        self.group.attach(&process, |old, common| {
            if !root.contains(old) || !root.contains(&self.group) {
                return Err(Errno::ENOENT);
            }
            // Moving needs control over everything below the common ancestor.
            opener.check(&metadata(common, Some(PROCS)), WRITE)
        })
    }
}

impl INode for Node {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> Result<usize> {
        if self.file.is_none() {
            return Err(FsError::IsDir);
        }
        let text = self.text.lock().clone().unwrap_or_default();
        let rest = text.as_bytes().get(offset..).unwrap_or_default();
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }

    fn write_at(&self, _: usize, _: &[u8]) -> Result<usize> {
        Err(FsError::NotSupported)
    }

    fn resize(&self, _: usize) -> Result<()> {
        Ok(())
    }

    fn poll(&self) -> Result<PollStatus> {
        Ok(PollStatus {
            read: true,
            write: true,
            error: false,
        })
    }

    fn metadata(&self) -> Result<Metadata> {
        Ok(metadata(&self.group, self.file))
    }

    fn set_metadata(&self, meta: &Metadata) -> Result<()> {
        let new = Owner {
            uid: meta.uid,
            gid: meta.gid,
            mode: meta.mode & 0o7777,
        };
        if new != owner(&self.group, self.file) {
            self.group.set_owner(self.file.map_or("", |f| f.name), new);
        }
        Ok(())
    }

    fn unlink(&self, name: &str) -> Result<()> {
        let group = self.group().ok_or(FsError::NotDir)?;
        group.remove(name).map_err(|e| match e {
            Errno::ENOENT => FsError::EntryNotFound,
            _ => FsError::Busy,
        })
    }

    fn find(&self, name: &str) -> Result<Arc<dyn INode>> {
        let group = self.group().ok_or(FsError::NotDir)?;
        if matches!(name, "" | ".") {
            return Ok(directory(group.clone()));
        }
        if name == ".." {
            return Ok(directory(group.parent().unwrap_or(group).clone()));
        }
        if group.dead() {
            return Err(FsError::EntryNotFound);
        }
        if let Some(file) = FILES.iter().find(|f| f.name == name) {
            return if file.control.available(group) {
                Ok(Arc::new(Self::new(group.clone(), Some(file))))
            } else {
                Err(FsError::EntryNotFound)
            };
        }
        group
            .child(name)
            .map(directory)
            .ok_or(FsError::EntryNotFound)
    }

    fn list(&self) -> Result<Vec<(usize, String)>> {
        let group = self.group().ok_or(FsError::NotDir)?;
        let id = |group: &Cgroup, file| metadata(group, file).inode;
        let parent = group.parent().unwrap_or(group);
        let mut entries = alloc::vec![
            (id(group, None), ".".to_string()),
            (id(parent, None), "..".to_string()),
        ];
        if !group.dead() {
            let files = FILES.iter().filter(|f| f.control.available(group));
            entries.extend(files.map(|f| (id(group, Some(f)), f.name.to_string())));
            let children = group.children().into_iter();
            entries.extend(children.map(|(name, child)| (id(&child, None), name)));
        }
        Ok(entries)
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
        Arc::new(CgroupFs)
    }
}

pub(super) struct CgroupFs;

impl FileSystem for CgroupFs {
    fn sync(&self) -> Result<()> {
        Ok(())
    }

    fn root_inode(&self) -> Arc<dyn INode> {
        directory(ROOT.clone())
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
