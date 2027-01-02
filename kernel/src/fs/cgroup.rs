//! The cgroup2 filesystem. Path walks hold the caller's process lock, so
//! operations of the inodes never take one. Reads and writes of an open
//! control file do.
use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::fmt::Write;

use crate::{
    error::{Errno, KResult},
    fs::{
        file::{self, OpenContext, OpenFile},
        mount::underlying,
    },
    process::{
        cgroup::{Cgroup, Owner, ROOT},
        credentials::{Credentials, WRITE},
        search_by_thread,
        thread::current,
    },
    sync::mutex::SpinLockNoInterrupt as Mutex,
    vfs::{
        Change, Create, DirEntry, FileSystem, FileType, FsInfo, Inode, Metadata, Permissions,
        PollStatus, Timestamp,
    },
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
}

/// An open control file. Access depends on the task that opened it. Otherwise
/// a user could have a privileged program write to a descriptor they supply.
struct Opened {
    group: Arc<Cgroup>,
    control: Control,
    opener: Credentials,
    /// Produced by a read at offset 0 for the reads that follow.
    text: Mutex<Option<Arc<str>>>,
}

/// The cgroupfs node below a read-only mount, if any.
pub(crate) fn node(inode: &dyn Inode) -> Option<&Node> {
    underlying(inode).downcast_ref()
}

pub(crate) fn directory(group: Arc<Cgroup>) -> Arc<dyn Inode> {
    Arc::new(Node { group, file: None })
}

fn owner(group: &Cgroup, file: Option<&ControlFile>) -> Owner {
    match file {
        Some(file) => group.owner(file.name, file.mode),
        None => group.owner("", 0o755),
    }
}

fn metadata(group: &Cgroup, file: Option<&'static ControlFile>) -> Metadata {
    let time = Timestamp::default();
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
    /// The cgroup of a directory.
    pub fn group(&self) -> Option<&Arc<Cgroup>> {
        self.file.is_none().then_some(&self.group)
    }
}

impl Opened {
    fn render(&self) -> KResult<String> {
        let group = &self.group;
        if group.dead() {
            return Err(Errno::ENODEV);
        }
        let pids = |enabled| if enabled { "pids\n" } else { "\n" };
        let number = |n: u64| format!("{n}\n");
        Ok(match self.control {
            Control::Type => "domain\n".into(),
            Control::Procs | Control::Threads => {
                let mut out = String::new();
                for pid in group.members() {
                    let threads = match self.control {
                        Control::Procs => alloc::vec![pid],
                        _ => crate::process::search_by_id(pid)
                            .map(|p| p.lock().threads.clone())
                            .unwrap_or_default(),
                    };
                    for id in threads {
                        let _ = writeln!(out, "{}", self.opener.pid_ns.local(id));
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

    fn attach(&self, text: &str) -> KResult<()> {
        let opener = &self.opener;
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

impl file::Control for Opened {
    fn read(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        let cached = self.text.lock().clone().filter(|_| offset != 0);
        let text = match cached {
            Some(text) => text,
            None => {
                let text: Arc<str> = self.render()?.into();
                *self.text.lock() = Some(text.clone());
                text
            }
        };
        let rest = text.as_bytes().get(offset..).unwrap_or_default();
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }

    /// One write is one command, whatever the file offset.
    fn write(&self, _: usize, data: &[u8]) -> KResult<usize> {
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
        match self.control {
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
}

impl Inode for Node {
    fn open(&self, ctx: &mut OpenContext) -> KResult<OpenFile> {
        let Some(file) = self.file else {
            return Ok(OpenFile::regular(true, false));
        };
        Ok(OpenFile::Control {
            ops: Arc::new(Opened {
                group: self.group.clone(),
                control: file.control,
                opener: ctx.creds.clone(),
                text: Mutex::new(None),
            }),
            ready: PollStatus {
                read: true,
                write: true,
                error: false,
            },
        })
    }

    fn read(&self, _: usize, _: &mut [u8], _: bool) -> KResult<usize> {
        Err(Errno::EISDIR)
    }

    fn resize(&self, _: usize) -> KResult<()> {
        Ok(())
    }

    fn metadata(&self) -> KResult<Metadata> {
        Ok(metadata(&self.group, self.file))
    }

    fn update(&self, change: Change<'_>) -> KResult<()> {
        let (name, mode, kind) = match self.file {
            Some(file) => (file.name, file.mode, FileType::File),
            None => ("", 0o755, FileType::Dir),
        };
        self.group.change_owner(name, mode, |old| {
            let Owner { uid, gid, mode } = old;
            let patch = change.resolve(Permissions {
                uid,
                gid,
                mode,
                kind,
            })?;
            Ok(Owner {
                uid: patch.uid.unwrap_or(uid),
                gid: patch.gid.unwrap_or(gid),
                mode: patch.mode.unwrap_or(mode) & 0o7777,
            })
        })
    }

    fn create(&self, name: &str, attrs: Create<'_>) -> KResult<Arc<dyn Inode>> {
        let group = self.group().ok_or(Errno::ENOTDIR)?;
        if FILES.iter().any(|f| f.name == name) {
            return Err(Errno::EEXIST);
        }
        if attrs.kind != FileType::Dir {
            return Err(Errno::EPERM);
        }
        let Create { uid, gid, mode, .. } = attrs;
        group.create(name, Owner { uid, gid, mode }).map(directory)
    }

    fn unlink(&self, name: &str) -> KResult<()> {
        let group = self.group().ok_or(Errno::ENOTDIR)?;
        // The control files only disappear with their directory.
        if FILES.iter().any(|f| f.name == name) {
            return Err(Errno::EPERM);
        }
        group.remove(name)
    }

    fn find(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        let group = self.group().ok_or(Errno::ENOTDIR)?;
        if matches!(name, "" | ".") {
            return Ok(directory(group.clone()));
        }
        if name == ".." {
            return Ok(directory(group.parent().unwrap_or(group).clone()));
        }
        if group.dead() {
            return Err(Errno::ENOENT);
        }
        if let Some(file) = FILES.iter().find(|f| f.name == name) {
            return if file.control.available(group) {
                Ok(Arc::new(Self {
                    group: group.clone(),
                    file: Some(file),
                }))
            } else {
                Err(Errno::ENOENT)
            };
        }
        group.child(name).map(directory).ok_or(Errno::ENOENT)
    }

    fn list(&self) -> KResult<Vec<DirEntry>> {
        let group = self.group().ok_or(Errno::ENOTDIR)?;
        let entry = |group: &Cgroup, file, name: &str| {
            let meta = metadata(group, file);
            DirEntry {
                inode: meta.inode,
                kind: meta.type_,
                name: name.into(),
            }
        };
        let parent = group.parent().unwrap_or(group);
        let mut entries = alloc::vec![entry(group, None, "."), entry(parent, None, "..")];
        if !group.dead() {
            let files = FILES.iter().filter(|f| f.control.available(group));
            entries.extend(files.map(|f| entry(group, Some(f), f.name)));
            let children = group.children().into_iter();
            entries.extend(children.map(|(name, child)| entry(&child, None, &name)));
        }
        Ok(entries)
    }

    fn sync(&self) -> KResult<()> {
        Ok(())
    }

    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(CgroupFs))
    }
}

pub(super) struct CgroupFs;

impl FileSystem for CgroupFs {
    fn sync(&self) -> KResult<()> {
        Ok(())
    }

    fn root_inode(&self) -> Arc<dyn Inode> {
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
