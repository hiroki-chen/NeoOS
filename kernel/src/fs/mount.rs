//! Mount trees are private copies of the boot namespace. Entries are ordered
//! bottom to top. A later mount covers earlier mounts below its attachment,
//! which reappear when that layer is detached.
use crate::error::{fserror_to_kerror, Errno, KResult};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{any::Any, fmt::Write};
use rcore_fs::vfs::{FileSystem, FsError, INode, Metadata, PollStatus, Result};
use spin::RwLock;

pub const RDONLY: u64 = 1;
pub const NOSUID: u64 = 2;
pub const NODEV: u64 = 4;
pub const NOEXEC: u64 = 8;
const MAX_MOUNTS: usize = 256;

pub struct MountNamespace {
    pub id: u64,
    pub owner: u64,
    pub tree: RwLock<Tree>,
}

#[derive(Clone)]
struct Mount {
    id: u64,
    path: String,
    root: String,
    node: Arc<dyn INode>,
    source: String,
    _instance: Option<Arc<dyn FileSystem>>,
    fs: String,
    dev: usize,
    flags: u64,
    // Mounts inherited from a more privileged namespace must stay together.
    locked: bool,
}

#[derive(Clone)]
pub struct Tree {
    entries: Vec<Mount>,
    next_id: u64,
}

fn under(path: &str, base: &str) -> bool {
    base == "/" || path == base || path.strip_prefix(base).is_some_and(|s| s.starts_with('/'))
}

fn relocate(path: &str, from: &str, to: &str) -> String {
    if path == from {
        return to.into();
    }
    let suffix = &path[from.trim_end_matches('/').len()..];
    if suffix.is_empty() {
        to.into()
    } else {
        format!("{}{suffix}", to.trim_end_matches('/'))
    }
}

fn escape(path: &str) -> String {
    path.replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\n', "\\012")
        .replace('\t', "\\011")
}

impl MountNamespace {
    pub fn new(id: u64, owner: u64, from: Option<&Self>) -> KResult<Self> {
        let tree = if let Some(parent) = from {
            let mut tree = parent.tree.read().clone();
            if owner != parent.owner {
                for m in &mut tree.entries {
                    m.locked = true;
                }
            }
            tree
        } else {
            let root = super::ROOT_INODE.clone();
            let mut tree = Tree {
                entries: Vec::new(),
                next_id: 1,
            };
            for line in super::MOUNTS.get().ok_or(Errno::EIO)?.lines() {
                let mut fields = line.split_ascii_whitespace();
                let (Some(source), Some(path), Some(fs), Some(mode)) =
                    (fields.next(), fields.next(), fields.next(), fields.next())
                else {
                    return Err(Errno::EIO);
                };
                let node = if path == "/" {
                    root.clone()
                } else {
                    root.lookup(path).map_err(fserror_to_kerror)?
                };
                // procfs has writable, credential-checked ID mapping files.
                let flags = if mode == "ro" && fs != "proc" {
                    RDONLY
                } else {
                    0
                };
                let dev = node.metadata().map_err(fserror_to_kerror)?.dev;
                tree.add(Mount {
                    id: 0,
                    path: path.into(),
                    root: "/".into(),
                    node,
                    _instance: None,
                    source: source.into(),
                    fs: fs.into(),
                    dev,
                    flags,
                    locked: true,
                });
            }
            tree
        };
        Ok(Self {
            id,
            owner,
            tree: RwLock::new(tree),
        })
    }
}

impl Tree {
    fn add(&mut self, mut m: Mount) {
        m.id = self.next_id;
        self.next_id += 1;
        self.entries.push(m);
    }
    fn index(&self, path: &str) -> usize {
        self.entries
            .iter()
            .rposition(|m| under(path, &m.path))
            .unwrap_or(0)
    }
    pub fn point(&self, path: &str) -> Option<Arc<dyn INode>> {
        let m = &self.entries[self.index(path)];
        (m.path == path).then(|| m.node.clone())
    }
    pub fn mount_id(&self, path: &str) -> u64 {
        self.entries[self.index(path)].id
    }
    // A mount root opened before pivot_root can remain visible at a new
    // location. Only return a candidate from the current, uncovered tree.
    pub fn visible_root(&self, dir: &Metadata) -> Option<String> {
        self.entries.iter().enumerate().find_map(|(i, m)| {
            if m.dev != dir.dev || m.root != "/" || self.index(&m.path) != i {
                return None;
            }
            let meta = m.node.metadata().ok()?;
            (meta.inode == dir.inode && meta.dev == dir.dev).then(|| m.path.clone())
        })
    }
    // Mounts are attached by canonical name. Do not allow rename/unlink
    // to detach or move a mount by modifying its backing directory.
    pub fn check_change(&self, parent: &str, name: &str) -> KResult<()> {
        let path = format!("{}/{name}", parent.trim_end_matches('/'));
        if self.entries.iter().any(|m| under(&m.path, &path)) {
            return Err(Errno::EBUSY);
        }
        Ok(())
    }
    pub fn flags(&self, path: &str) -> u64 {
        self.entries[self.index(path)].flags
    }
    pub fn finish(&self, path: &str, node: Arc<dyn INode>) -> Arc<dyn INode> {
        if self.flags(path) & RDONLY != 0 {
            Arc::new(ReadOnly(node))
        } else {
            node
        }
    }
    pub fn attach(
        &mut self,
        path: String,
        node: Arc<dyn INode>,
        fs: &str,
        flags: u64,
        instance: Option<Arc<dyn FileSystem>>,
    ) -> KResult<()> {
        if self.entries.len() >= MAX_MOUNTS {
            return Err(Errno::ENOSPC);
        }
        let dev = node.metadata().map_err(fserror_to_kerror)?.dev;
        self.add(Mount {
            id: 0,
            path,
            node,
            root: "/".into(),
            _instance: instance,
            source: fs.into(),
            fs: fs.into(),
            dev,
            flags,
            locked: false,
        });
        Ok(())
    }
    pub fn bind(
        &mut self,
        path: String,
        src: &str,
        node: Arc<dyn INode>,
        recursive: bool,
    ) -> KResult<()> {
        let i = self.index(src);
        let base = &self.entries[i];
        let mut copies = Vec::new();
        let root = relocate(src, &base.path, &base.root);
        let node = node
            .downcast_ref::<ReadOnly>()
            .map_or_else(|| node.clone(), |r| r.0.clone());
        copies.push(Mount {
            node,
            path: path.clone(),
            root,
            locked: false,
            ..base.clone()
        });
        for (j, m) in self.entries.iter().enumerate().skip(i + 1) {
            if !under(&m.path, src) || self.index(&m.path) != j {
                continue;
            }
            if !recursive {
                if m.locked {
                    return Err(Errno::EINVAL);
                }
                continue;
            }
            copies.push(Mount {
                path: relocate(&m.path, src, &path),
                ..m.clone()
            });
        }
        if self.entries.len() + copies.len() > MAX_MOUNTS {
            return Err(Errno::ENOSPC);
        }
        for m in copies {
            self.add(m);
        }
        Ok(())
    }
    pub fn remount(&mut self, path: &str, flags: u64) -> KResult<()> {
        let i = self.index(path);
        let m = &mut self.entries[i];
        if m.path != path {
            return Err(Errno::EINVAL);
        }
        // Do not let a descendant user namespace undo restrictions on an
        // inherited tree or on a new bind of a restricted mount.
        if flags & NOEXEC != 0 && !matches!(m.fs.as_str(), "devpts" | "proc" | "cgroup2") {
            return Err(Errno::EOPNOTSUPP);
        }
        if m.flags & !flags != 0 {
            return Err(Errno::EPERM);
        }
        m.flags = flags;
        Ok(())
    }
    pub fn detach(&mut self, path: &str, lazy: bool) -> KResult<()> {
        let i = self.index(path);
        let m = &self.entries[i];
        if m.path != path {
            return Err(Errno::EINVAL);
        }
        if i == 0 || m.locked {
            return Err(Errno::EBUSY);
        }
        if !lazy && self.entries[i + 1..].iter().any(|m| under(&m.path, path)) {
            return Err(Errno::EBUSY);
        }
        let mut tail = self.entries.split_off(i);
        tail.retain(|m| !under(&m.path, path));
        self.entries.extend(tail);
        Ok(())
    }
    pub fn pivot(&mut self, new: &str, old: &str, cwd: &mut String) -> KResult<()> {
        let i = self.index(new);
        if new == "/" || !under(old, new) || self.entries[i].path != new || self.index(old) != i {
            return Err(Errno::EINVAL);
        }
        if self.entries[i].locked {
            return Err(Errno::EPERM);
        }
        let put = relocate(old, new, "/");
        let mut top = Vec::new();
        let mut previous = Vec::new();
        for (j, mut m) in self.entries.drain(..).enumerate() {
            if j >= i && under(&m.path, new) {
                m.path = relocate(&m.path, new, "/");
                top.push(m);
            } else {
                // The old tree can now be detached as a single unit.
                if m.path == "/" {
                    m.locked = false;
                }
                m.path = relocate(&m.path, "/", &put);
                previous.push(m);
            }
        }
        top.extend(previous);
        self.entries = top;
        *cwd = if under(cwd, new) {
            relocate(cwd, new, "/")
        } else if cwd == "/" {
            "/".into()
        } else {
            relocate(cwd, "/", &put)
        };
        Ok(())
    }
    pub fn render(&self, info: bool) -> String {
        let mut text = String::new();
        for (i, m) in self.entries.iter().enumerate() {
            let mut opts = String::from(if m.flags & RDONLY != 0 { "ro" } else { "rw" });
            if m.flags & NOSUID != 0 {
                opts.push_str(",nosuid");
            }
            if m.flags & NODEV != 0 {
                opts.push_str(",nodev");
            }
            if m.flags & NOEXEC != 0 {
                opts.push_str(",noexec");
            }
            let path = escape(&m.path);
            if info {
                let parent = self.entries[..i]
                    .iter()
                    .rev()
                    .find(|p| under(&m.path, &p.path))
                    .map_or(m.id, |p| p.id);
                writeln!(
                    text,
                    "{} {parent} 0:{} {} {path} {opts} - {} {} rw",
                    m.id,
                    m.dev,
                    escape(&m.root),
                    m.fs,
                    m.source
                )
                .unwrap();
            } else {
                writeln!(text, "{} {path} {} {opts} 0 0", m.source, m.fs).unwrap();
            }
        }
        text
    }
}

// Retain the read-only restriction on open files, including subsequent
// metadata operations and shared mappings. Never expose a mutable APFS inode.
struct ReadOnly(Arc<dyn INode>);
pub fn writable(node: &dyn INode) -> KResult<()> {
    if node.downcast_ref::<ReadOnly>().is_some() {
        Err(Errno::EROFS)
    } else {
        Ok(())
    }
}
/// The inode below any read-only mounts.
pub fn underlying(mut node: &dyn INode) -> &dyn INode {
    while let Some(outer) = node.as_any_ref().downcast_ref::<ReadOnly>() {
        node = &*outer.0;
    }
    node
}
impl INode for ReadOnly {
    fn read_at(&self, off: usize, buf: &mut [u8]) -> Result<usize> {
        self.0.read_at(off, buf)
    }
    fn write_at(&self, _: usize, _: &[u8]) -> Result<usize> {
        Err(FsError::NotSupported)
    }
    fn poll(&self) -> Result<PollStatus> {
        self.0.poll()
    }
    fn metadata(&self) -> Result<Metadata> {
        self.0.metadata()
    }
    fn create(&self, _: &str, _: rcore_fs::vfs::FileType, _: u32) -> Result<Arc<dyn INode>> {
        Err(FsError::NotSupported)
    }
    fn find(&self, name: &str) -> Result<Arc<dyn INode>> {
        Ok(Arc::new(Self(self.0.find(name)?)))
    }
    fn list(&self) -> Result<Vec<(usize, String)>> {
        self.0.list()
    }
    fn fs(&self) -> Arc<dyn FileSystem> {
        self.0.fs()
    }
    fn as_any_ref(&self) -> &dyn Any {
        self
    }
}
pub fn proc_node(node: &dyn INode) -> Option<&super::proc::ProcInode> {
    if let Some(ro) = node.downcast_ref::<ReadOnly>() {
        ro.0.downcast_ref()
    } else {
        node.downcast_ref()
    }
}
