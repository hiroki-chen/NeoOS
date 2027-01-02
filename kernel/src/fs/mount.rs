//! Mount trees are private copies of the boot namespace. Entries are ordered
//! bottom to top. A later mount covers earlier mounts below its attachment,
//! which reappear when that layer is detached.
use crate::error::{Errno, KResult};
use crate::vfs::{DirEntry, FileSystem, FileType, Inode, Link, Metadata};
use alloc::{borrow::Cow, format, string::String, sync::Arc, vec::Vec};
use core::fmt::Write;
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
    node: Arc<dyn Inode>,
    source: String,
    _instance: Option<Arc<dyn FileSystem>>,
    fs: String,
    dev: usize,
    flags: u64,
    // Mounts inherited from a more privileged namespace must stay together.
    locked: bool,
    parent: Option<Arc<dyn Inode>>,
}

#[derive(Clone)]
pub struct Tree {
    entries: Vec<Mount>,
    next_id: u64,
    boot: bool,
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
            super::boot_tree().private_copy()
        };
        Ok(Self {
            id,
            owner,
            tree: RwLock::new(tree),
        })
    }
}

impl Tree {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_id: 1,
            boot: true,
        }
    }

    pub fn mount_boot(
        &mut self,
        path: &str,
        kind: &str,
        writable: bool,
        fs: Arc<dyn FileSystem>,
        parent: Option<Arc<dyn Inode>>,
    ) -> KResult<Arc<dyn Inode>> {
        let node = fs.root_inode();
        self.add(Mount {
            id: 0,
            path: path.into(),
            root: "/".into(),
            node: node.clone(),
            _instance: Some(fs),
            source: if path == "/" { "/dev/sda" } else { kind }.into(),
            fs: kind.into(),
            dev: node.metadata()?.dev,
            flags: if writable { 0 } else { RDONLY },
            locked: true,
            parent,
        });
        Ok(node)
    }

    pub fn private_copy(&self) -> Self {
        let mut tree = self.clone();
        tree.boot = false;
        for m in &mut tree.entries {
            m.parent = None;
            // ID mapping files have their own write permission checks.
            if m.fs == "proc" {
                m.flags &= !RDONLY;
            }
        }
        tree
    }

    pub fn device_id(&self, dev: usize) -> Option<u64> {
        self.entries.iter().find(|m| m.dev == dev).map(|m| m.id)
    }

    /// Check search permission before *each* component, including ".." and
    /// symlink targets. The returned path is absolute when starting at the root.
    pub fn walk(
        &self,
        mut node: Arc<dyn Inode>,
        base: &str,
        path: &str,
        follow: bool,
        search: impl Fn(&Metadata) -> KResult<()>,
        check_link: impl Fn(&dyn Inode) -> KResult<()>,
    ) -> KResult<(Arc<dyn Inode>, String, Option<Metadata>)> {
        let root = &self.entries[self.index("/")].node;
        if !self.boot {
            node = root.clone();
        }
        let mut ancestors = Vec::new();
        let mut pending = Cow::Borrowed(path);
        let mut remaining = 4usize;
        let mut canonical = String::with_capacity((base.len() + path.len() + 1).min(4096));
        canonical.push_str(base.trim_end_matches('/'));
        loop {
            if pending.len() + canonical.len() > 4096 {
                return Err(Errno::ENAMETOOLONG);
            }
            let mut rest = pending.trim_start_matches('/');
            let mut link = None;
            let mut current_meta: Option<Metadata> = None;
            while !rest.is_empty() {
                let meta = match current_meta.take() {
                    Some(meta) => meta,
                    None => node.metadata()?,
                };
                if meta.type_ != FileType::Dir {
                    return Err(Errno::ENOTDIR);
                }
                search(&meta)?;
                let (name, suffix) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
                let prefix = canonical.len();
                let mut next = match name {
                    "." => node.clone(),
                    ".." if !self.boot => ancestors.pop().unwrap_or_else(|| root.clone()),
                    ".." if canonical.is_empty() => root.clone(),
                    ".." => {
                        let m = &self.entries[self.index(&canonical)];
                        match &m.parent {
                            Some(parent) if m.path == canonical => parent.clone(),
                            _ => node.find("..")?,
                        }
                    }
                    _ => {
                        canonical.push('/');
                        canonical.push_str(name);
                        let child = node.find(name)?;
                        self.point(&canonical).unwrap_or(child)
                    }
                };
                if follow || !suffix.is_empty() {
                    current_meta = Some(next.metadata()?);
                }
                if current_meta
                    .as_ref()
                    .is_some_and(|m| m.type_ == FileType::SymLink)
                {
                    remaining = remaining.checked_sub(1).ok_or(Errno::ELOOP)?;
                    check_link(&*next)?;
                    let target = match next.read_link()? {
                        Link::Object { node, .. } => node,
                        Link::Path(target) => {
                            if target.is_empty() {
                                return Err(Errno::ENOENT);
                            }
                            canonical.truncate(prefix);
                            if target.starts_with('/') {
                                node = root.clone();
                                ancestors.clear();
                                canonical.clear();
                            }
                            link = Some(target.into_owned() + suffix);
                            break;
                        }
                    };
                    current_meta = Some(target.metadata()?);
                    next = target;
                }
                match name {
                    "." => (),
                    ".." => canonical.truncate(canonical.rfind('/').unwrap_or(0)),
                    _ if !self.boot => ancestors.push(node.clone()),
                    _ => (),
                }
                node = next;
                rest = suffix.trim_start_matches('/');
            }
            if let Some(target) = link {
                pending = Cow::Owned(target);
                continue;
            }
            if pending.ends_with('/') {
                if current_meta.is_none() {
                    current_meta = Some(node.metadata()?);
                }
                if current_meta
                    .as_ref()
                    .is_some_and(|m| m.type_ != FileType::Dir)
                {
                    return Err(Errno::ENOTDIR);
                }
            }
            if canonical.is_empty() {
                canonical.push('/');
            }
            if !self.boot {
                node = self.finish(&canonical, node);
            }
            return Ok((node, canonical, current_meta));
        }
    }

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
    pub fn point(&self, path: &str) -> Option<Arc<dyn Inode>> {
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
    pub fn finish(&self, path: &str, node: Arc<dyn Inode>) -> Arc<dyn Inode> {
        if self.flags(path) & RDONLY != 0 {
            Arc::new(ReadOnly(node))
        } else {
            node
        }
    }
    pub fn attach(
        &mut self,
        path: String,
        node: Arc<dyn Inode>,
        fs: &str,
        flags: u64,
        instance: Option<Arc<dyn FileSystem>>,
    ) -> KResult<()> {
        if self.entries.len() >= MAX_MOUNTS {
            return Err(Errno::ENOSPC);
        }
        let dev = node.metadata()?.dev;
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
            parent: None,
        });
        Ok(())
    }
    pub fn bind(
        &mut self,
        path: String,
        src: &str,
        node: Arc<dyn Inode>,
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
                    "{} {parent} {}:{} {} {path} {opts} - {} {} {}",
                    m.id,
                    crate::vfs::major(m.dev),
                    crate::vfs::minor(m.dev),
                    escape(&m.root),
                    m.fs,
                    m.source,
                    if self.boot { opts.as_str() } else { "rw" }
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
struct ReadOnly(Arc<dyn Inode>);
pub fn writable(node: &dyn Inode) -> KResult<()> {
    if node.downcast_ref::<ReadOnly>().is_some() {
        Err(Errno::EROFS)
    } else {
        Ok(())
    }
}
/// The inode below any read-only mounts.
pub fn underlying(mut node: &dyn Inode) -> &dyn Inode {
    while let Some(outer) = node.downcast_ref::<ReadOnly>() {
        node = &*outer.0;
    }
    node
}
impl Inode for ReadOnly {
    fn read(&self, off: usize, buf: &mut [u8], direct: bool) -> KResult<usize> {
        self.0.read(off, buf, direct)
    }
    fn read_link(&self) -> KResult<Link<'_>> {
        self.0.read_link()
    }
    fn identity(&self) -> Option<usize> {
        self.0.identity()
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    fn open(&self, ctx: &mut super::file::OpenContext) -> KResult<super::file::OpenFile> {
        let before = ctx.node.clone();
        let io = self.0.open(ctx)?;
        if !Arc::ptr_eq(&before, &ctx.node) {
            ctx.node = Arc::new(Self(ctx.node.clone()));
        }
        Ok(io)
    }
    fn metadata(&self) -> KResult<Metadata> {
        self.0.metadata()
    }
    fn find(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        Ok(Arc::new(Self(self.0.find(name)?)))
    }
    fn list(&self) -> KResult<Vec<DirEntry>> {
        self.0.list()
    }
    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        self.0.fs()
    }
}
