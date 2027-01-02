//! Mount trees. A new namespace starts with a copy of its parent's tree.
//! Entries are ordered bottom to top. A later mount covers earlier mounts
//! below its attachment, which reappear when that layer is detached.
use crate::error::{Errno, KResult};
use crate::sync::RcuLock;
use crate::vfs::{make_dev, DirEntry, FileSystem, FileType, Inode, Link, Metadata};
use alloc::{borrow::Cow, format, string::String, sync::Arc, vec::Vec};
use core::{
    fmt::Write,
    sync::atomic::{AtomicUsize, Ordering},
};

pub const RDONLY: u64 = 1;
pub const NOSUID: u64 = 2;
pub const NODEV: u64 = 4;
pub const NOEXEC: u64 = 8;
/// The flags that a mount keeps. Their values are the same in statfs.
pub const ATTRS: u64 = RDONLY | NOSUID | NODEV | NOEXEC;
const MAX_MOUNTS: usize = 256;

/// A device number for a filesystem without a disk. Those that exist once
/// have fixed numbers below 32.
pub fn anonymous_device() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(32);
    make_dev(0, NEXT.fetch_add(1, Ordering::Relaxed))
}

pub struct MountNamespace {
    pub id: u64,
    /// The user namespace whose administrator can change the tree.
    pub owner: u64,
    /// Lookups take no lock. Changes publish an edited copy.
    // Every path lookup reads it.
    pub tree: RcuLock<Tree, 64>,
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
    // Flags that a remount has to keep.
    required: u64,
    // The user namespace that the filesystem belongs to.
    owner: u64,
    // Mounts inherited from a more privileged namespace must stay together.
    locked: bool,
    // The directory with the mount point, for `..` in the boot tree.
    parent: Option<Arc<dyn Inode>>,
}

/// The arguments of a mount besides its place in the tree.
pub struct New<'a> {
    pub node: Arc<dyn Inode>,
    pub fs: &'a str,
    pub source: &'a str,
    pub flags: u64,
    /// Flags that the caller cannot do without, now or in a remount.
    pub required: u64,
    pub owner: u64,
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
    pub fn initial(tree: Tree) -> Self {
        Self {
            id: 2,
            owner: 1,
            tree: RcuLock::sharded(tree),
        }
    }

    pub fn new(id: u64, owner: u64, from: &Self) -> Self {
        let mut tree = from.tree.read().clone();
        tree.boot = false;
        for m in &mut tree.entries {
            m.parent = None;
            if owner != from.owner {
                m.locked = true;
                m.required = m.flags;
            }
        }
        Self {
            id,
            owner,
            tree: RcuLock::sharded(tree),
        }
    }

    /// Lookups see the tree from before or after the whole change, and the
    /// old tree if it fails.
    pub fn change(&self, edit: impl FnOnce(&mut Tree) -> KResult<()>) -> KResult<()> {
        self.tree.try_update(|tree| {
            let mut tree = tree.clone();
            edit(&mut tree)?;
            Ok(tree)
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
        flags: u64,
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
            flags,
            required: flags & RDONLY,
            owner: 1,
            locked: true,
            parent,
        });
        Ok(node)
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
        } else if let Some(view) = node.downcast_ref::<ReadOnly>() {
            // The result gets the restrictions of the mount it ends up in.
            node = view.0.clone();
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
            // The mount of the current name, unless it has to be looked up.
            let mut mount = None;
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
                        let m = self.mount(&canonical);
                        match &m.parent {
                            Some(parent) if m.path == canonical => parent.clone(),
                            _ => node.find("..")?,
                        }
                    }
                    _ => {
                        canonical.push('/');
                        canonical.push_str(name);
                        let child = node.find(name)?;
                        let m = self.mount(&canonical);
                        mount = Some(m);
                        if m.path == canonical {
                            m.node.clone()
                        } else {
                            child
                        }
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
                    ".." => {
                        canonical.truncate(canonical.rfind('/').unwrap_or(0));
                        mount = None;
                    }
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
            let m = mount.unwrap_or_else(|| self.mount(&canonical));
            if m.flags & RDONLY != 0 {
                node = Arc::new(ReadOnly(node));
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
    fn mount(&self, path: &str) -> &Mount {
        &self.entries[self.index(path)]
    }
    pub fn point(&self, path: &str) -> Option<Arc<dyn Inode>> {
        let m = self.mount(path);
        (m.path == path).then(|| m.node.clone())
    }
    pub fn mount_id(&self, path: &str) -> u64 {
        self.mount(path).id
    }
    pub fn id_and_flags(&self, path: &str) -> (u64, u64) {
        let m = self.mount(path);
        (m.id, m.flags)
    }
    pub fn flags_of(&self, id: u64) -> Option<u64> {
        self.entries.iter().find(|m| m.id == id).map(|m| m.flags)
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
        self.mount(path).flags
    }
    /// Mounts in the boot tree need the directory that contains `path`.
    fn place(&self, path: &str, parent: &Arc<dyn Inode>) -> KResult<Option<Arc<dyn Inode>>> {
        if !self.boot {
            return Ok(None);
        }
        if path == "/" {
            return Err(Errno::EBUSY);
        }
        Ok(Some(writable_view(parent)))
    }
    pub fn attach(&mut self, path: String, parent: &Arc<dyn Inode>, new: New) -> KResult<()> {
        if self.entries.len() >= MAX_MOUNTS {
            return Err(Errno::ENOSPC);
        }
        let parent = self.place(&path, parent)?;
        self.add(Mount {
            id: 0,
            path,
            root: "/".into(),
            _instance: None,
            source: new.source.into(),
            fs: new.fs.into(),
            dev: new.node.metadata()?.dev,
            node: new.node,
            flags: new.flags | new.required,
            required: new.required,
            owner: new.owner,
            locked: false,
            parent,
        });
        Ok(())
    }
    pub fn bind(
        &mut self,
        path: String,
        parent: &Arc<dyn Inode>,
        src: &str,
        node: Arc<dyn Inode>,
        recursive: bool,
    ) -> KResult<()> {
        let parent = self.place(&path, parent)?;
        let i = self.index(src);
        let base = &self.entries[i];
        let mut copies = Vec::new();
        let root = relocate(src, &base.path, &base.root);
        copies.push(Mount {
            node: writable_view(&node),
            path: path.clone(),
            root,
            locked: false,
            parent,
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
        if m.required & !flags != 0 {
            return Err(Errno::EPERM);
        }
        m.flags = flags;
        Ok(())
    }
    /// The root of the filesystem at a mount point, if the given user
    /// namespace may change its settings.
    pub fn owned(&self, path: &str, owner: u64) -> KResult<Arc<dyn Inode>> {
        let m = self.mount(path);
        if m.path != path {
            return Err(Errno::EINVAL);
        }
        if m.owner != owner {
            return Err(Errno::EPERM);
        }
        Ok(m.node.clone())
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
        // Lookups in the boot tree start at any open directory and rely on
        // its name, which has to stay valid.
        let i = self.index(new);
        if self.boot
            || new == "/"
            || !under(old, new)
            || self.entries[i].path != new
            || self.index(old) != i
        {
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
                    &opts[..2]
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
/// The same inode without the restriction.
fn writable_view(node: &Arc<dyn Inode>) -> Arc<dyn Inode> {
    match node.downcast_ref::<ReadOnly>() {
        Some(view) => view.0.clone(),
        None => node.clone(),
    }
}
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
    fn sync(&self) -> KResult<()> {
        self.0.sync()
    }
    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        self.0.fs()
    }
}
