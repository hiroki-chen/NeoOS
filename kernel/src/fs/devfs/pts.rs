//! A directory of pseudo terminals. Opening its ptmx creates a terminal with
//! the lowest free number, whose node exists until the master is closed.
use super::tty::{TerminalNode, Tty};
use crate::{
    error::{Errno, KResult},
    vfs::{DirEntry, FileSystem, FileType, FsInfo, Inode, Metadata, Timestamp},
};
use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    sync::{Arc, Weak},
    vec::Vec,
};
use spin::{Mutex, RwLock};

const LIMIT: usize = 1024;

pub struct Devpts {
    this: Weak<Self>,
    pub(super) dev: usize,
    terminals: RwLock<BTreeMap<usize, Arc<Tty>>>,
    // A private instance has its own ptmx. The one of the first instance is
    // next to it, in /dev.
    ptmx: Option<Arc<dyn Inode>>,
    settings: Mutex<Settings>,
}

/// Attributes of new terminals.
#[derive(Clone, Copy)]
pub struct Settings {
    /// The group of the process that opens the master if this is None.
    pub gid: Option<u32>,
    pub mode: u16,
}

impl Settings {
    /// Apply the data argument of mount, except for `newinstance`.
    pub fn parse(&mut self, text: &str, id: impl Fn(u32, bool) -> KResult<u32>) -> KResult<()> {
        for option in text.split(',').filter(|s| !s.is_empty()) {
            let octal = |value| {
                u16::from_str_radix(value, 8)
                    .ok()
                    .filter(|&mode| mode <= 0o777)
                    .ok_or(Errno::EINVAL)
            };
            match option.split_once('=').unwrap_or((option, "")) {
                ("newinstance", "") => (),
                ("gid", value) => {
                    let gid = value.parse().map_err(|_| Errno::EINVAL)?;
                    self.gid = Some(id(gid, true)?);
                }
                ("mode", value) => self.mode = octal(value)?,
                // Anyone may open a ptmx that is visible to them.
                ("ptmxmode", value) if octal(value)? == 0o666 => (),
                _ => return Err(Errno::EINVAL),
            }
        }
        Ok(())
    }
}

impl Devpts {
    pub(super) fn new(dev: usize) -> Arc<Self> {
        Self::build(dev, false)
    }

    pub fn private() -> Arc<Self> {
        Self::build(crate::fs::mount::anonymous_device(), true)
    }

    fn build(dev: usize, private: bool) -> Arc<Self> {
        Arc::new_cyclic(|this: &Weak<Self>| Self {
            this: this.clone(),
            dev,
            terminals: RwLock::new(BTreeMap::new()),
            ptmx: private.then(|| Arc::new(TerminalNode::Multiplexer(this.clone())) as _),
            settings: Mutex::new(Settings {
                gid: None,
                mode: 0o620,
            }),
        })
    }

    pub(super) fn multiplexer(&self) -> Arc<dyn Inode> {
        Arc::new(TerminalNode::Multiplexer(self.this.clone()))
    }

    pub fn settings(&self) -> Settings {
        *self.settings.lock()
    }

    pub fn configure(&self, settings: Settings) {
        *self.settings.lock() = settings;
    }

    pub(super) fn allocate(&self, new: impl FnOnce(usize) -> Arc<Tty>) -> KResult<Arc<Tty>> {
        let mut terminals = self.terminals.write();
        let number = (0..LIMIT)
            .find(|n| !terminals.contains_key(n))
            .ok_or(Errno::ENOSPC)?;
        let tty = new(number);
        terminals.insert(number, tty.clone());
        Ok(tty)
    }

    pub(super) fn release(&self, number: usize) {
        self.terminals.write().remove(&number);
    }
}

impl FileSystem for Devpts {
    fn sync(&self) -> KResult<()> {
        Ok(())
    }

    fn root_inode(&self) -> Arc<dyn Inode> {
        self.this.upgrade().expect("devpts in use")
    }

    fn info(&self) -> FsInfo {
        FsInfo::without_blocks(0x1cd1)
    }
}

/// The filesystem is its only directory.
impl Inode for Devpts {
    fn metadata(&self) -> KResult<Metadata> {
        let time = Timestamp::default();
        Ok(Metadata {
            dev: self.dev,
            inode: 1,
            size: 0,
            blk_size: crate::arch::PAGE_SIZE,
            blocks: 0,
            atime: time,
            mtime: time,
            ctime: time,
            type_: FileType::Dir,
            mode: 0o755,
            nlinks: 2,
            uid: 0,
            gid: 0,
            rdev: 0,
        })
    }

    fn find(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        if matches!(name, "." | "..") {
            return Ok(self.root_inode());
        }
        if name == "ptmx" {
            return self.ptmx.clone().ok_or(Errno::ENOENT);
        }
        let number = name.parse().map_err(|_| Errno::ENOENT)?;
        match self.terminals.read().get(&number) {
            // Only the plain decimal number is a name.
            Some(tty) if number.to_string() == name => {
                Ok(Arc::new(TerminalNode::Node(tty.clone())))
            }
            _ => Err(Errno::ENOENT),
        }
    }

    fn list(&self) -> KResult<Vec<DirEntry>> {
        let entry = |name: String, kind, node: &dyn Inode| {
            let inode = node.metadata()?.inode;
            Ok(DirEntry { inode, kind, name })
        };
        let ptmx = self.ptmx.iter();
        let ptmx = ptmx.map(|node| entry("ptmx".into(), FileType::CharDevice, &**node));
        let terminals = self.terminals.read();
        let terminals = terminals.iter().map(|(number, tty)| {
            let node = TerminalNode::Node(tty.clone());
            entry(number.to_string(), FileType::CharDevice, &node)
        });
        let special = [".", ".."].map(|name| entry(name.into(), FileType::Dir, self));
        special.into_iter().chain(ptmx).chain(terminals).collect()
    }

    fn sync(&self) -> KResult<()> {
        Ok(())
    }

    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        Some(self.this.upgrade()?)
    }
}
