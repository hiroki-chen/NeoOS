//! Process credentials. Process groups (job control) are unrelated to group IDs.
use crate::error::{Errno, KResult};
use alloc::sync::Arc;
use rcore_fs::vfs::{FileType, Metadata};

#[derive(Clone, Copy, Default)]
pub struct Ids {
    pub real: u32,
    pub effective: u32,
    pub saved: u32,
}

impl Ids {
    fn contains(self, id: u32) -> bool {
        [self.real, self.effective, self.saved].contains(&id)
    }

    pub fn set(&mut self, id: u32, privileged: bool) -> KResult<()> {
        if id == u32::MAX {
            return Err(Errno::EINVAL);
        }
        if privileged {
            self.real = id;
            self.saved = id;
        } else if id != self.real && id != self.saved {
            return Err(Errno::EPERM);
        }
        self.effective = id;
        Ok(())
    }

    pub fn set_re(&mut self, real: u32, effective: u32, privileged: bool) -> KResult<()> {
        if !privileged && real != u32::MAX && real != self.real && real != self.effective {
            return Err(Errno::EPERM);
        }
        let save = real != u32::MAX || (effective != u32::MAX && effective != self.real);
        self.set_res(real, effective, u32::MAX, privileged)?;
        if save {
            self.saved = self.effective;
        }
        Ok(())
    }

    pub fn set_res(&mut self, r: u32, e: u32, s: u32, privileged: bool) -> KResult<()> {
        // Check against the original triple before committing any of the changes.
        if !privileged
            && [r, e, s]
                .iter()
                .any(|&v| v != u32::MAX && !self.contains(v))
        {
            return Err(Errno::EPERM);
        }
        if r != u32::MAX {
            self.real = r;
        }
        if e != u32::MAX {
            self.effective = e;
        }
        if s != u32::MAX {
            self.saved = s;
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct Credentials {
    pub uid: Ids,
    pub gid: Ids,
    pub groups: Arc<[u32]>,
}

pub const READ: u16 = 4;
pub const WRITE: u16 = 2;
pub const EXEC: u16 = 1;

impl Credentials {
    pub fn root(&self) -> bool {
        self.uid.effective == 0
    }

    pub fn member(&self, gid: usize) -> bool {
        self.gid.effective as usize == gid || self.groups.binary_search(&(gid as u32)).is_ok()
    }

    pub fn owns(&self, meta: &Metadata) -> bool {
        self.uid.effective as usize == meta.uid
    }

    pub fn check(&self, meta: &Metadata, want: u16) -> KResult<()> {
        if self.root() {
            if want & EXEC != 0 && meta.type_ == FileType::File && meta.mode & 0o111 == 0 {
                return Err(Errno::EACCES);
            }
            return Ok(());
        }
        let shift = if self.owns(meta) {
            6
        } else if self.member(meta.gid) {
            3
        } else {
            0
        };
        if (meta.mode >> shift) & want != want {
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    pub fn check_exec(&self, meta: &Metadata) -> KResult<()> {
        if meta.type_ != FileType::File {
            return Err(Errno::EACCES);
        }
        self.check(meta, EXEC)
    }

    pub fn check_remove(&self, parent: &Metadata, entry: &Metadata) -> KResult<()> {
        self.check(parent, WRITE | EXEC)?;
        if parent.mode & 0o1000 != 0 && !self.root() && !self.owns(parent) && !self.owns(entry) {
            return Err(Errno::EPERM);
        }
        Ok(())
    }
}
