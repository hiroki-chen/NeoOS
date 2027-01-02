//! Process credentials. Process groups (job control) are unrelated to group IDs.
use super::{capabilities as cap, thread::current};
use crate::error::{Errno, KResult};
use crate::vfs::{FileType, Metadata, Permissions};
use alloc::sync::Arc;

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
    pub pid_ns: super::namespace::PidNamespace,
    pub net_ns: crate::net::NetNamespace,
    pub ipc_ns: u64,
    pub uts_ns: Option<Arc<super::namespace::UtsNamespace>>,
    pub user_ns: Option<Arc<super::namespace::UserNamespace>>,
    pub mount_ns: Option<Arc<super::namespace::MountNamespace>>,
    pub cgroup_ns: Option<Arc<super::namespace::CgroupNamespace>>,
    // Only set on copies for access(2) and for the opener of a file.
    access_caps: Option<u64>,
}

pub const READ: u16 = 4;
pub const WRITE: u16 = 2;
pub const EXEC: u16 = 1;

impl Credentials {
    /// The identity for checks when another task uses the file of this thread.
    pub fn for_opener(&self, thread: &super::thread::Thread) -> Self {
        let caps = thread.inner.lock().caps;
        let mut creds = self.clone();
        creds.access_caps = Some(if caps.scoped { 0 } else { caps.effective });
        creds
    }

    pub fn for_access(&self, permitted: u64) -> Self {
        let mut creds = self.clone();
        creds.uid.effective = self.uid.real;
        creds.gid.effective = self.gid.real;
        creds.access_caps = Some(if self.uid.real == 0 && self.user_ns.is_none() {
            permitted
        } else {
            0
        });
        creds
    }

    // Path walks can use different IDs for access() but normal checks must
    // always use the calling task's own effective capabilities.
    pub fn capable(&self, capability: u64) -> bool {
        match self.access_caps {
            Some(mask) => mask & capability != 0,
            None => current().is_ok_and(|thread| thread.capable(capability)),
        }
    }

    pub fn member(&self, gid: u32) -> bool {
        self.gid.effective == gid || self.groups.binary_search(&gid).is_ok()
    }

    pub fn owns(&self, meta: &Metadata) -> bool {
        self.uid.effective == meta.uid
    }

    pub fn check(&self, meta: &Metadata, want: u16) -> KResult<()> {
        self.check_permissions(meta.permissions(), want)
    }

    pub fn check_permissions(&self, meta: Permissions, want: u16) -> KResult<()> {
        let shift = if self.uid.effective == meta.uid {
            6
        } else if self.member(meta.gid) {
            3
        } else {
            0
        };
        if (meta.mode >> shift) & want == want {
            return Ok(());
        }
        if (want & EXEC == 0 || meta.kind != FileType::File || meta.mode & 0o111 != 0)
            && self.capable(cap::DAC_OVERRIDE)
        {
            return Ok(());
        }
        if want & WRITE == 0
            && (meta.kind == FileType::Dir || want == READ)
            && self.capable(cap::DAC_READ_SEARCH)
        {
            return Ok(());
        }
        Err(Errno::EACCES)
    }

    pub fn check_exec(&self, meta: &Metadata) -> KResult<()> {
        if meta.type_ != FileType::File {
            return Err(Errno::EACCES);
        }
        self.check(meta, EXEC)
    }

    pub fn check_remove(&self, parent: &Metadata, entry: &Metadata) -> KResult<()> {
        self.check(parent, WRITE | EXEC)?;
        if parent.mode & 0o1000 != 0
            && !self.capable(cap::FOWNER)
            && !self.owns(parent)
            && !self.owns(entry)
        {
            return Err(Errno::EPERM);
        }
        Ok(())
    }
}
