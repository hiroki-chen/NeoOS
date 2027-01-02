//! Identity mappings for a user namespace. Kernel credentials always contain
//! global IDs. A mapping only changes the IDs visible at the userspace ABI.
use super::{
    capabilities::{Capabilities, SETGID, SETUID, SYS_ADMIN},
    cgroup::{Cgroup, Membership, ROOT},
    credentials::{Credentials, Ids},
};
use crate::error::{Errno, KResult};
use alloc::{format, string::String, sync::Arc};
use core::sync::atomic::{AtomicU64, Ordering};
use spin::RwLock;

pub const NEWNS: u64 = 0x0002_0000;
pub const NEWCGROUP: u64 = 0x0200_0000;
pub const NEWUSER: u64 = 0x1000_0000;
pub const NEWUTS: u64 = 0x0400_0000;
pub const NEWIPC: u64 = 0x0800_0000;
pub const NEWPID: u64 = 0x2000_0000;
pub const NEWNET: u64 = 0x4000_0000;
pub const SUPPORTED: u64 = NEWNS | NEWUSER | NEWUTS | NEWIPC | NEWNET | NEWPID | NEWCGROUP;
/// Paths in /proc and new mounts of cgroup2 start at the root.
pub struct CgroupNamespace {
    pub id: u64,
    pub owner: u64,
    pub(crate) root: Arc<Cgroup>,
}
pub struct UtsNamespace {
    pub id: u64,
    pub owner: u64,
    pub hostname: RwLock<[u8; crate::sys::UTS_FIELD_LEN]>,
}
pub const OVERFLOW: u32 = 65534;
static NEXT_ID: AtomicU64 = AtomicU64::new(8);

#[derive(Clone, Copy)]
pub enum MapFile {
    Uid,
    Gid,
    Setgroups,
}

#[derive(Default)]
struct Maps {
    uid: Option<u32>,
    gid: Option<u32>,
    deny_groups: bool,
}

pub struct UserNamespace {
    pub id: u64,
    parent_id: u64,
    owner: u32,
    group: u32,
    parent_uid: u32,
    parent_gid: u32,
    maps: RwLock<Maps>,
    depth: u8,
}

impl UserNamespace {
    fn new(creds: &Credentials) -> KResult<Self> {
        let (uid, gid) = (creds.uid, creds.gid);
        let uniform = |id: Ids| id.real == id.effective && id.saved == id.effective;
        if !uniform(uid) || !uniform(gid) {
            return Err(Errno::EPERM);
        }
        let mut maps = Maps::default();
        let (parent_uid, parent_gid, depth) = if let Some(parent) = &creds.user_ns {
            if parent.depth >= 32 {
                return Err(Errno::ENOSPC);
            }
            let m = parent.maps.read();
            maps.deny_groups = m.deny_groups;
            (
                m.uid.ok_or(Errno::EPERM)?,
                m.gid.ok_or(Errno::EPERM)?,
                parent.depth + 1,
            )
        } else {
            (uid.effective, gid.effective, 1)
        };
        Ok(Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            parent_id: creds.user_namespace_id(),
            owner: uid.effective,
            group: gid.effective,
            parent_uid,
            parent_gid,
            depth,
            maps: RwLock::new(maps),
        })
    }

    // The currently supported mapping is the caller's own UID and primary GID.
    // Arbitrary subordinate ranges would require a separate delegation policy.
    pub fn display(&self, id: u32, group: bool) -> u32 {
        let maps = self.maps.read();
        match (group, id) {
            (true, id) if id == self.group => maps.gid,
            (false, id) if id == self.owner => maps.uid,
            _ => None,
        }
        .unwrap_or(OVERFLOW)
    }

    pub fn translate(&self, local: u32, group: bool) -> KResult<u32> {
        if local == u32::MAX {
            return Ok(local);
        }
        let maps = self.maps.read();
        match group {
            true if maps.gid == Some(local) => Ok(self.group),
            false if maps.uid == Some(local) => Ok(self.owner),
            _ => Err(Errno::EINVAL),
        }
    }

    pub fn read(ns: Option<&Self>, file: MapFile) -> String {
        let Some(ns) = ns else {
            return match file {
                MapFile::Setgroups => "allow\n".into(),
                _ => format!("{:10} {:10} {:10}\n", 0, 0, u32::MAX),
            };
        };
        let maps = ns.maps.read();
        let (inside, outside) = match file {
            MapFile::Uid => (maps.uid, ns.parent_uid),
            MapFile::Gid => (maps.gid, ns.parent_gid),
            MapFile::Setgroups => {
                return if maps.deny_groups {
                    "deny\n"
                } else {
                    "allow\n"
                }
                .into()
            }
        };
        inside.map_or_else(String::new, |id| format!("{id:10} {outside:10} {:10}\n", 1))
    }

    pub fn write(
        &self,
        file: MapFile,
        data: &[u8],
        caller: &Credentials,
        caps: Capabilities,
    ) -> KResult<usize> {
        let id = caller.user_namespace_id();
        if caller.uid.effective != self.owner || (id != self.id && id != self.parent_id) {
            return Err(Errno::EPERM);
        }
        let required = match file {
            MapFile::Uid => SETUID,
            MapFile::Gid => SETGID,
            MapFile::Setgroups => SYS_ADMIN,
        };
        if id == self.id && caps.effective & required == 0 {
            return Err(Errno::EPERM);
        }
        if data.is_empty() || data.len() >= 4096 {
            return Err(Errno::EINVAL);
        }
        let line = core::str::from_utf8(data)
            .map_err(|_| Errno::EINVAL)?
            .trim_ascii();
        let mut maps = self.maps.write();
        if matches!(file, MapFile::Setgroups) {
            match line {
                "deny" if maps.gid.is_none() => maps.deny_groups = true,
                "allow" if !maps.deny_groups => (),
                "deny" | "allow" => return Err(Errno::EPERM),
                _ => return Err(Errno::EINVAL),
            }
            return Ok(data.len());
        }
        let mut fields = line.split_ascii_whitespace();
        let mut number = || {
            fields
                .next()
                .and_then(|v| v.parse::<u32>().ok())
                .ok_or(Errno::EINVAL)
        };
        let (inside, outside, length) = (number()?, number()?, number()?);
        if inside == u32::MAX || outside == u32::MAX || length == 0 || fields.next().is_some() {
            return Err(Errno::EINVAL);
        }
        if length != 1 {
            return Err(Errno::EPERM);
        }
        match file {
            MapFile::Uid if outside == self.parent_uid && maps.uid.is_none() => {
                maps.uid = Some(inside)
            }
            MapFile::Gid
                if outside == self.parent_gid
                    && maps.gid.is_none()
                    && (maps.deny_groups
                        || (id == self.parent_id && caps.effective & SETGID != 0)) =>
            {
                maps.gid = Some(inside)
            }
            _ => return Err(Errno::EPERM),
        }
        Ok(data.len())
    }
}

impl Credentials {
    pub fn hostname(&self) -> [u8; crate::sys::UTS_FIELD_LEN] {
        self.uts_ns
            .as_ref()
            .map_or_else(|| *crate::sys::NODENAME.read(), |ns| *ns.hostname.read())
    }
    pub fn user_namespace_id(&self) -> u64 {
        self.user_ns.as_ref().map_or(1, |ns| ns.id)
    }

    pub fn visible(&self, id: u32, group: bool) -> u32 {
        self.user_ns.as_ref().map_or(id, |ns| ns.display(id, group))
    }

    pub fn local_ids(&self, ids: Ids, group: bool) -> Ids {
        Ids {
            real: self.visible(ids.real, group),
            effective: self.visible(ids.effective, group),
            saved: self.visible(ids.saved, group),
        }
    }

    pub(crate) fn mounts(&self) -> &MountNamespace {
        self.mount_ns
            .as_deref()
            .unwrap_or_else(|| crate::fs::initial_mounts())
    }

    pub(crate) fn cgroup_root(&self) -> Arc<Cgroup> {
        self.cgroup_ns
            .as_ref()
            .map_or(&*ROOT, |ns| &ns.root)
            .clone()
    }

    pub(crate) fn enter_namespaces(
        &mut self,
        caps: &mut Capabilities,
        flags: u64,
        cgroup: &Membership,
    ) -> KResult<()> {
        if flags & !SUPPORTED != 0 {
            return Err(Errno::EINVAL);
        }
        if flags & NEWUSER != 0 {
            self.user_ns = Some(Arc::new(UserNamespace::new(self)?));
            caps.enter_user_namespace();
        }
        if flags & !NEWUSER != 0 && caps.effective & SYS_ADMIN == 0 {
            return Err(Errno::EPERM);
        }
        if flags & NEWNET != 0 {
            self.net_ns = crate::net::NetNamespace::new(
                NEXT_ID.fetch_add(1, Ordering::Relaxed),
                self.user_namespace_id(),
            );
        }
        if flags & NEWUTS != 0 {
            self.uts_ns = Some(Arc::new(UtsNamespace {
                id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                owner: self.user_namespace_id(),
                hostname: RwLock::new(self.hostname()),
            }));
        }
        if flags & NEWCGROUP != 0 {
            self.cgroup_ns = Some(Arc::new(CgroupNamespace {
                id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                owner: self.user_namespace_id(),
                root: cgroup.group(),
            }));
        }
        // Neither SysV IPC nor POSIX message queues are implemented. There
        // are no global objects to inherit into a fresh IPC namespace.
        if flags & NEWIPC != 0 {
            self.ipc_ns = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        }
        if flags & NEWNS != 0 {
            self.mount_ns = Some(Arc::new(MountNamespace::new(
                NEXT_ID.fetch_add(1, Ordering::Relaxed),
                self.user_namespace_id(),
                self.mounts(),
            )));
        }
        Ok(())
    }
}

pub use crate::fs::mount::MountNamespace;

// Kernel tables and signal queues use global IDs. Allocate local IDs in
// creation order and retain a zombie's PID through wait4.
#[derive(Clone, Default)]
pub struct PidNamespace(Option<Arc<PidSpace>>);

struct PidSpace {
    id: u64,
    init: u64,
    state: RwLock<PidMap>,
}

#[derive(Default)]
struct PidMap {
    next: u64,
    closed: bool,
    members: alloc::collections::BTreeMap<u64, u64>,
}

impl PidNamespace {
    pub fn new(init: u64) -> Self {
        Self(Some(Arc::new(PidSpace {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            init,
            state: RwLock::new(PidMap::default()),
        })))
    }
    pub fn isolated(&self) -> bool {
        self.0.is_some()
    }
    pub fn id(&self) -> u64 {
        self.0.as_ref().map_or(6, |n| n.id)
    }
    pub fn is_init(&self, pid: u64) -> bool {
        self.0.as_ref().is_some_and(|n| n.init == pid)
    }
    pub fn local(&self, id: u64) -> u64 {
        let Some(ns) = &self.0 else { return id };
        ns.state.read().members.get(&id).copied().unwrap_or(0)
    }
    pub fn global(&self, id: u64) -> KResult<u64> {
        let Some(ns) = &self.0 else { return Ok(id) };
        if id == 0 {
            return Ok(0);
        }
        ns.state
            .read()
            .members
            .iter()
            .find_map(|(&k, &v)| (v == id).then_some(k))
            .ok_or(Errno::ESRCH)
    }
    pub fn insert(&self, id: u64) -> KResult<u64> {
        let Some(ns) = &self.0 else { return Ok(id) };
        let mut state = ns.state.write();
        if state.closed || state.next >= i32::MAX as u64 {
            return Err(Errno::ENOMEM);
        }
        state.next += 1;
        let local = state.next;
        state.members.insert(id, local);
        Ok(local)
    }
    pub fn remove(&self, id: u64) {
        if let Some(ns) = &self.0 {
            ns.state.write().members.remove(&id);
        }
    }
    pub fn shutdown(&self, pid: u64) {
        let Some(ns) = &self.0 else { return };
        if ns.init != pid {
            return;
        }
        let members: alloc::vec::Vec<_> = {
            let mut state = ns.state.write();
            state.closed = true;
            state.members.keys().copied().collect()
        };
        for id in members {
            if id != pid {
                if let Ok(target) = super::search_by_id(id) {
                    crate::signal::send_signal(
                        target,
                        -1,
                        crate::signal::SigInfo::new(crate::signal::Signal::SIGKILL as i32, 128),
                    );
                }
            }
        }
    }
}
