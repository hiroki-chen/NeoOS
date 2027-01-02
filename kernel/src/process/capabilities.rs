//! Linux thread capabilities. Bits use the UAPI numbering through CAP_CHECKPOINT_RESTORE.
use super::credentials::Ids;
use crate::error::{Errno, KResult};

pub const CHOWN: u64 = 1 << 0;
pub const DAC_OVERRIDE: u64 = 1 << 1;
pub const DAC_READ_SEARCH: u64 = 1 << 2;
pub const FOWNER: u64 = 1 << 3;
pub const FSETID: u64 = 1 << 4;
pub const KILL: u64 = 1 << 5;
pub const SETGID: u64 = 1 << 6;
pub const SETUID: u64 = 1 << 7;
pub const SETPCAP: u64 = 1 << 8;
pub const NET_BIND_SERVICE: u64 = 1 << 10;
pub const NET_ADMIN: u64 = 1 << 12;
pub const NET_RAW: u64 = 1 << 13;
pub const SYS_MODULE: u64 = 1 << 16;
pub const SYS_PTRACE: u64 = 1 << 19;
pub const SYS_ADMIN: u64 = 1 << 21;
pub const SYS_BOOT: u64 = 1 << 22;
pub const SYS_RESOURCE: u64 = 1 << 24;
pub const MKNOD: u64 = 1 << 27;
pub const SYSLOG: u64 = 1 << 34;
pub const LAST_CAP: u64 = 40;
pub const ALL: u64 = (1 << (LAST_CAP + 1)) - 1;

const NOROOT: u64 = 1;
const NO_SETUID_FIXUP: u64 = 1 << 2;
const KEEP_CAPS: u64 = 1 << 4;
const NO_CAP_AMBIENT_RAISE: u64 = 1 << 6;
const LOCKS: u64 = 0xaa;

#[derive(Clone, Copy, Default)]
pub struct Capabilities {
    pub permitted: u64,
    pub effective: u64,
    pub inheritable: u64,
    pub bounding: u64,
    pub ambient: u64,
    pub no_new_privs: bool,
    // Namespace-local capabilities never authorize operations on global
    // kernel objects, including the original filesystem and network stack.
    pub scoped: bool,
    securebits: u64,
}

impl Capabilities {
    pub fn enter_user_namespace(&mut self) {
        *self = Self {
            scoped: true,
            no_new_privs: self.no_new_privs,
            ..Self::initial()
        };
    }

    pub fn initial() -> Self {
        Self {
            effective: ALL,
            permitted: ALL,
            bounding: ALL,
            ..Self::default()
        }
    }

    pub fn set(&mut self, effective: u64, permitted: u64, inheritable: u64) -> KResult<usize> {
        let added = inheritable & !self.inheritable;
        if permitted & !self.permitted != 0
            || effective & !permitted != 0
            || added & !self.bounding != 0
            || (self.effective & SETPCAP == 0 && added & !self.permitted != 0)
        {
            return Err(Errno::EPERM);
        }
        self.effective = effective;
        self.permitted = permitted;
        self.inheritable = inheritable;
        self.ambient &= permitted & inheritable;
        Ok(0)
    }

    pub fn change_uid(&mut self, old: Ids, new: Ids) {
        if self.securebits & NO_SETUID_FIXUP != 0 {
            return;
        }
        let has_root = |id: Ids| [id.real, id.effective, id.saved].contains(&0);
        if has_root(old) && !has_root(new) {
            if self.securebits & KEEP_CAPS == 0 {
                self.permitted = 0;
                self.effective = 0;
            }
            self.ambient = 0;
        }
        if old.effective == 0 && new.effective != 0 {
            self.effective = 0;
        } else if old.effective != 0 && new.effective == 0 {
            self.effective = self.permitted;
        }
    }

    /// NeoOS has no file capability xattrs. Only the embedded authentication
    /// program may change the effective UID on exec.
    pub fn exec(&mut self, uid: Ids, privileged: bool) {
        if privileged {
            self.ambient = 0;
        }
        let root = self.securebits & NOROOT == 0;
        let mut permitted = self.ambient;
        if root && (uid.real == 0 || uid.effective == 0) {
            permitted |= self.bounding | self.inheritable;
        }
        if self.no_new_privs {
            permitted &= self.permitted;
        }
        self.permitted = permitted;
        self.effective = if root && uid.effective == 0 {
            permitted
        } else {
            self.ambient
        };
        self.securebits &= !KEEP_CAPS;
    }

    pub fn prctl(&mut self, [option, arg, cap, arg4, arg5, _]: [u64; 6]) -> KResult<usize> {
        const PR_GET_KEEPCAPS: u64 = 7;
        const PR_SET_KEEPCAPS: u64 = 8;
        const PR_CAPBSET_READ: u64 = 23;
        const PR_CAPBSET_DROP: u64 = 24;
        const PR_GET_SECUREBITS: u64 = 27;
        const PR_SET_SECUREBITS: u64 = 28;
        const PR_SET_NO_NEW_PRIVS: u64 = 38;
        const PR_GET_NO_NEW_PRIVS: u64 = 39;
        const PR_CAP_AMBIENT: u64 = 47;

        match option {
            PR_GET_KEEPCAPS => return Ok((self.securebits & KEEP_CAPS != 0) as usize),
            PR_SET_KEEPCAPS if arg <= 1 => {
                if self.securebits & (KEEP_CAPS << 1) != 0 {
                    return Err(Errno::EPERM);
                }
                self.securebits = (self.securebits & !KEEP_CAPS) | (arg * KEEP_CAPS);
            }
            PR_CAPBSET_READ if arg <= LAST_CAP => return Ok(((self.bounding >> arg) & 1) as usize),
            PR_CAPBSET_DROP => {
                if self.effective & SETPCAP == 0 {
                    return Err(Errno::EPERM);
                }
                if arg > LAST_CAP {
                    return Err(Errno::EINVAL);
                }
                self.bounding &= !(1 << arg);
            }
            PR_GET_SECUREBITS => return Ok(self.securebits as usize),
            PR_SET_SECUREBITS => {
                let locked = self.securebits & LOCKS;
                if self.effective & SETPCAP == 0
                    || arg & !0xff != 0
                    || (arg ^ self.securebits) & (locked | (locked >> 1)) != 0
                {
                    return Err(Errno::EPERM);
                }
                self.securebits = arg;
            }
            PR_SET_NO_NEW_PRIVS if arg == 1 && cap | arg4 | arg5 == 0 => self.no_new_privs = true,
            PR_GET_NO_NEW_PRIVS if arg | cap | arg4 | arg5 == 0 => {
                return Ok(self.no_new_privs as usize)
            }
            PR_CAP_AMBIENT if arg4 | arg5 == 0 && cap <= LAST_CAP => {
                let bit = 1 << cap;
                match arg {
                    1 => return Ok((self.ambient & bit != 0) as usize),
                    2 => {
                        if self.securebits & NO_CAP_AMBIENT_RAISE != 0
                            || self.permitted & self.inheritable & bit == 0
                        {
                            return Err(Errno::EPERM);
                        }
                        self.ambient |= bit;
                    }
                    3 => self.ambient &= !bit,
                    4 if cap == 0 => self.ambient = 0,
                    _ => return Err(Errno::EINVAL),
                }
            }
            _ => return Err(Errno::EINVAL),
        }
        Ok(0)
    }
}
