//! Linux x86-64 process identity and supplementary group syscalls.
use super::*;
use crate::process::capabilities::{SETGID, SETUID};

const NGROUPS_MAX: usize = 65536;

pub fn sys_identity(
    thread: &Thread,
    syscall: u64,
    args: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let mut ids = [args[0] as u32, args[1] as u32, args[2] as u32];
    let mut proc = thread.parent.lock();
    let creds = &mut proc.creds;
    if let Some(ns) = &creds.user_ns {
        let count = match syscall {
            SYS_SETUID | SYS_SETGID => 1,
            SYS_SETREUID | SYS_SETREGID => 2,
            SYS_SETRESUID | SYS_SETRESGID => 3,
            _ => 0,
        };
        let group = matches!(syscall, SYS_SETGID | SYS_SETREGID | SYS_SETRESGID);
        for id in &mut ids[..count] {
            *id = ns.translate(*id, group)?;
        }
    }
    let [a, b, c] = ids;
    let old_uid = creds.uid;
    let old_gid = creds.gid.effective;
    match syscall {
        SYS_GETUID => return Ok(creds.visible(creds.uid.real, false) as usize),
        SYS_GETEUID => return Ok(creds.visible(creds.uid.effective, false) as usize),
        SYS_GETGID => return Ok(creds.visible(creds.gid.real, true) as usize),
        SYS_GETEGID => return Ok(creds.visible(creds.gid.effective, true) as usize),
        SYS_SETUID => creds.uid.set(a, thread.capable(SETUID))?,
        SYS_SETGID => creds.gid.set(a, thread.capable(SETGID))?,
        SYS_SETREUID => creds.uid.set_re(a, b, thread.capable(SETUID))?,
        SYS_SETREGID => creds.gid.set_re(a, b, thread.capable(SETGID))?,
        SYS_SETRESUID => creds.uid.set_res(a, b, c, thread.capable(SETUID))?,
        SYS_SETRESGID => creds.gid.set_res(a, b, c, thread.capable(SETGID))?,
        SYS_GETRESUID | SYS_GETRESGID => {
            let ids = if syscall == SYS_GETRESUID {
                creds.local_ids(creds.uid, false)
            } else {
                creds.local_ids(creds.gid, true)
            };
            drop(proc);
            for (&addr, value) in args.iter().zip([ids.real, ids.effective, ids.saved]) {
                let dst = thread.vm().lock().get_mut_slice::<u32>(addr, 1)?;
                dst[0] = value;
            }
            return Ok(0);
        }
        SYS_GETGROUPS => {
            let groups = creds.groups.clone();
            let namespace = creds.user_ns.clone();
            drop(proc);
            if (a as i32) < 0 || (a != 0 && (a as usize) < groups.len()) {
                return Err(Errno::EINVAL);
            }
            if a != 0 {
                let dst = thread
                    .vm()
                    .lock()
                    .get_mut_slice::<u32>(args[1], groups.len())?;
                for (slot, &gid) in dst.iter_mut().zip(groups.iter()) {
                    *slot = namespace.as_ref().map_or(gid, |ns| ns.display(gid, true));
                }
            }
            return Ok(groups.len());
        }
        SYS_SETGROUPS => {
            if !thread.capable(SETGID) {
                return Err(Errno::EPERM);
            }
            if a as usize > NGROUPS_MAX {
                return Err(Errno::EINVAL);
            }
            let src = thread.vm().lock().get_slice::<u32>(args[1], a as usize)?;
            let mut groups = src.to_vec();
            if groups.contains(&u32::MAX) {
                return Err(Errno::EINVAL);
            }
            groups.sort_unstable();
            creds.groups = groups.into();
        }
        _ => return Err(Errno::ENOSYS),
    }
    let effective_changed =
        old_uid.effective != creds.uid.effective || old_gid != creds.gid.effective;
    if effective_changed {
        proc.dumpable = false;
    }
    proc.credentials_changed(old_uid, effective_changed);
    crate::fs::proc::PROC_FS.refresh(&proc);
    Ok(0)
}
