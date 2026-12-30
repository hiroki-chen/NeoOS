//! Linux x86-64 process identity and supplementary group syscalls.
use super::*;

const NGROUPS_MAX: usize = 65536;

pub fn sys_identity(
    thread: &Thread,
    syscall: u64,
    args: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let (a, b, c) = (args[0] as u32, args[1] as u32, args[2] as u32);
    let mut proc = thread.parent.lock();
    let creds = &mut proc.creds;
    let root = creds.root();
    match syscall {
        SYS_GETUID => return Ok(creds.uid.real as usize),
        SYS_GETEUID => return Ok(creds.uid.effective as usize),
        SYS_GETGID => return Ok(creds.gid.real as usize),
        SYS_GETEGID => return Ok(creds.gid.effective as usize),
        SYS_SETUID => creds.uid.set(a, root)?,
        SYS_SETGID => creds.gid.set(a, root)?,
        SYS_SETREUID => creds.uid.set_re(a, b, root)?,
        SYS_SETREGID => creds.gid.set_re(a, b, root)?,
        SYS_SETRESUID => creds.uid.set_res(a, b, c, root)?,
        SYS_SETRESGID => creds.gid.set_res(a, b, c, root)?,
        SYS_GETRESUID | SYS_GETRESGID => {
            let ids = if syscall == SYS_GETRESUID {
                creds.uid
            } else {
                creds.gid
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
            drop(proc);
            if (a as i32) < 0 || (a != 0 && (a as usize) < groups.len()) {
                return Err(Errno::EINVAL);
            }
            if a != 0 {
                let dst = thread
                    .vm()
                    .lock()
                    .get_mut_slice::<u32>(args[1], groups.len())?;
                dst.copy_from_slice(&groups);
            }
            return Ok(groups.len());
        }
        SYS_SETGROUPS => {
            if !root {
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
    crate::fs::proc::PROC_FS.refresh(&proc);
    Ok(0)
}
