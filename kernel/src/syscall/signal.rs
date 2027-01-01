use alloc::sync::Arc;

use crate::{
    arch::interrupt::SYSCALL_REGS_NUM,
    error::{Errno, KResult},
    process::{
        search_by_group_id, search_by_id, search_by_thread,
        thread::{Thread, ThreadContext},
    },
    signal::{ignored, send_signal_locked, SigAction, SigInfo, SigSet, SigStack, Signal},
    sys::{SIG_BLOCK, SIG_SETMASK, SIG_UNBLOCK},
};

/// Query or change a signal disposition. Either pointer may be NULL.
pub fn sys_rt_sigaction(
    thread: &Arc<Thread>,
    _ctx: &mut ThreadContext,
    args: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let signo = args[0] as usize;
    if !(1..=64).contains(&signo) || args[3] as usize != core::mem::size_of::<SigSet>() {
        return Err(Errno::EINVAL);
    }
    let new = if args[1] != 0 {
        if matches!(Signal::from(args[0]), Signal::SIGSTOP | Signal::SIGKILL) {
            return Err(Errno::EINVAL);
        }
        let ptr = thread.vm().lock().get_ptr::<SigAction>(args[1])?;
        Some(unsafe { ptr.read()? })
    } else {
        None
    };
    let mut process = thread.parent.lock();
    if args[2] != 0 {
        let ptr = thread.vm().lock().get_mut_ptr::<SigAction>(args[2])?;
        unsafe { ptr.write(process.actions[signo])? };
    }
    if let Some(action) = new {
        process.actions[signo] = action;
        if ignored(signo, action) {
            process
                .sig_queue
                .retain(|(info, _)| info.signo as usize != signo);
        }
    }
    Ok(0)
}

pub fn sys_sigaltstack(
    thread: &Thread,
    ctx: &mut ThreadContext,
    args: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let [set, old, ..] = args;
    let current = thread
        .inner
        .lock()
        .sigaltstack
        .at_sp(ctx.get_user_context().get_rsp());
    let new = if set != 0 {
        let ptr = thread.vm().lock().get_ptr::<SigStack>(set)?;
        let stack = unsafe { ptr.read()? };
        if current.on_stack() {
            return Err(Errno::EPERM);
        }
        Some(stack.validate()?)
    } else {
        None
    };
    if old != 0 {
        let ptr = thread.vm().lock().get_mut_ptr::<SigStack>(old)?;
        unsafe { ptr.write(current)? };
    }
    if let Some(stack) = new {
        thread.inner.lock().sigaltstack = stack;
    }
    Ok(0)
}

pub fn sys_rt_sigreturn(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    _args: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let mut inner = thread.inner.lock();
    // The handler has returned through the first word of rt_sigframe.
    let sp = ctx.get_user_context().get_rsp();
    if !inner
        .saved_signals
        .last()
        .is_some_and(|saved| saved.sp + 8 == sp)
    {
        return Err(Errno::EINVAL);
    }
    let saved = inner.saved_signals.pop().unwrap();
    inner.sigmask = saved.mask;
    inner.sigaltstack = saved.stack;
    *ctx = saved.context;
    Ok(ctx.get_user_context().regs.rax as usize)
}

/// Check sender real/effective IDs against the target real/saved IDs.
/// SIGCONT additionally permits peers in the same login session.
fn signal_target(
    sender: &crate::process::credentials::Ids,
    can_kill: bool,
    session: u64,
    target: &mut crate::process::Process,
    tid: i64,
    info: &SigInfo,
) -> KResult<()> {
    let uid = target.creds.uid;
    if !can_kill
        && ![uid.real, uid.saved].contains(&sender.real)
        && ![uid.real, uid.saved].contains(&sender.effective)
        && !(info.signo == Signal::SIGCONT as i32 && target.session.id == session)
    {
        return Err(Errno::EPERM);
    }
    if info.signo != 0 {
        let mut translated = info.clone();
        translated.sifields.pid = target.creds.pid_ns.local(info.sifields.pid as u64) as i32;
        translated.sifields.uid = target.creds.visible(info.sifields.uid, false);
        send_signal_locked(target, tid, translated);
    }
    Ok(())
}

pub fn sys_kill(thread: &Thread, args: [u64; SYSCALL_REGS_NUM], syscall: u64) -> KResult<usize> {
    let pid = args[0] as i32;
    let pid = if pid > 0 {
        thread.pid_ns.global(pid as u64)? as i32
    } else {
        pid
    };
    let sig = if syscall == super::SYS_TGKILL {
        args[2]
    } else {
        args[1]
    };
    if sig > 64 {
        return Err(Errno::EINVAL);
    }
    let caller = thread.parent.lock();
    let uid = caller.creds.uid;
    let can_kill = thread.capable(crate::process::capabilities::KILL);
    let session = caller.session.id;
    let group = caller.process_group_id;
    let mut info = SigInfo::new(sig as i32, if syscall == super::SYS_KILL { 0 } else { -6 }); // SI_TKILL
    info.sifields.pid = caller.process_id as i32;
    info.sifields.uid = uid.real;
    drop(caller);
    if syscall != super::SYS_KILL {
        let tid = if syscall == super::SYS_TGKILL {
            thread.pid_ns.global(args[1] as u64)? as i32
        } else {
            pid
        };
        if tid <= 0 || pid <= 0 {
            return Err(Errno::EINVAL);
        }
        let target = search_by_thread(tid as u64)?;
        let mut target = target.lock();
        // An exec can retire or renumber this TID between the table lookup
        // and taking the process lock. Do not queue a signal for a stale ID.
        if !target.threads.contains(&(tid as u64))
            || (syscall == super::SYS_TGKILL && target.process_id != pid as u64)
        {
            return Err(Errno::ESRCH);
        }
        signal_target(&uid, can_kill, session, &mut target, tid as i64, &info)?;
    } else if pid > 0 {
        let target = search_by_id(pid as u64)?;
        signal_target(&uid, can_kill, session, &mut target.lock(), -1, &info)?;
    } else if pid == -1 {
        return Err(Errno::ENOSYS);
    } else {
        let targets = search_by_group_id(if pid == 0 {
            group
        } else {
            thread.pid_ns.global(pid.unsigned_abs() as u64)?
        });
        if targets.is_empty() {
            return Err(Errno::ESRCH);
        }
        let mut delivered = false;
        for target in targets {
            if thread.pid_ns.local(target.lock().process_id) == 0 {
                continue;
            }
            delivered |=
                signal_target(&uid, can_kill, session, &mut target.lock(), -1, &info).is_ok();
        }
        if !delivered {
            return Err(Errno::EPERM);
        }
    }
    Ok(0)
}

/// sigprocmask() is used to fetch and/or change the signal mask of the calling thread. The signal mask is the set of
/// signals whose delivery is currently blocked for the caller (see also signal(7) for more details).
pub fn sys_rt_sigprocmask(
    thread: &Arc<Thread>,
    _ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    // const sigset_t *restrict set, sigset_t *restrict oldset
    let [how, set, oldset, size, ..] = syscall_registers;
    if size as usize != core::mem::size_of::<SigSet>() {
        return Err(Errno::EINVAL);
    }
    let current = thread.inner.lock().sigmask;
    let new = if set != 0 {
        let ptr = thread.vm().lock().get_ptr::<SigSet>(set)?;
        let requested = unsafe { ptr.read()? };
        Some(match how {
            SIG_BLOCK => SigSet(current.0 | requested.0),
            SIG_UNBLOCK => SigSet(current.0 & !requested.0),
            SIG_SETMASK => requested,
            _ => return Err(Errno::EINVAL),
        })
    } else {
        None
    };
    if oldset != 0 {
        let ptr = thread.vm().lock().get_mut_ptr::<SigSet>(oldset)?;
        unsafe { ptr.write(current)? };
    }
    if let Some(mask) = new {
        thread.inner.lock().sigmask = mask.blockable();
    }
    Ok(0)
}

/// Swap masks until a signal interrupts this syscall. The handler runs
/// under the temporary mask and sigreturn restores the original one.
pub async fn sys_rt_sigsuspend(thread: &Thread, set: u64, size: u64) -> KResult<usize> {
    if size as usize != core::mem::size_of::<SigSet>() {
        return Err(Errno::EINVAL);
    }
    let ptr = thread.vm().lock().get_ptr::<SigSet>(set)?;
    let mask = unsafe { ptr.read()? };
    {
        let mut inner = thread.inner.lock();
        inner.suspend_mask = Some(inner.sigmask);
        inner.sigmask = mask.blockable();
    }
    core::future::pending().await
}
