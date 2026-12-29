use alloc::sync::Arc;

use crate::{
    arch::interrupt::SYSCALL_REGS_NUM,
    error::{Errno, KResult},
    process::{
        search_by_group_id, search_by_id, search_by_thread,
        thread::{Thread, ThreadContext},
    },
    signal::{ignored, send_signal, SigAction, SigInfo, SigSet, Signal},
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
        let ptr = thread.vm.lock().get_ptr::<SigAction>(args[1])?;
        Some(unsafe { ptr.read()? })
    } else {
        None
    };
    let mut process = thread.parent.lock();
    if args[2] != 0 {
        let ptr = thread.vm.lock().get_mut_ptr::<SigAction>(args[2])?;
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

/// The kill() system call can be used to send any signal to any process group or process.
pub fn sys_kill(
    thread: &Arc<Thread>,
    _ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let pid = syscall_registers[0] as i32;
    let sig = syscall_registers[1];
    if sig > 64 {
        return Err(Errno::EINVAL);
    }
    let mut siginfo = SigInfo::new(sig as i32, 0);
    siginfo.sifields.pid = thread.parent.lock().process_id as i32;
    if pid > 0 {
        let target = search_by_id(pid as u64)?;
        if sig != 0 {
            send_signal(target, -1, siginfo);
        }
    } else if pid == -1 {
        return Err(Errno::ENOSYS);
    } else {
        let group = if pid == 0 {
            thread.parent.lock().process_group_id
        } else {
            pid.unsigned_abs() as u64
        };
        let targets = search_by_group_id(group);
        if targets.is_empty() {
            return Err(Errno::ESRCH);
        }
        if sig != 0 {
            for target in targets {
                send_signal(target, -1, siginfo.clone());
            }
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
        let ptr = thread.vm.lock().get_ptr::<SigSet>(set)?;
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
        let ptr = thread.vm.lock().get_mut_ptr::<SigSet>(oldset)?;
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
    let ptr = thread.vm.lock().get_ptr::<SigSet>(set)?;
    let mask = unsafe { ptr.read()? };
    {
        let mut inner = thread.inner.lock();
        inner.suspend_mask = Some(inner.sigmask);
        inner.sigmask = mask.blockable();
    }
    core::future::pending().await
}

/// tkill() sends a signal to a specific thread.
pub fn sys_tkill(
    thread: &Arc<Thread>,
    _ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let tid = syscall_registers[0];
    let sig = syscall_registers[1];

    if sig > 64 {
        return Err(Errno::EINVAL);
    }
    let target = search_by_thread(tid)?;
    if sig == 0 {
        return Ok(0);
    }

    const SI_TKILL: i32 = -6;
    let mut info = SigInfo::new(sig as i32, SI_TKILL);
    info.sifields.pid = thread.parent.lock().process_id as i32;
    send_signal(target, tid as i64, info);
    Ok(0)
}
