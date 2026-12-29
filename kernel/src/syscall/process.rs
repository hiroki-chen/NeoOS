//! Syscall interfaces for process and thread.

use alloc::{sync::Arc, vec::Vec};

use crate::{
    arch::interrupt::SYSCALL_REGS_NUM,
    error::{Errno, KResult},
    fs::file::FileObject,
    process::{
        event::{wait_for_event, Event},
        remove_by_id, search_by_id,
        thread::{spawn, Thread, ThreadContext, THREAD_TABLE},
    },
    signal::{SigAction, SIG_IGN},
    sync::futex::Futex,
    utils::{ptr::Ptr, split_path},
};

use super::PROC_EXITED;

/// fork() creates a new process by duplicating the calling process. The new process is referred to as the child process. The
/// calling process is referred to as the parent process. The return value is the pid of the forked process.
pub fn sys_fork(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let new_thread = thread.fork(&ctx.get_user_context());
    let new_pid = new_thread.parent.lock().process_id;
    spawn(new_thread)?;
    Ok(new_pid as _)
}

/// Waits for process to change state. On success, returns the process ID of the child whose state has changed.
pub async fn sys_wait4(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let pid = syscall_registers[0] as i32;
    let wstatus = Ptr::<i32>::new(syscall_registers[1]);
    let nohang = syscall_registers[2] & 1 != 0;
    loop {
        // Exit notifies the parent while holding the child lock. Take a
        // snapshot first so wait4 never holds both locks in reverse order.
        let (children, group, bus) = {
            let proc = thread.parent.lock();
            (
                proc.children.clone(),
                proc.process_group_id,
                proc.event_bus.clone(),
            )
        };
        let mut eligible = false;
        for (id, child) in children {
            let Some(child) = child.upgrade() else {
                continue;
            };
            let mut child = child.lock();
            let matches = match pid {
                -1 => true,
                0 => child.process_group_id == group,
                p if p > 0 => id == p as u64,
                p => child.process_group_id == p.unsigned_abs() as u64,
            };
            if !matches {
                continue;
            }
            eligible = true;
            let exited = child.exited();
            let status = if exited {
                child.wait_status
            } else {
                let Some(status) = child.job_status else {
                    continue;
                };
                let wanted = if status == 0xffff { 8 } else { 2 }; // WCONTINUED / WUNTRACED
                if syscall_registers[2] & wanted == 0 {
                    continue;
                }
                child.job_status = None;
                status
            };
            drop(child);
            if !wstatus.is_null() {
                unsafe {
                    wstatus.write(status)?;
                }
            }
            if exited {
                thread.parent.lock().children.retain(|p| p.0 != id);
                remove_by_id(id);
            }
            return Ok(id as usize);
        }
        if !eligible {
            return Err(Errno::ECHILD);
        }
        if nohang {
            return Ok(0);
        }
        wait_for_event(bus.clone(), Event::CHILD_STATE_CHANGED).await;
        bus.lock().clear(Event::CHILD_STATE_CHANGED);
    }
}

/// The system call set_tid_address() sets the clear_child_tid value for the calling thread to tidptr.
pub fn sys_set_tid_address(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let tidptr = syscall_registers[0];

    thread.inner.lock().clear_child_tid = tidptr;

    // musl caches this TID for raise() and pthread_kill().
    Ok(thread.id as usize)
}

/// Tells the kernel that the current process ends.
pub fn sys_exit(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let error_code = syscall_registers[0];

    // Exit the current thread.
    let mut proc = thread.parent.lock();
    proc.threads.retain(|&t| t != thread.id);
    // exit_with_status only unregisters the remaining threads.
    THREAD_TABLE.write().remove(&thread.id);

    if proc.threads.is_empty() {
        proc.exit(error_code as _);
    }

    // When a thread whose clear_child_tid is not NULL terminates, then,
    // if the thread is sharing memory with other threads, then 0 is
    // written at the address specified in clear_child_tid and the
    // kernel performs the following operation:
    //      futex(clear_child_tid, FUTEX_WAKE, 1, NULL, NULL, 0);
    // The effect of this operation is to wake a single thread that is
    // performing a futex wait on the memory location.  Errors from the
    // futex wake operation are ignored.
    let clear_child_tid = thread.inner.lock().clear_child_tid;
    if clear_child_tid != 0 {
        if let Ok(tid) = thread.vm.lock().get_mut_slice(clear_child_tid, 1) {
            tid[0] = 0;

            // Get the fast userspace mutex lock.
            let futex = proc
                .futexes
                .entry(clear_child_tid)
                .or_insert(Arc::new(Futex::new(0)));
            futex.futex_wake(1);
        }
    }

    drop(proc);
    *PROC_EXITED.write().entry(thread.id).or_insert(true) = true;

    Ok(0)
}

/// Tells the kernel that the current process exits all the groups.
pub fn sys_exit_group(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let error_code = syscall_registers[0];

    thread.parent.lock().exit(error_code as _);
    *PROC_EXITED.write().entry(thread.id).or_insert(true) = true;

    Ok(0)
}

/// getppid() returns the process ID of the parent of the calling process.
pub fn sys_getppid(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    Ok(thread.parent.lock().parent.0 as _)
}

/// getpid() returns the process ID of the the calling process.
pub fn sys_getpid(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    Ok(thread.parent.lock().process_id as _)
}

/// gettid() returns the caller's thread ID (TID).
pub fn sys_gettid(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    Ok(thread.id as _)
}

/// getpgid() returns the PGID of the process specified by pid. If pid is zero, the process ID of the calling process is used.
pub fn sys_getpgid(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let pid = syscall_registers[0];
    let proc = thread.parent.lock();

    match pid {
        0 => Ok(proc.process_group_id as _),
        _ => {
            drop(proc);
            let proc = search_by_id(pid)?;
            let pid = proc.lock().process_group_id as usize;
            Ok(pid)
        }
    }
}

/// setpgid() sets the PGID of the process specified by pid to pgid.
pub fn sys_setpgid(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let pid = syscall_registers[0];
    let pgid = syscall_registers[1];

    if pid > i32::MAX as u64 || pgid > i32::MAX as u64 {
        return Err(Errno::EINVAL);
    }
    let target = if pid == 0 {
        thread.parent.clone()
    } else {
        search_by_id(pid)?
    };
    let caller = thread.parent.lock().process_id;
    let mut proc = target.lock();
    if proc.process_id != caller && proc.parent.0 != caller {
        return Err(Errno::ESRCH);
    }
    proc.process_group_id = if pgid == 0 { proc.process_id } else { pgid };

    Ok(0)
}

/// sched_yield() causes the calling thread to relinquish the CPU. The thread is moved to the end of the queue for its static
/// priority and a new thread gets to run.
pub async fn sys_sched_yield(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    crate::process::scheduler::wait_for_interrupt().await;
    Ok(0)
}

/// All runnable threads currently share the scheduler's set of logical CPUs.
/// The raw syscall returns the number of mask bytes copied. libc turns this
/// into zero on success and clears the rest of a larger cpu_set_t.
pub fn sys_sched_getaffinity(
    thread: &Arc<Thread>,
    _ctx: &mut ThreadContext,
    regs: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    use crate::arch::cpu::CPU_NUM;
    let tid = regs[0] as i32;
    let len = regs[1] as usize;
    let cpus = CPU_NUM.get().copied().unwrap_or(1);
    let bytes = cpus.div_ceil(usize::BITS as usize) * core::mem::size_of::<usize>();
    if len < bytes || len % core::mem::size_of::<usize>() != 0 {
        return Err(Errno::EINVAL);
    }
    if tid != 0 && tid as u64 != thread.id && !THREAD_TABLE.read().contains_key(&(tid as u64)) {
        return Err(Errno::ESRCH);
    }
    let addr = regs[2];
    if addr == 0 || addr.checked_add(bytes as u64).is_none() {
        return Err(Errno::EFAULT);
    }
    let vm = thread.vm.lock();
    let mask = vm
        .get_mut_slice::<u8>(addr, bytes)
        .map_err(|_| Errno::EFAULT)?;
    mask.fill(0);
    for cpu in 0..cpus {
        mask[cpu / 8] |= 1 << (cpu % 8);
    }
    Ok(bytes)
}

/// execve() executes the program referred to by pathname.  This causes the program that is currently being run by the calling
/// process to be replaced with a new program, with newly initialized stack, heap, and (initialized and uninitialized) data
/// segments. On success, execve() does not return.
///
/// This causes the program that is currently being run by the calling process to be replaced with a new program, with newly
/// initialized stack, heap, and (initialized and uninitialized) data segments.
pub fn sys_execve(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let pathname = syscall_registers[0];
    let argv = syscall_registers[1];
    let envp = syscall_registers[2];

    let pathname = Ptr::new(pathname).read_c_string().unwrap_or_default();
    let args = Ptr::new(argv).read_c_string_array()?;
    let envp = Ptr::new(envp).read_c_string_array()?;

    // Read the file from the disk.
    let mut proc = thread.parent.lock();
    let inode = proc.read_inode(&pathname)?;

    // Create a new thread with virtual memory copied.
    let mut vm = thread.vm.lock();
    let name = split_path(&pathname)?.1;
    let (stack_top, elf_entry) =
        Thread::create_memory(&inode, &pathname, name, args, envp, &mut vm)?;
    // exec preserves ignored dispositions and the signal mask.
    for action in &mut proc.actions {
        if action.sa_handler != SIG_IGN {
            *action = SigAction::default();
        }
    }
    {
        let mut inner = thread.inner.lock();
        inner.saved_signals.clear();
        inner.sigaltstack = Default::default();
    }

    // Close files.
    proc.exec_path = pathname.clone();
    let should_close = proc
        .opened_files
        .iter()
        .filter(|&(fd, file)| match file {
            FileObject::File(file) => file.fd_cloexec,
            FileObject::Socket(socket) => socket.cloexec(),
            FileObject::Epoll(epoll) => epoll.epoll_cloexec,
        })
        .map(|item| item.0)
        .copied()
        .collect::<Vec<_>>();

    should_close.into_iter().for_each(|fd| {
        let _ = proc.remove_file(fd);
    });

    vm.validate();
    drop(vm);
    drop(proc);

    ctx.get_user_context().set_rip(elf_entry);
    ctx.get_user_context().set_rsp(stack_top);

    Ok(0)
}
