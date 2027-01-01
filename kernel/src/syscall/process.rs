//! Syscall interfaces for process and thread.

use alloc::{string::String, sync::Arc, vec::Vec};
use rcore_fs::vfs::INode;

use crate::{
    arch::interrupt::{Context, SYSCALL_REGS_NUM},
    error::{Errno, KResult},
    fs::file::FileObject,
    process::{
        event::{wait_for_event, Event},
        exit_process,
        ld::{ExecArgs, ARG_MAX, MAX_ARG_STRLEN},
        remove_by_id, search_by_id,
        thread::{spawn, Thread, ThreadContext, THREAD_TABLE},
    },
    signal::{SigAction, SIG_IGN},
    utils::{ptr::Ptr, split_path},
};

/// fork() creates a new process by duplicating the calling process. The new process is referred to as the child process. The
/// calling process is referred to as the parent process. The return value is the pid of the forked process.
pub fn sys_fork(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let new_thread = thread.fork(&ctx.get_user_context(), false)?;
    let new_pid = new_thread.parent.lock().process_id;
    spawn(new_thread)?;
    Ok(new_pid as _)
}

/// musl posix_spawn enters its child on a caller-provided stack and reports
/// failures over a CLOEXEC pipe. Park the caller until the child has
/// detached on exec or has exited, including after a failed exec.
pub async fn sys_vfork(thread: &Thread, ctx: &mut ThreadContext, stack: u64) -> KResult<usize> {
    let mut context = ctx.get_user_context().as_ref().clone();
    if stack != 0 {
        if !crate::memory::check_within_user(stack, 1) {
            return Err(Errno::EINVAL);
        }
        context.set_rsp(stack);
    }
    let child = thread.fork(&context, true)?;
    let pid = child.id();
    let bus = child.parent.lock().event_bus.clone();
    spawn(child)?;
    wait_for_event(bus, Event::PROCESS_EXEC | Event::PROCESS_QUIT).await;
    Ok(pid as usize)
}

/// Linux x86-64 clone ABI for pthreads. Shared VM, file table, filesystem
/// and signal dispositions are all represented by the same Process.
pub async fn sys_clone(
    thread: &Thread,
    ctx: &mut ThreadContext,
    args: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    const CLONE_VM: u64 = 0x100;
    const CLONE_FS: u64 = 0x200;
    const CLONE_FILES: u64 = 0x400;
    const CLONE_SIGHAND: u64 = 0x800;
    const CLONE_VFORK: u64 = 0x4000;
    const CLONE_THREAD: u64 = 0x10000;
    const CLONE_SYSVSEM: u64 = 0x40000;
    const CLONE_SETTLS: u64 = 0x80000;
    const CLONE_PARENT_SETTID: u64 = 0x100000;
    const CLONE_CHILD_CLEARTID: u64 = 0x200000;
    const CLONE_DETACHED: u64 = 0x400000;

    let [flags, stack, parent_tid, child_tid, tls, _] = args;
    if flags == (CLONE_VM | CLONE_VFORK | crate::signal::Signal::SIGCHLD as u64) {
        return sys_vfork(thread, ctx, stack).await;
    }
    let required = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    let allowed = required
        | CLONE_SYSVSEM
        | CLONE_SETTLS
        | CLONE_PARENT_SETTID
        | CLONE_CHILD_CLEARTID
        | CLONE_DETACHED;
    if flags & required != required || flags & !allowed != 0 {
        return Err(Errno::ENOSYS);
    }
    if !crate::memory::check_within_user(stack, 1) {
        return Err(Errno::EINVAL);
    }
    let mut child = ctx.clone();
    let context = child.get_user_context();
    context.regs.rax = 0;
    context.set_rsp(stack);
    if flags & CLONE_SETTLS != 0 {
        if tls >= crate::arch::USER_MEM_TOP {
            return Err(Errno::EPERM);
        }
        context.regs.fs = tls;
    }
    let parent_tid = (flags & CLONE_PARENT_SETTID != 0).then_some(parent_tid);
    let clear_tid = if flags & CLONE_CHILD_CLEARTID != 0 {
        child_tid
    } else {
        0
    };
    let child = thread.clone_thread(child, parent_tid, clear_tid)?;
    let tid = child.id();
    spawn(child)?;
    Ok(tid as usize)
}

pub async fn sys_futex(thread: &Thread, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    const FUTEX_PRIVATE_FLAG: u32 = 128;
    const FUTEX_WAIT: u32 = 0;
    const FUTEX_WAKE: u32 = 1;
    let [addr, op, value, timeout, _, _] = args;
    if !addr.is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }
    match op as u32 & !FUTEX_PRIVATE_FLAG {
        FUTEX_WAIT => {
            let deadline = super::select::timeout(thread, timeout, true)?;
            crate::sync::futex::wait(thread, addr, value as u32, deadline).await
        }
        FUTEX_WAKE => {
            if !crate::memory::check_within_user(addr, 4) {
                return Err(Errno::EFAULT);
            }
            Ok(thread
                .parent
                .lock()
                .futexes
                .wake(addr, value as u32 as usize))
        }
        _ => Err(Errno::ENOSYS),
    }
}

/// Waits for process to change state. On success, returns the process ID of the child whose state has changed.
pub async fn sys_wait4(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let pid = syscall_registers[0] as i32;
    let wstatus = syscall_registers[1];
    let rusage = syscall_registers[3];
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
                status
            };
            let usage = child.cpu.with_children();
            if wstatus != 0 {
                super::write_user_record(thread, wstatus, status)?;
            }
            if rusage != 0 {
                super::write_user_record(thread, rusage, usage.rusage())?;
            }
            if !exited {
                child.job_status = None;
            }
            drop(child);
            if exited {
                let mut parent = thread.parent.lock();
                parent.cpu.children.add(usage);
                parent.children.retain(|p| p.0 != id);
                drop(parent);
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

pub fn sys_getrusage(thread: &Thread, who: i32, addr: u64) -> KResult<usize> {
    let process = thread.parent.lock();
    let usage = match who {
        0 | 1 => process.cpu.current(),
        -1 => process.cpu.children,
        _ => return Err(Errno::EINVAL),
    };
    drop(process);
    super::write_user_record(thread, addr, usage.rusage())
}

pub fn sys_times(thread: &Thread, addr: u64) -> KResult<usize> {
    if addr != 0 {
        let process = thread.parent.lock();
        let [user, sys] = process.cpu.current().ticks();
        let [child_user, child_sys] = process.cpu.children.ticks();
        drop(process);
        super::write_user_record(thread, addr, [user, sys, child_user, child_sys])?;
    }
    Ok((crate::arch::interrupt::timer::tick_microsecond().as_millis() / 10) as usize)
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
    Ok(thread.id() as usize)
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
    let last = proc.threads.len() == 1;
    if !last {
        proc.threads.retain(|&t| t != thread.id());
        proc.sig_queue
            .retain(|&(_, dest)| dest != thread.id() as i64);
        THREAD_TABLE.write().remove(&thread.id());
    }

    drop(proc);
    if last {
        exit_process(&thread.parent, i32::from(error_code as u8) << 8);
    } else {
        // Only peers sharing this address space can be waiting for the TID.
        // The store may fault in a page, so do not hold the VM or process lock.
        let addr = thread.inner.lock().clear_child_tid;
        if addr != 0 && super::write_user_record(thread, addr, 0u32).is_ok() {
            thread.parent.lock().futexes.wake(addr, 1);
        }
    }

    Ok(0)
}

/// Tells the kernel that the current process exits all the groups.
pub fn sys_exit_group(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let error_code = syscall_registers[0];

    exit_process(&thread.parent, i32::from(error_code as u8) << 8);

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
    Ok(thread.id() as _)
}

pub fn sys_getsid(thread: &Thread, pid: u64) -> KResult<usize> {
    if pid == 0 {
        return Ok(thread.parent.lock().session.id as usize);
    }
    Ok(search_by_id(pid)?.lock().session.id as usize)
}

pub fn sys_setsid(thread: &Thread) -> KResult<usize> {
    let pid = thread.parent.lock().process_id;
    if !crate::process::search_by_group_id(pid).is_empty() {
        return Err(Errno::EPERM);
    }
    let mut process = thread.parent.lock();
    if process.process_group_id == pid {
        return Err(Errno::EPERM);
    }
    process.process_group_id = pid;
    process.session = crate::fs::devfs::tty::Session::new(pid);
    process.detached = false;
    Ok(pid as usize)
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
    let (caller, sid) = {
        let p = thread.parent.lock();
        (p.process_id, p.session.id)
    };
    let target_id = if pid == 0 { caller } else { pid };
    let group = if pgid == 0 { target_id } else { pgid };
    if group != target_id
        && !crate::process::search_by_group_id(group)
            .iter()
            .any(|p| p.lock().session.id == sid)
    {
        return Err(Errno::EPERM);
    }
    let mut proc = target.lock();
    if proc.process_id != caller {
        if proc.parent.0 != caller {
            return Err(Errno::ESRCH);
        }
        if proc.execed {
            return Err(Errno::EACCES);
        }
    }
    if proc.session.id != sid || proc.session.id == target_id {
        return Err(Errno::EPERM);
    }
    proc.process_group_id = group;

    Ok(0)
}

/// sched_yield() causes the calling thread to relinquish the CPU. The thread is moved to the end of the queue for its static
/// priority and a new thread gets to run.
pub async fn sys_sched_yield(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    crate::process::Yield::default().await;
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
    if tid != 0 && tid as u64 != thread.id() && !THREAD_TABLE.read().contains_key(&(tid as u64)) {
        return Err(Errno::ESRCH);
    }
    let addr = regs[2];
    if addr == 0 || addr.checked_add(bytes as u64).is_none() {
        return Err(Errno::EFAULT);
    }
    let space = thread.vm();
    let vm = space.lock();
    let mask = vm
        .get_mut_slice::<u8>(addr, bytes)
        .map_err(|_| Errno::EFAULT)?;
    mask.fill(0);
    for cpu in 0..cpus {
        mask[cpu / 8] |= 1 << (cpu % 8);
    }
    Ok(bytes)
}

/// Linux passes the remainder of the first line as a single optional argument.
fn shebang(inode: &dyn INode) -> KResult<Option<(String, Option<String>)>> {
    let mut header = [0; 256];
    let n = inode
        .read_at(0, &mut header)
        .map_err(crate::error::fserror_to_kerror)?;
    let header = &header[..n];
    if header.starts_with(b"\x7fELF") {
        return Ok(None);
    }
    let script = header.strip_prefix(b"#!").ok_or(Errno::ENOEXEC)?;
    let end = script.iter().position(|&c| c == b'\n' || c == 0);
    if end.is_none() && n == 256 {
        return Err(Errno::ENOEXEC);
    }
    let line = core::str::from_utf8(&script[..end.unwrap_or(script.len())])
        .map_err(|_| Errno::ENOEXEC)?
        .trim_matches([' ', '\t', '\r']);
    if line.is_empty() {
        return Err(Errno::ENOEXEC);
    }
    let (path, arg) = match line.split_once([' ', '\t']) {
        Some((path, arg)) => (
            path,
            Some(String::from(arg.trim_start_matches([' ', '\t']))),
        ),
        None => (line, None),
    };
    Ok(Some((path.into(), arg)))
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

    let pathname = super::fs::read_path(thread, pathname)?;
    let mut remaining = ARG_MAX;
    let mut args = Ptr::new(argv).read_c_string_array(&mut remaining, MAX_ARG_STRLEN)?;
    if args.is_empty() {
        return Err(Errno::EINVAL);
    }
    let mut envp = Ptr::new(envp).read_c_string_array(&mut remaining, MAX_ARG_STRLEN)?;

    // Read the file from the disk.
    let mut proc = thread.parent.lock();
    // musl implements fexecve through procfs. Execute the original open
    // inode even if another file has since replaced it at the same path.
    let exec_fd = pathname
        .strip_prefix("/proc/self/fd/")
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u64>().ok());
    let (mut inode, mut executable) = if let Some(fd) = exec_fd {
        let FileObject::File(file) = proc.get_fd_ref(fd)? else {
            return Err(Errno::EACCES);
        };
        (file.inode(), String::from(file.path.as_ref()))
    } else {
        proc.resolve_at(crate::fs::AT_FDCWD as _, &pathname, true, &proc.creds)?
    };

    // Use the original spelling of each script as the interpreter argument.
    // In particular, BusyBox selects the sh applet from argv[0].
    let mut script = None;
    for depth in 0..=5 {
        proc.creds
            .check_exec(&inode.metadata().map_err(crate::error::fserror_to_kerror)?)?;
        let Some((interpreter, option)) = shebang(&*inode)? else {
            break;
        };
        if depth == 5 {
            return Err(Errno::ELOOP);
        }
        if depth == 0
            && exec_fd.is_some_and(
                |fd| matches!(proc.get_fd_ref(fd), Ok(FileObject::File(f)) if f.fd_cloexec),
            )
        {
            return Err(Errno::ENOENT);
        }
        (inode, executable) =
            proc.resolve_at(crate::fs::AT_FDCWD as _, &interpreter, true, &proc.creds)?;
        args.splice(
            ..1,
            core::iter::once(interpreter.clone())
                .chain(option)
                .chain(core::iter::once(script.unwrap_or_else(|| pathname.clone()))),
        );
        script = Some(interpreter);
    }

    // Only this immutable inode can start the authentication program
    // with effective UID 0. A disk copy, name or mode bit never suffices.
    let auth = matches!(
        inode
            .as_any_ref()
            .downcast_ref::<crate::process::Embedded>(),
        Some(crate::process::Embedded::Auth)
    );
    let mut creds = proc.creds.clone();
    if auth {
        creds.uid.effective = 0;
        envp.clear();
    }
    let space = thread.exec_space(&proc);
    let mut vm = space.lock();
    let name = split_path(&executable)?.1;
    let cmdline = crate::process::Process::arguments(&args);
    let args = ExecArgs {
        filename: pathname,
        argv: args,
        envp,
    };
    let (stack_top, elf_entry, auxv) =
        Thread::create_memory(&inode, &executable, args, &mut vm, &creds, |path| {
            proc.resolve_at(crate::fs::AT_FDCWD as _, path, true, &creds)
        })?;
    creds.uid.saved = creds.uid.effective;
    creds.gid.saved = creds.gid.effective;
    proc.creds = creds;
    if auth {
        proc.umask = 0o077;
    }
    // exec preserves ignored dispositions and the signal mask.
    for action in &mut proc.actions {
        if action.sa_handler != SIG_IGN {
            *action = SigAction::default();
        }
    }
    {
        let mut inner = thread.inner.lock();
        // set_tid_address points into the previous image. Even a valid
        // mapping at that address now belongs to the new executable.
        inner.clear_child_tid = 0;
        inner.saved_signals.clear();
        inner.sigaltstack = Default::default();
    }

    // Close files.
    crate::process::posix_timer::cancel_all(&mut proc);
    proc.execed = true;
    proc.cmdline = cmdline;
    proc.auxv = auxv;
    proc.name = name.into();
    proc.exec_path = executable;
    crate::fs::proc::PROC_FS.refresh(&proc);
    let should_close = proc
        .opened_files
        .iter()
        .filter(|&(&fd, file)| {
            (auth && fd >= 3)
                || match file {
                    FileObject::File(file) => file.fd_cloexec,
                    FileObject::Socket(socket) => socket.cloexec(),
                    FileObject::Epoll(epoll) => epoll.epoll_cloexec,
                }
        })
        .map(|item| item.0)
        .copied()
        .collect::<Vec<_>>();

    should_close.into_iter().for_each(|fd| {
        let _ = proc.remove_file(fd);
    });

    vm.validate();
    let peers = thread.finish_exec(&mut proc, &space);
    proc.event_bus.lock().set(Event::PROCESS_EXEC);
    drop(vm);
    drop(proc);
    for peer in peers {
        peer.cancel_for_exec();
    }

    // Drop the old TLS bases and register contents, including the envp
    // pointer in RDX where the startup ABI expects a finalizer or NULL.
    let user = ctx.get_user_context();
    user.regs = Default::default();
    user.set_rip(elf_entry);
    user.set_rsp(stack_top);
    user.regs.rflags = Context::USER_RFLAGS;

    Ok(0)
}
