//! Syscall interfaces for process and thread.

use crate::vfs::{FileType, Inode};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use neoos_next::trace as point;

use crate::{
    arch::interrupt::{Context, SYSCALL_REGS_NUM},
    error::{Errno, KResult},
    fs::{
        file::FileObject,
        mount::{underlying, NOEXEC, NOSUID},
        AT_FDCWD,
    },
    process::{
        event::{wait_for_event, Event},
        exit_process,
        ld::{ExecArgs, ARG_MAX, MAX_ARG_STRLEN},
        poller::{wait, Poller},
        remove_by_id, search_by_id,
        thread::{spawn, Thread, ThreadContext, THREAD_TABLE},
    },
    signal::{SigAction, SIG_IGN},
    sys::{PollEvents, AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW},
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
    Ok(thread.pid_ns.local(new_pid) as _)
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
    let pid = thread.pid_ns.local(child.id());
    let bus = child.parent.lock().event_bus.clone();
    spawn(child)?;
    wait_for_event(bus, Event::PROCESS_EXEC | Event::PROCESS_QUIT).await;
    Ok(pid as usize)
}

pub fn sys_unshare(thread: &Thread, flags: u64) -> KResult<usize> {
    // unshare(CLONE_NEWPID) affects only future children, unlike clone.
    if flags & crate::process::namespace::NEWPID != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    if flags == 0 {
        return Ok(0);
    }
    let mut proc = thread.parent.lock();
    if proc.threads.len() != 1 {
        return Err(Errno::EINVAL);
    }
    let mut creds = proc.creds.clone();
    let mut caps = thread.inner.lock().caps;
    creds.enter_namespaces(&mut caps, flags, &proc.cgroup)?;
    proc.creds = creds;
    thread.inner.lock().caps = caps;
    crate::fs::proc::PROC_FS.refresh(&proc);
    Ok(0)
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
    let namespaces = flags & crate::process::namespace::SUPPORTED;
    if flags & !crate::process::namespace::SUPPORTED == crate::signal::Signal::SIGCHLD as u64 {
        let mut context = ctx.get_user_context().as_ref().clone();
        if stack != 0 {
            if !crate::memory::check_within_user(stack, 1) {
                return Err(Errno::EINVAL);
            }
            context.set_rsp(stack);
        }
        let child = thread.fork_with_namespaces(&context, false, namespaces)?;
        let pid = thread.pid_ns.local(child.id());
        spawn(child)?;
        return Ok(pid as usize);
    }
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
    let tid = thread.pid_ns.local(child.id());
    spawn(child)?;
    Ok(tid as usize)
}

const FUTEX_PRIVATE_FLAG: u32 = 128;
const FUTEX_WAIT: u32 = 0;
const FUTEX_WAKE: u32 = 1;
const FUTEX_REQUEUE: u32 = 3;
const FUTEX_CMP_REQUEUE: u32 = 4;
const FUTEX_CLOCK_REALTIME: u32 = 256;
const FUTEX_WAIT_BITSET: u32 = 9;
const FUTEX_WAKE_BITSET: u32 = 10;

// The fast and blocking paths must agree on flags and the effective mask.
fn futex_op(op: u32, bits: u32) -> KResult<(u32, u32)> {
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    if op & FUTEX_CLOCK_REALTIME != 0 && cmd != FUTEX_WAIT_BITSET {
        return Err(Errno::ENOSYS);
    }
    let mask = match cmd {
        FUTEX_WAIT | FUTEX_WAKE => u32::MAX,
        FUTEX_WAIT_BITSET | FUTEX_WAKE_BITSET if bits != 0 => bits,
        FUTEX_WAIT_BITSET | FUTEX_WAKE_BITSET => return Err(Errno::EINVAL),
        _ => return Err(Errno::ENOSYS),
    };
    Ok((cmd, mask))
}

crate::tracepoint!(static WAIT_POINT = "futex_wait");
crate::tracepoint!(static WAKE_POINT = "futex_wake");

#[inline]
fn trace_futex(thread: &Thread, start: u64, cmd: u32, fast: bool, result: i64) {
    if start != 0 {
        let end = crate::arch::cpu::tsc();
        let point = if matches!(cmd, FUTEX_WAKE | FUTEX_WAKE_BITSET) {
            &WAKE_POINT
        } else {
            &WAIT_POINT
        };
        let mut flags = if fast { point::FAST } else { 0 };
        if matches!(cmd, FUTEX_WAIT_BITSET | FUTEX_WAKE_BITSET) {
            flags |= point::BITSET;
        }
        point.emit(thread.execution.pid(), start, end, 0, flags, result);
    }
}

#[inline]
fn futex_wake(thread: &Thread, addr: u64, count: u64, mask: u32, cmd: u32, fast: bool) -> usize {
    let start = WAKE_POINT.begin();
    let woken = thread
        .execution
        .futexes
        .wake_mask(addr, count as u32 as usize, mask);
    trace_futex(thread, start, cmd, fast, woken as i64);
    woken
}

/// No user references or reservation handles survive a trip through the ticket queue.
#[derive(Clone, Copy, Default)]
pub(crate) struct FastSnapshot {
    epoch: u64,
    pid: u64,
    ppid: u64,
    pgid: u64,
    sid: u64,
    reuse_anon: bool,
}

/// Dropped inside Execution::user, before acknowledging a remote flush.
#[derive(Default)]
pub(crate) struct FastSyscalls<'a> {
    snapshot: FastSnapshot,
    reservation: Option<Arc<crate::mm::space::Reservation>>,
    io: crate::process::fd::IoCache,
    word: Option<&'a core::sync::atomic::AtomicU32>,
    clock: Option<Ptr<crate::sys::Timespec>>,
}

impl FastSnapshot {
    /// Take the snapshot under the process lock already held at user
    /// entry. Adoption, setpgid and setsid invalidate it under that same
    /// lock. Isolated PID namespaces still need the normal ID translation.
    pub(crate) fn new(process: &crate::process::Process) -> Self {
        Self {
            epoch: process.execution.syscall_epoch(),
            pid: if process.creds.pid_ns.isolated()
                || process.held()
                || !process.sig_queue.is_empty()
            {
                0
            } else {
                process.process_id
            },
            ppid: process.parent.0,
            pgid: process.process_group_id,
            sid: process.session.id,
            reuse_anon: false,
        }
    }

    fn valid(&self, thread: &Thread) -> bool {
        !cfg!(feature = "serial_syscalls")
            && self.pid != 0
            && self.epoch == thread.execution.syscall_epoch()
    }

    pub(crate) fn active<'a>(self) -> FastSyscalls<'a> {
        FastSyscalls {
            snapshot: self,
            ..Default::default()
        }
    }

    /// Already back under the regular FIFO ticket. Keep address selection
    /// and removal serialized with any syscall using validated user memory.
    pub(crate) fn try_vm(&mut self, thread: &Thread, ctx: &Context) -> Option<u64> {
        let nr = ctx.get_syscall_number();
        if !matches!(nr, super::SYS_MMAP | super::SYS_MUNMAP) || !self.valid(thread) {
            return None;
        }
        let result = super::mem::try_vm(thread, nr, ctx.get_syscall_params())?;
        // Only pay for a reservation after observing an untouched unmap.
        // A first touch followed by a normal unmap never enters this mode.
        self.reuse_anon = nr == super::SYS_MUNMAP;
        Some(result)
    }
}

impl<'a> FastSyscalls<'a> {
    /// Do not block or change the syscall arguments on a miss. Signals,
    /// stopped processes and waits that must sleep require normal dispatch.
    pub(crate) fn try_call(
        &mut self,
        thread: &'a Thread,
        ctx: &Context,
        last_wait_woken: bool,
    ) -> Option<u64> {
        super::syscall_hook();
        if !self.snapshot.valid(thread) {
            return None;
        }
        let [addr, op, value, timeout, _, bits] = ctx.get_syscall_params();
        match ctx.get_syscall_number() {
            super::SYS_GETPID => Some(self.snapshot.pid),
            super::SYS_GETTID => Some(thread.id()),
            super::SYS_GETPPID => Some(self.snapshot.ppid),
            super::SYS_GETPGRP => Some(self.snapshot.pgid),
            super::SYS_GETPGID if addr == 0 => Some(self.snapshot.pgid),
            super::SYS_GETSID if addr == 0 => Some(self.snapshot.sid),
            nr @ (super::SYS_MMAP | super::SYS_MUNMAP) => super::mem::try_active_vm(
                thread,
                self.snapshot.reuse_anon,
                &mut self.reservation,
                nr,
                ctx.get_syscall_params(),
            ),
            nr @ (super::SYS_READ | super::SYS_WRITE) => {
                // The buffer may overlap a previously validated futex word.
                self.word = None;
                let write = nr == super::SYS_WRITE;
                super::fs::try_ready_io(thread, &mut self.io, write, addr, op, value as usize)
            }
            // The three high-resolution monotonic clocks share one source.
            super::SYS_CLOCK_GETTIME if matches!(addr, 1 | 4 | 7) => {
                // The output might alias a previously validated futex.
                self.word = None;
                super::others::try_monotonic(thread, op, &mut self.clock)
            }
            super::SYS_FUTEX
                if addr.is_multiple_of(4) && crate::memory::check_within_user(addr, 4) =>
            {
                let (cmd, mask) = futex_op(op as u32, bits as u32).ok()?;
                if matches!(cmd, FUTEX_WAKE | FUTEX_WAKE_BITSET) {
                    return Some(futex_wake(thread, addr, value, mask, cmd, true) as u64);
                }
                // Validate even a stale wait's timeout in the full syscall.
                if timeout != 0 {
                    return None;
                }
                let start = WAIT_POINT.begin();
                let result = self.try_wait(thread, addr, cmd, value, last_wait_woken);
                // A miss is retried by sys_futex. Count only the path that
                // completes the operation, never both attempts.
                if let Some(code) = result {
                    trace_futex(thread, start, cmd, true, code as i64);
                }
                result
            }
            _ => None,
        }
    }

    #[inline]
    fn try_wait(
        &mut self,
        thread: &'a Thread,
        addr: u64,
        cmd: u32,
        value: u64,
        last_wait_woken: bool,
    ) -> Option<u64> {
        use core::sync::atomic::Ordering;
        let word = match self.word {
            Some(word) if word.as_ptr() as u64 == addr => word,
            _ => {
                let word = crate::sync::futex::resident_word(
                    thread,
                    addr,
                    cmd == FUTEX_WAIT && last_wait_woken,
                )?;
                self.word = Some(word);
                word
            }
        };
        let stale = || word.load(Ordering::SeqCst) != value as u32;
        if stale() {
            return Some(-(Errno::EAGAIN as i64) as u64);
        }
        // A busy process can have many callers retrying a rapidly
        // changing lock word. Leave those on the FIFO path unless
        // the thread's last slow WAIT actually received a wake.
        let idle = thread.execution.turn_idle();
        if !idle && (cmd != FUTEX_WAIT || !last_wait_woken) {
            return None;
        }
        // When other threads are queued, give a short lock
        // handoff more time and rejoin the FIFO on a change.
        // An immediate retry here can starve the lock holder.
        let spins = if idle { 12 } else { 24 };
        for _ in 0..spins {
            core::hint::spin_loop();
            if stale() {
                return idle.then_some(-(Errno::EAGAIN as i64) as u64);
            }
        }
        if cmd == FUTEX_WAIT
            && thread.execution.futexes.try_handoff(
                word,
                value as u32,
                thread.id(),
                last_wait_woken,
            )
        {
            return Some(0);
        }
        None
    }
}

pub async fn sys_futex(
    thread: &Thread,
    ctx: &mut ThreadContext,
    args: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    use crate::arch::interrupt::timer::monotonic;
    let [addr, op, value, timeout, addr2, bits] = args;
    let operation = op as u32 & !FUTEX_PRIVATE_FLAG;
    if matches!(operation, FUTEX_REQUEUE | FUTEX_CMP_REQUEUE) {
        use core::sync::atomic::{AtomicU32, Ordering};
        // The fourth argument is a count for these operations.
        let (wake, moves) = (value as i32, timeout as i32);
        if wake < 0 || moves < 0 || !addr.is_multiple_of(4) || !addr2.is_multiple_of(4) {
            return Err(Errno::EINVAL);
        }
        if !crate::memory::check_within_user(addr, 4) || !crate::memory::check_within_user(addr2, 4)
        {
            return Err(Errno::EFAULT);
        }
        let compare = if operation == FUTEX_CMP_REQUEUE {
            // Fault in the word before taking either queue lock. The kernel
            // turn pins the mapping through the second, atomic comparison.
            let word = &thread.vm().lock().get_slice::<AtomicU32>(addr, 1)?[0];
            if word.load(Ordering::SeqCst) != bits as u32 {
                return Err(Errno::EAGAIN);
            }
            Some((word, bits as u32))
        } else {
            None
        };
        return thread.execution.futexes.requeue(
            addr,
            addr2,
            wake as usize,
            moves as usize,
            compare,
        );
    }
    let (cmd, mask) = futex_op(op as u32, bits as u32)?;
    if !addr.is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }
    if matches!(cmd, FUTEX_WAKE | FUTEX_WAKE_BITSET) {
        if !crate::memory::check_within_user(addr, 4) {
            return Err(Errno::EFAULT);
        }
        return Ok(futex_wake(thread, addr, value, mask, cmd, false));
    }
    // WAIT uses a relative interval. WAIT_BITSET supplies an absolute
    // deadline in the same clock domain as clock_gettime.
    let deadline = match super::select::read_timeout(thread, timeout, true)? {
        None => None,
        Some(d) if cmd == FUTEX_WAIT => Some(monotonic().saturating_add(d)),
        Some(d) if op as u32 & FUTEX_CLOCK_REALTIME != 0 => {
            let now = crate::time::realtime()?;
            Some(monotonic().saturating_add(d.saturating_sub(now)))
        }
        Some(d) => Some(d),
    };
    // Clear the hint before suspension so cancellation leaves it clear.
    let ordinary = cmd == FUTEX_WAIT && timeout == 0;
    if ordinary {
        ctx.last_wait_woken = false;
    }
    let start = WAIT_POINT.begin();
    let result = crate::sync::futex::wait(thread, addr, value as u32, mask, deadline).await;
    trace_futex(
        thread,
        start,
        cmd,
        false,
        result.map_or_else(|err| -(err as i64), |n| n as i64),
    );
    if ordinary {
        ctx.last_wait_woken = result.is_ok();
    }
    result
}

/// Waits for process to change state. On success, returns the process ID of the child whose state has changed.
pub async fn sys_wait4(thread: &Arc<Thread>, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    wait(None, |poller| reap(thread, args, poller).transpose())
        .await
        .expect("wait4 has no deadline")
}

/// Returns None if the caller has to wait for a child.
fn reap(
    thread: &Thread,
    args: [u64; SYSCALL_REGS_NUM],
    poller: Option<&Poller>,
) -> KResult<Option<usize>> {
    let (pid, wstatus, options, rusage) = (args[0] as i32, args[1], args[2], args[3]);
    // Exit notifies the parent while holding the child lock. Take a
    // snapshot first so wait4 never holds both locks in reverse order.
    let (children, group) = {
        let mut proc = thread.parent.lock();
        if let Some(poller) = poller {
            proc.child_pollers.add(poller, PollEvents::IN.bits());
        }
        (proc.children.clone(), proc.process_group_id)
    };
    let mut eligible = false;
    for (id, child) in children {
        let Some(child) = child.upgrade() else {
            continue;
        };
        let mut child = child.lock();
        let local_id = thread.pid_ns.local(id);
        let matches = match pid {
            -1 => true,
            0 => child.process_group_id == group,
            p if p > 0 => local_id == p as u64,
            p => thread.pid_ns.local(child.process_group_id) == p.unsigned_abs() as u64,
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
            if options & wanted == 0 {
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
        return Ok(Some(local_id as usize));
    }
    if !eligible {
        return Err(Errno::ECHILD);
    }
    let nohang = options & 1 != 0;
    Ok(nohang.then_some(0))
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

pub fn sys_prctl(thread: &Thread, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    let [option, arg, ..] = args;
    const PR_SET_PDEATHSIG: u64 = 1;
    const PR_GET_PDEATHSIG: u64 = 2;
    const PR_GET_DUMPABLE: u64 = 3;
    const PR_SET_DUMPABLE: u64 = 4;
    const PR_GET_SECCOMP: u64 = 21;
    const PR_SET_SECCOMP: u64 = 22;
    const PR_SET_CHILD_SUBREAPER: u64 = 36;
    const PR_GET_CHILD_SUBREAPER: u64 = 37;
    const PR_GET_AUXV: u64 = 0x4155_5856;
    match option {
        PR_GET_SECCOMP => Ok(thread.inner.lock().filters.mode()),
        PR_SET_SECCOMP if arg == 2 => crate::process::seccomp::syscall(thread, 1, 0, args[2]),
        PR_GET_AUXV => {
            if args[3] != 0 || args[4] != 0 {
                return Err(Errno::EINVAL);
            }
            let auxv = thread.parent.lock().auxv.clone();
            let count = auxv.len().min(args[2] as usize);
            if count != 0 {
                let dest = thread
                    .vm()
                    .lock()
                    .get_mut_slice::<u8>(arg, count)
                    .map_err(|_| Errno::EFAULT)?;
                dest.copy_from_slice(&auxv[..count]);
            }
            Ok(auxv.len())
        }
        PR_SET_PDEATHSIG => {
            if arg > crate::signal::Signal::SIGRTMAX as u64 {
                return Err(Errno::EINVAL);
            }
            thread.inner.lock().parent_death_signal = arg as i32;
            Ok(0)
        }
        PR_GET_PDEATHSIG => {
            let signal = thread.inner.lock().parent_death_signal;
            super::write_user_record(thread, arg, signal)
        }
        PR_GET_DUMPABLE => Ok(thread.parent.lock().dumpable as usize),
        PR_SET_DUMPABLE => {
            if arg > 1 {
                return Err(Errno::EINVAL);
            }
            let mut proc = thread.parent.lock();
            proc.dumpable = arg == 1;
            crate::fs::proc::PROC_FS.refresh(&proc);
            Ok(0)
        }
        PR_SET_CHILD_SUBREAPER => {
            thread.parent.lock().child_subreaper = arg != 0;
            Ok(0)
        }
        PR_GET_CHILD_SUBREAPER => {
            let enabled = thread.parent.lock().child_subreaper;
            super::write_user_record(thread, arg, enabled as i32)
        }
        _ => thread.inner.lock().caps.prctl(args),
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
    Ok(thread.pid_ns.local(thread.id()) as usize)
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
        proc.workers.release();
        proc.threads.retain(|&t| t != thread.id());
        proc.cgroup.uncharge(1);
        proc.sig_queue
            .retain(|&(_, dest)| dest != thread.id() as i64);
        THREAD_TABLE.write().remove(&thread.id());
        if thread.id() != proc.process_id {
            thread.pid_ns.remove(thread.id());
        }
    }

    drop(proc);
    if last {
        exit_process(thread, i32::from(error_code as u8) << 8);
    } else {
        crate::process::reparent_thread_children(thread, None);
        // Only peers sharing this address space can be waiting for the TID.
        // The store may fault in a page, so do not hold the VM or process lock.
        let addr = thread.inner.lock().clear_child_tid;
        if addr != 0 && super::write_user_record(thread, addr, 0u32).is_ok() {
            thread.execution.futexes.wake(addr, 1);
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

    exit_process(thread, i32::from(error_code as u8) << 8);

    Ok(0)
}

/// getppid() returns the process ID of the parent of the calling process.
pub fn sys_getppid(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    Ok(thread.pid_ns.local(thread.parent.lock().parent.0) as _)
}

/// getpid() returns the process ID of the the calling process.
pub fn sys_getpid(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    Ok(thread.pid_ns.local(thread.parent.lock().process_id) as _)
}

/// Linux getcpu(2) has two optional outputs. NeoOS has one NUMA node.
pub fn sys_getcpu(thread: &Thread, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    if args[0] != 0 {
        super::write_user_record(thread, args[0], crate::arch::cpu::cpu_id() as u32)?;
    }
    if args[1] != 0 {
        super::write_user_record(thread, args[1], 0u32)?;
    }
    Ok(0)
}

/// gettid() returns the caller's thread ID (TID).
pub fn sys_gettid(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    Ok(thread.pid_ns.local(thread.id()) as _)
}

pub fn sys_getsid(thread: &Thread, pid: u64) -> KResult<usize> {
    if pid == 0 {
        return Ok(thread.pid_ns.local(thread.parent.lock().session.id) as usize);
    }
    Ok(thread
        .pid_ns
        .local(search_by_id(thread.pid_ns.global(pid)?)?.lock().session.id) as usize)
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
    process.execution.invalidate_syscalls();
    Ok(thread.pid_ns.local(pid) as usize)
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
        0 => Ok(thread.pid_ns.local(proc.process_group_id) as _),
        _ => {
            drop(proc);
            let proc = search_by_id(thread.pid_ns.global(pid)?)?;
            let pid = thread.pid_ns.local(proc.lock().process_group_id) as usize;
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
    let pid = thread.pid_ns.global(pid)?;
    let pgid = thread.pid_ns.global(pgid)?;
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
    // The caller can change a child's group while the child runs.
    proc.execution.invalidate_syscalls();

    Ok(0)
}

/// sched_yield() causes the calling thread to relinquish the CPU. The thread is moved to the end of the queue for its static
/// priority and a new thread gets to run.
pub async fn sys_sched_yield(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    crate::tracepoint!("sched_yield", pid = thread.execution.pid());
    crate::process::Yield::default().await;
    Ok(0)
}

fn check_sched_target(thread: &Thread, tid: i32) -> KResult<()> {
    let tid = thread.pid_ns.global(tid as u64)?;
    if tid != 0 && tid != thread.id() && !THREAD_TABLE.read().contains_key(&tid) {
        return Err(Errno::ESRCH);
    }
    Ok(())
}

/// NeoOS currently has one normal scheduling class. musl queries both
/// the static priority and policy for the target TID in pthread_getschedparam.
pub fn sys_sched_query(thread: &Thread, op: u64, tid: i32, addr: u64) -> KResult<usize> {
    const SCHED_OTHER: usize = 0;
    if tid < 0 || (op == super::SYS_SCHED_GETPARAM && addr == 0) {
        return Err(Errno::EINVAL);
    }
    check_sched_target(thread, tid)?;
    if op == super::SYS_SCHED_GETPARAM {
        // The Linux kernel ABI writes only sched_priority, a single int.
        super::write_user_record(thread, addr, 0i32)
    } else {
        Ok(SCHED_OTHER)
    }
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
    check_sched_target(thread, tid)?;
    let addr = regs[2];
    if addr == 0 || addr.checked_add(bytes as u64).is_none() {
        return Err(Errno::EFAULT);
    }
    let space = thread.vm();
    let vm = space.lock();
    let mask = vm
        .get_mut_slice::<u8>(addr, bytes)
        .map_err(|_| Errno::EFAULT)?;
    drop(vm);
    mask.fill(0);
    for cpu in 0..cpus {
        mask[cpu / 8] |= 1 << (cpu % 8);
    }
    Ok(bytes)
}

/// Linux passes the remainder of the first line as a single optional argument.
fn shebang(inode: &dyn Inode) -> KResult<Option<(String, Option<String>)>> {
    let mut header = [0; 256];
    let n = inode.read_at(0, &mut header)?;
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
///
/// execveat() can take a path relative to a directory, or the program itself as an open file.
pub fn sys_execveat(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let [dirfd, pathname, argv, envp, flags, _] = syscall_registers;
    if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
        return Err(Errno::EINVAL);
    }
    let pathname = super::fs::read_path(thread, pathname)?;
    let mut remaining = ARG_MAX;
    let mut args = Ptr::new(argv).read_c_string_array(&mut remaining, MAX_ARG_STRLEN)?;
    if args.is_empty() {
        return Err(Errno::EINVAL);
    }
    let mut envp = Ptr::new(envp).read_c_string_array(&mut remaining, MAX_ARG_STRLEN)?;

    // Stop users before acquiring locks needed by a concurrent fault.
    thread.execution.quiesce();
    crate::mm::writeback::before_exit(thread);
    let mut proc = thread.parent.lock();
    // Scripts get a name for the file that leads through the descriptor.
    let by_fd = !pathname.starts_with('/') && dirfd as i32 != AT_FDCWD as i32;
    let filename = match (by_fd, &*pathname) {
        (true, "") => format!("/dev/fd/{}", dirfd as u32),
        (true, path) => format!("/dev/fd/{}/{path}", dirfd as u32),
        _ => pathname.clone(),
    };
    let mut program = if pathname.is_empty() && flags & AT_EMPTY_PATH != 0 {
        match thread.files.pin(dirfd)? {
            FileObject::File(file) => file.opened(),
            _ => return Err(Errno::EACCES),
        }
    } else {
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
        let place = proc.resolve_at(dirfd, &pathname, follow, &proc.creds)?;
        if place.metadata()?.type_ == FileType::SymLink {
            return Err(Errno::ELOOP);
        }
        place.into()
    };
    if program.flag(NOEXEC) {
        return Err(Errno::EACCES);
    }

    // An execute-only script or executable must not become inspectable via exec.
    let mut readable = true;
    // Use the original spelling of each script as the interpreter argument.
    // In particular, BusyBox selects the sh applet from argv[0].
    let mut script = None;
    for depth in 0..=5 {
        let meta = program.node.metadata()?;
        proc.creds.check_exec(&meta)?;
        readable &= proc
            .creds
            .check(&meta, crate::process::credentials::READ)
            .is_ok();
        let Some((interpreter, option)) = shebang(&*program.node)? else {
            break;
        };
        if depth == 5 {
            return Err(Errno::ELOOP);
        }
        // The interpreter could not open the script.
        let closed = |file| matches!(file, FileObject::File(file) if file.fd_cloexec);
        if by_fd && depth == 0 && thread.files.pin(dirfd).is_ok_and(closed) {
            return Err(Errno::ENOENT);
        }
        program = proc.interpreter(&interpreter, &proc.creds)?;
        args.splice(
            ..1,
            core::iter::once(interpreter.clone())
                .chain(option)
                .chain(core::iter::once(script.unwrap_or_else(|| filename.clone()))),
        );
        script = Some(interpreter);
    }

    // Only this immutable inode can start the authentication program
    // with effective UID 0. A disk copy, name or mode bit never suffices.
    // /sys is mounted read-only, so look below that view.
    let auth = matches!(
        underlying(&*program.node).downcast_ref::<crate::process::Embedded>(),
        Some(crate::process::Embedded::Auth)
    );
    let mut caps = thread.inner.lock().caps;
    let mut creds = proc.creds.clone();
    if auth {
        if !caps.no_new_privs
            && creds.user_ns.is_none()
            && program.mount.is_some()
            && !program.flag(NOSUID)
        {
            creds.uid.effective = 0;
        }
        envp.clear();
    }
    let space = thread.exec_space(&proc);
    let mut vm = space.lock();
    let name = split_path(&program.path)?.1.into();
    let cmdline = crate::process::Process::arguments(&args);
    let args = ExecArgs {
        filename,
        argv: args,
        envp,
    };
    let (stack_top, elf_entry, auxv) = Thread::create_memory(
        &program.node,
        &program.path,
        args,
        &mut vm,
        &creds,
        |path| proc.interpreter(path, &creds),
    )?;
    creds.uid.saved = creds.uid.effective;
    creds.gid.saved = creds.gid.effective;
    caps.exec(creds.local_ids(creds.uid, false), auth);
    proc.dumpable = readable
        && !auth
        && creds.uid.real == creds.uid.effective
        && creds.gid.real == creds.gid.effective;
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
        inner.caps = caps;
        if auth {
            inner.parent_death_signal = 0;
        }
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
    proc.name = name;
    proc.exe = Some(Arc::new(program));
    crate::fs::proc::PROC_FS.refresh(&proc);
    let should_close = proc
        .files
        .read()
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
    let caller = thread.id();
    let peers = thread.finish_exec(&mut proc, &space);
    proc.event_bus.lock().set(Event::PROCESS_EXEC);
    drop(vm);
    drop(proc);
    if !peers.is_empty() || caller != thread.id() {
        crate::process::reparent_thread_children(thread, Some(caller));
    }
    thread.cancel_peers(peers);
    thread.unpin();

    // Drop the old TLS bases and register contents, including the envp
    // pointer in RDX where the startup ABI expects a finalizer or NULL.
    let user = ctx.get_user_context();
    user.regs = Default::default();
    user.set_rip(elf_entry);
    user.set_rsp(stack_top);
    user.regs.rflags = Context::USER_RFLAGS;

    Ok(0)
}
