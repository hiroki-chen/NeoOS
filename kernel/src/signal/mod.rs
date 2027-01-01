//! Implements a Linux-like signal handling routine.
//!
//! Signals are standardized messages sent to a running program to trigger specific behavior, such as quitting or
//! error handling. They are a limited form of inter-process communication (IPC), typically used in Unix, Unix-like,
//! and other POSIX-compliant operating systems.
//!
//! A signal is an asynchronous notification sent to a process or to a specific thread within the same process to
//! notify it of an event.

use core::{fmt::Debug, mem::offset_of};

use alloc::sync::Arc;
use bitflags::bitflags;
use num_enum::FromPrimitive;

use crate::{
    arch::signal::SigContext,
    error::{Errno, KResult},
    process::{
        thread::{Thread, ThreadContext, THREAD_TABLE},
        Process,
    },
    sync::mutex::SpinLockNoInterrupt as Mutex,
    sys::PollEvents,
};

/// SIG_DFL specifies the default action for the particular signal. The default actions for various kinds of signals
/// are stated in Standard Signals.
pub const SIG_DFL: isize = 0;
/// SIG_IGN specifies that the signal should be ignored.
///
/// Your program generally should not ignore signals that represent serious events or that are normally used to request
/// termination. You cannot ignore the SIGKILL or SIGSTOP signals at all. You can ignore program error signals like SIGSEGV,
/// but ignoring the error won’t enable the program to continue executing meaningfully. Ignoring user requests such as
/// SIGINT, SIGQUIT, and SIGTSTP is unfriendly.
///
/// When you do not wish signals to be delivered during a certain part of the program, the thing to do is to block them,
/// not ignore them. See Blocking Signals.
pub const SIG_IGN: isize = 1;
/// error return from signal
pub const SIG_ERR: isize = -1;

/// Specifies a set of signals. Used when a thread is able to accept some signals but
/// avoids the boilerplate definitions.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Copy, Default)]
#[repr(C)]
pub struct SigSet(pub usize);

impl SigSet {
    pub fn new() -> Self {
        Self::default()
    }

    // Linux signal 1 occupies the least significant bit.
    fn add_signal(&mut self, signo: usize) {
        self.0 |= 1 << (signo - 1);
    }

    pub(crate) fn contains(&self, signo: usize) -> bool {
        self.0 & (1 << (signo - 1)) != 0
    }

    pub fn blockable(self) -> Self {
        let unmaskable =
            (1 << (Signal::SIGKILL as usize - 1)) | (1 << (Signal::SIGSTOP as usize - 1));
        Self(self.0 & !unmaskable)
    }
}

/// Signals
#[derive(Debug, PartialEq, Eq, Clone, Copy, FromPrimitive)]
#[repr(u64)]
pub enum Signal {
    SIGHUP = 1,
    SIGINT = 2,
    SIGQUIT = 3,
    SIGILL = 4,
    SIGTRAP = 5,
    SIGABRT = 6,
    SIGBUS = 7,
    SIGFPE = 8,
    SIGKILL = 9,
    SIGUSR1 = 10,
    SIGSEGV = 11,
    SIGUSR2 = 12,
    SIGPIPE = 13,
    SIGALRM = 14,
    SIGTERM = 15,
    SIGSTKFLT = 16,
    SIGCHLD = 17,
    SIGCONT = 18,
    SIGSTOP = 19,
    SIGTSTP = 20,
    SIGTTIN = 21,
    SIGTTOU = 22,
    SIGURG = 23,
    SIGXCPU = 24,
    SIGXFSZ = 25,
    SIGVTALRM = 26,
    SIGPROF = 27,
    SIGWINCH = 28,
    SIGIO = 29,
    SIGPWR = 30,
    SIGSYS = 31,
    SIGRTMIN = 32,
    SIGRTMAX = 64,

    #[num_enum(default)]
    SIGUNKNOWN = 0,
}

bitflags! {
    pub struct StackFlag: u32 {
      const ONSTACK = 0b0001;
      const DISABLE = 0b0010;
      const AUTODISARM = 0x80000000;
    }
}

bitflags! {
    #[derive(Default)]
    pub struct SignalActionFlags : usize {
        const NOCLDSTOP = 1;
        const NOCLDWAIT = 2;
        const SIGINFO = 4;
        const ONSTACK = 0x08000000;
        const RESTART = 0x10000000;
        const NODEFER = 0x40000000;
        const RESETHAND = 0x80000000;
        const RESTORER = 0x04000000;
    }
}

/// The signal stack.
#[derive(Debug, Clone)]
#[repr(C)]
pub struct SigStack {
    sp: usize,
    flags: u32,
    _pad: u32,
    size: usize,
}

#[derive(Clone)]
#[repr(C, align(8))]
pub struct SiFields {
    pub pid: i32,
    pub uid: u32,
    pub status: i32,
    reserved: [u8; 100],
}

impl Default for SiFields {
    fn default() -> Self {
        Self {
            pid: 0,
            uid: 0,
            status: 0,
            reserved: [0; 100],
        }
    }
}

// The x86-64 siginfo_t header consists of three ints followed by padding.
#[derive(Clone)]
#[repr(C)]
pub struct SigInfo {
    pub signo: i32,
    pub errno: i32,
    pub code: i32,
    _pad: i32,
    pub sifields: SiFields,
}

pub const SI_TIMER: i32 = -2;

impl SigInfo {
    // Linux signalfd_siginfo is a flat 128-byte record, unlike siginfo_t.
    pub(crate) fn write_signalfd(&self, buf: &mut [u8]) {
        buf.fill(0);
        buf[0..4].copy_from_slice(&self.signo.to_ne_bytes());
        buf[4..8].copy_from_slice(&self.errno.to_ne_bytes());
        buf[8..12].copy_from_slice(&self.code.to_ne_bytes());
        let fields = &self.sifields;
        if self.code == SI_TIMER {
            buf[24..28].copy_from_slice(&fields.pid.to_ne_bytes());
            buf[32..36].copy_from_slice(&fields.uid.to_ne_bytes());
            buf[44..48].copy_from_slice(&fields.status.to_ne_bytes());
            buf[48..52].copy_from_slice(&fields.status.to_ne_bytes());
            buf[52..56].copy_from_slice(&fields.reserved[..4]);
        } else {
            buf[12..16].copy_from_slice(&fields.pid.to_ne_bytes());
            buf[16..20].copy_from_slice(&fields.uid.to_ne_bytes());
            buf[40..44].copy_from_slice(&fields.status.to_ne_bytes());
        }
    }

    // For SI_TIMER the siginfo union contains timerid, overrun and sigval.
    pub fn timer(signo: i32, id: i32, value: u64, overrun: u32) -> Self {
        let mut info = Self::new(signo, SI_TIMER);
        info.sifields.pid = id;
        info.sifields.uid = overrun;
        info.sifields.status = value as i32;
        info.sifields.reserved[..4].copy_from_slice(&(value >> 32).to_ne_bytes()[..4]);
        info
    }

    pub fn new(signo: i32, code: i32) -> Self {
        Self {
            signo,
            code,
            errno: 0,
            _pad: 0,
            sifields: SiFields::default(),
        }
    }
}

const _: () = assert!(core::mem::size_of::<SigInfo>() == 128);

impl Debug for SigInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigInfo")
            .field("signo", &self.signo)
            .field("code", &self.code)
            .field("errno", &self.errno)
            .finish()
    }
}

#[derive(Debug, Default, Clone, Copy)]
#[repr(C)]
pub struct SigAction {
    /// Should be a function pointer. E.g., `typedef void __signalfn_t(int);`
    pub sa_handler: isize,
    pub sa_flags: SignalActionFlags,
    pub sa_restorer: usize,
    pub sa_mask: SigSet,
}

/// See <https://elixir.bootlin.com/linux/latest/source/include/uapi/asm-generic/ucontext.h#L5>
#[repr(C)]
pub struct SigUcontext {
    pub uc_flags: usize,
    /// The original one should be like `SigUcontext* uc_link`, but we avoid using raw pointers due to safety reasons.
    /// Do not use smart pointers because we need to produce `repr(C)`.
    pub uc_link: usize,
    pub uc_stack: SigStack,
    pub uc_context: SigContext,
    pub uc_mask: SigSet,
}

/// x86-64 rt_sigframe. The user's restorer invokes rt_sigreturn after ret.
#[repr(C)]
pub struct SigFrame {
    pub pretcode: u64,
    pub ucontext: SigUcontext,
    pub info: SigInfo,
}

/// Keep the original registers and FPU state in kernel memory. A handler
/// cannot supply privileged flags or a noncanonical sysret target.
#[derive(Clone)]
pub struct SavedSignal {
    pub sp: u64,
    pub context: ThreadContext,
    pub mask: SigSet,
    pub stack: SigStack,
}

impl Default for SigStack {
    fn default() -> Self {
        Self {
            sp: 0,
            _pad: 0,
            size: 0,
            flags: StackFlag::DISABLE.bits,
        }
    }
}

impl SigStack {
    pub fn validate(mut self) -> KResult<Self> {
        const MINSIGSTKSZ: usize = 2048;
        match self.flags & !StackFlag::AUTODISARM.bits() {
            f if f == StackFlag::DISABLE.bits() => return Ok(Self::default()),
            0 => {}
            _ => return Err(Errno::EINVAL),
        }
        if self.size < MINSIGSTKSZ {
            return Err(Errno::ENOMEM);
        }
        if !crate::memory::check_within_user(self.sp as u64, self.size) {
            return Err(Errno::EFAULT);
        }
        self._pad = 0;
        Ok(self)
    }

    // Derive SS_ONSTACK from the interrupted SP, including after siglongjmp.
    pub fn at_sp(&self, sp: u64) -> Self {
        let mut stack = self.clone();
        if self.sp < sp as usize && sp as usize - self.sp <= self.size {
            stack.flags |= StackFlag::ONSTACK.bits();
        }
        stack
    }

    pub fn on_stack(&self) -> bool {
        self.flags & StackFlag::ONSTACK.bits() != 0
    }
}

pub fn ignored(signo: usize, action: SigAction) -> bool {
    action.sa_handler == SIG_IGN
        || (action.sa_handler == SIG_DFL
            && matches!(
                Signal::from(signo as u64),
                Signal::SIGCHLD | Signal::SIGCONT | Signal::SIGURG | Signal::SIGWINCH
            ))
}

fn pending(process: &Process, thread: &Thread) -> Option<usize> {
    if process.sig_queue.is_empty() {
        return None;
    }
    let mask = thread.inner.lock().sigmask;
    process.sig_queue.iter().position(|(info, dest)| {
        (*dest == -1 || *dest as u64 == thread.id()) && !mask.contains(info.signo as usize)
    })
}

pub fn pending_action(thread: &Thread) -> Option<SigAction> {
    let process = thread.parent.lock();
    let index = pending(&process, thread)?;
    Some(process.actions[process.sig_queue[index].0.signo as usize])
}

fn is_stop(signo: i32) -> bool {
    matches!(
        Signal::from(signo as u64),
        Signal::SIGSTOP | Signal::SIGTSTP | Signal::SIGTTIN | Signal::SIGTTOU
    )
}

/// Park without dropping a suspended system call. In particular, a stopped
/// read must not consume keystrokes intended for the shell.
pub fn poll_running(thread: &Thread, cx: &mut core::task::Context<'_>) -> core::task::Poll<()> {
    let mut process = thread.parent.lock();
    if !process.held() {
        if let Some(index) = pending(&process, thread) {
            let signo = process.sig_queue[index].0.signo;
            if is_stop(signo) && process.actions[signo as usize].sa_handler == SIG_DFL {
                process.sig_queue.remove(index);
                process.stop(signo);
            }
        }
    }
    if process.held() {
        thread.inner.lock().signal_waker = Some(cx.waker().clone());
        core::task::Poll::Pending
    } else {
        core::task::Poll::Ready(())
    }
}

/// Deliver a synchronous CPU fault on the faulting thread's next return.
/// Ignoring or blocking it would just retry the same instruction forever.
/// The current thread is running, so it needs no wakeup.
pub fn force_fault(thread: &Thread, signal: Signal) {
    let signo = signal as usize;
    let mut process = thread.parent.lock();
    let mut inner = thread.inner.lock();
    if inner.sigmask.contains(signo) || ignored(signo, process.actions[signo]) {
        inner.sigmask.0 &= !(1 << (signo - 1));
        process.actions[signo] = SigAction::default();
    }
    const SI_KERNEL: i32 = 128;
    process.execution.invalidate_syscalls();
    process
        .sig_queue
        .push_front((SigInfo::new(signo as i32, SI_KERNEL), thread.id() as i64));
}

/// Queue a process-directed (-1) or thread-directed signal. A blocked
/// signal stays pending until the target unblocks it.
pub fn send_signal(target: Arc<Mutex<Process>>, dest: i64, info: SigInfo) {
    send_signal_locked(&mut target.lock(), dest, info)
}

/// User-initiated delivery holds the target lock from authorization through enqueue.
pub fn send_signal_locked(process: &mut Process, dest: i64, info: SigInfo) {
    let signo = info.signo as usize;
    if !(1..=64).contains(&signo) || process.exited() {
        return;
    }
    // Keep the console supervisor alive against unhandled user signals.
    // Explicit handlers (including BusyBox power requests) still run.
    if process.process_id == crate::process::INIT_PID
        && (info.sifields.pid != 0 || info.code == 128)
        && process.actions[signo].sa_handler == SIG_DFL
    {
        return;
    }
    let mut resumed = false;
    if signo == Signal::SIGCONT as usize {
        process.sig_queue.retain(|(s, _)| !is_stop(s.signo));
        resumed = process.stopped;
        process.resume();
    } else if is_stop(info.signo) {
        process
            .sig_queue
            .retain(|(s, _)| s.signo != Signal::SIGCONT as i32);
    } else if signo == Signal::SIGKILL as usize {
        process.stopped = false;
        process.frozen = false;
    }
    // A blocked signal can be consumed via signalfd even when the default
    // disposition would ignore it. SIGCHLD may arrive before signalfd().
    let blocked = || {
        let table = THREAD_TABLE.read();
        process
            .threads
            .iter()
            .filter(|&&tid| dest == -1 || tid == dest as u64)
            .all(|tid| {
                table
                    .get(tid)
                    .is_some_and(|t| t.inner.lock().sigmask.contains(signo))
            })
    };
    let queue = (!ignored(signo, process.actions[signo]) || blocked())
        && !process.sig_queue.iter().any(|(old, tid)| {
            old.signo == info.signo && *tid == dest && old.code != SI_TIMER && info.code != SI_TIMER
        });
    if queue {
        process.execution.invalidate_syscalls();
        if signo == Signal::SIGKILL as usize {
            process.sig_queue.push_front((info, dest));
        } else {
            process.sig_queue.push_back((info, dest));
        }
        let woken = process.signal_pollers.lock().take(PollEvents::IN);
        drop(woken);
    } else if !resumed {
        return;
    }
    for &tid in &process.threads {
        if !resumed && dest != -1 && tid != dest as u64 {
            continue;
        }
        let thread = THREAD_TABLE.read().get(&tid).cloned();
        if let Some(thread) = thread {
            let inner = thread.inner.lock();
            if resumed || !inner.sigmask.contains(signo) {
                if let Some(waker) = &inner.signal_waker {
                    waker.wake_by_ref();
                }
            }
        }
    }
}

impl Process {
    pub(crate) fn dequeue_signal(&mut self, index: usize) -> SigInfo {
        let (info, _) = self.sig_queue.remove(index).unwrap();
        if info.code == SI_TIMER {
            self.timers.delivered(info.sifields.pid, info.sifields.uid);
        }
        info
    }
}

/// Deliver one signal on return to user mode. The next trap observes the
/// handler's mask, including the current signal unless SA_NODEFER is set.
pub fn handle_signal(thread: &Arc<Thread>, ctx: &mut ThreadContext) -> bool {
    let mut process = thread.parent.lock();
    if process.exited() {
        return true;
    }
    // Signals other than SIGKILL wait until the process is thawed.
    if process.frozen {
        return false;
    }
    let Some(index) = pending(&process, thread) else {
        return false;
    };
    let info = process.dequeue_signal(index);
    let signo = info.signo as usize;
    let action = process.actions[signo];
    if ignored(signo, action) {
        return false;
    }
    if action.sa_handler == SIG_DFL {
        if is_stop(info.signo) {
            process.stop(info.signo);
            return false;
        }
        drop(process);
        crate::process::exit_process(thread, info.signo);
        return true;
    }
    if action.sa_flags.contains(SignalActionFlags::RESETHAND) {
        process.actions[signo] = SigAction::default();
    }
    if install_handler(thread, ctx, action, info).is_none() {
        drop(process);
        crate::process::exit_process(thread, Signal::SIGSEGV as i32);
        return true;
    }
    false
}

fn install_handler(
    thread: &Thread,
    ctx: &mut ThreadContext,
    action: SigAction,
    info: SigInfo,
) -> Option<()> {
    // The user stack is NX. x86-64 libc supplies its own restorer trampoline.
    if !action.sa_flags.contains(SignalActionFlags::RESTORER)
        || action.sa_restorer == 0
        || action.sa_restorer >= 1 << 47
        || action.sa_handler as usize >= 1 << 47
    {
        return None;
    }
    let (mask, stack) = {
        let mut inner = thread.inner.lock();
        let mask = inner.suspend_mask.take().unwrap_or(inner.sigmask);
        (mask, inner.sigaltstack.clone())
    };
    let user = ctx.get_user_context();
    let current = stack.at_sp(user.get_rsp());
    let flags = StackFlag::from_bits_truncate(current.flags);
    let alternate = action.sa_flags.contains(SignalActionFlags::ONSTACK)
        && !flags.intersects(StackFlag::DISABLE | StackFlag::ONSTACK);
    // Keep the interrupted code's red zone intact and align as for a call.
    let top = if alternate {
        stack.sp.checked_add(stack.size)? as u64
    } else {
        user.get_rsp().checked_sub(128)?
    };
    let sp = (top.checked_sub(core::mem::size_of::<SigFrame>() as u64)? & !15).checked_sub(8)?;
    if (alternate || current.on_stack()) && sp < stack.sp as u64 {
        return None;
    }
    let signo = info.signo as usize;
    let frame = SigFrame {
        pretcode: action.sa_restorer as u64,
        ucontext: SigUcontext {
            uc_flags: 0,
            uc_link: 0,
            uc_stack: current,
            uc_context: SigContext::from_uctx(user),
            uc_mask: mask,
        },
        info,
    };
    let dest = thread.vm().lock().get_mut_ptr::<SigFrame>(sp).ok()?;
    unsafe {
        dest.write(frame).ok()?;
    }
    let mut inner = thread.inner.lock();
    // siglongjmp can discard a handler without passing through sigreturn.
    if !alternate {
        while inner
            .saved_signals
            .last()
            .is_some_and(|saved| saved.sp <= sp)
        {
            inner.saved_signals.pop();
        }
    }
    inner.saved_signals.push(SavedSignal {
        sp,
        context: ctx.clone(),
        mask,
        stack,
    });
    if alternate && flags.contains(StackFlag::AUTODISARM) {
        inner.sigaltstack = SigStack::default();
    }
    if !action.sa_flags.contains(SignalActionFlags::NODEFER) {
        inner.sigmask.add_signal(signo);
    }
    inner.sigmask.0 |= action.sa_mask.blockable().0;
    let user = ctx.get_user_context();
    user.set_rsp(sp);
    user.set_rip(action.sa_handler as u64);
    user.regs.rdi = signo as u64;
    user.regs.rsi = sp + offset_of!(SigFrame, info) as u64;
    user.regs.rdx = sp + offset_of!(SigFrame, ucontext) as u64;
    user.regs.rax = 0;
    user.regs.rflags &= !(1 << 10); // System V ABI requires DF clear.
    Some(())
}
