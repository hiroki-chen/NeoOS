//!  An executing program consists of a collection of native OS threads, each with their
//! own stack and local state. Threads can be named, and provide some built-in support for
//! low-level synchronization.
//!
//! Communication between threads can be done through signals, shared memory, along with
//! other forms of thread synchronization and shared-memory data structures. In particular,
//! types that are guaranteed to be threadsafe are easily shared between threads using the
//! atomically-reference-counted container, Arc.

use core::{
    fmt::Debug,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    task::Waker,
    time::Duration,
};

use crate::vfs::{Inode, Opened};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    string::String,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use spin::RwLock;

use crate::{
    arch::{
        cpu::{cpu_id, FpState, MAX_CPU_NUM},
        interrupt::{dispatcher::trap_dispatcher_user, Context},
        mm::paging::KernelPageTable,
        pit::countdown,
        PAGE_SIZE,
    },
    elf::{ElfFile, ElfRole},
    error::{Errno, KResult},
    fs::{
        devfs::tty::TTY,
        file::{File, FileObject, FileOpenOption, OpenFile},
        ROOT_INODE,
    },
    memory::{KernelFrameAllocator, USER_STACK_SIZE, USER_STACK_START},
    mm::{
        callback::{Backing, SystemArenaCallback, UserArenaCallback},
        space::VmSpace,
        Arena, ArenaFlags, ArenaType, FutureWithPageTable, MemoryManager,
    },
    process::ld::{ExecArgs, AT_EGID, AT_EUID, AT_GID, AT_SECURE, AT_UID},
    signal::{handle_signal, SavedSignal, SigAction, SigSet, SigStack},
    sync::{mutex::SpinLockNoInterrupt as Mutex, RcuLock},
};

use super::{
    capabilities::Capabilities,
    event::EventBus,
    execution::Execution,
    ld::InitInfo,
    poller::Pollers,
    register,
    scheduler::{Task, SCHEDULER},
    Process, Yield,
};

// For testing. pid_t is a *signed* integer. So we do not want to make it overflow to negative.
const DEBUG_THREAD_ID: u64 = 0xbeef;
const DEBUG_PROC_ID: u64 = 0xdead;

/// A naked function that is used to test if ring switch works. If it works, this function would trigger general
/// protection fault (0xd) indicating that `hlt` is privileged instruction so that the user-level application is
/// expected to abort immediately.
///
/// Since we haven't implemented filesystem, we cannot load the program from the filesystem. So, the solution for
/// the time being is, to simply load the instruction from the memory and make that memory user-accessible.
#[unsafe(naked)]
#[allow(unused)]
unsafe extern "C" fn __debug_thread_invalid() {
    core::arch::naked_asm!("hlt")
}

#[unsafe(naked)]
#[allow(unused)]
unsafe extern "C" fn __debug_thread() {
    core::arch::naked_asm!("int3; lea rax, [rip]; jmp rax")
}

/// An enum representing the state of a thread.
///
/// This enum has five variants: `RUNNING`, `WAITING`, `SLEEPING`, `STOPPED`, and `ZOMBIE`.
///
/// # Examples
///
/// ```
/// # use kernel::process::thread::ThreadState;
/// let state = ThreadState::RUNNING;
/// println!("The thread is currently {:?}", state);
/// ```
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ThreadState {
    /// The thread is currently being executed by the processor.
    RUNNING,
    /// The thread is waiting for a resource or event to become available.
    WAITING,
    /// The thread is sleeping for a specified amount of time.
    SLEEPING,
    /// The thread has been stopped by a signal or other external event.
    STOPPED,
    /// The thread has terminated but its parent process has not yet waited on it.
    ZOMBIE,
}

pub type AddressSpace = Arc<VmSpace>;

struct VmBinding {
    space: AddressSpace,
    borrowed: bool,
}

pub struct Thread {
    pub pid_ns: super::namespace::PidNamespace,
    /// A non-leader that execs takes over the thread group leader's TID.
    id: AtomicU64,
    /// The parent process.
    pub parent: Arc<Mutex<Process>>,
    pub(crate) files: Arc<super::fd::FdTable>,
    /// The inner thread context.
    pub inner: Arc<Mutex<ThreadInner>>,
    /// The page fault handler cannot acquire the process lock. Keep a
    /// separate reference which can be switched on a vfork child's exec.
    vm: RcuLock<VmBinding>,
    pub(crate) execution: Arc<Execution>,
    /// A blocked wait follows its registration across FUTEX_REQUEUE.
    pub(crate) futex_bucket: Arc<AtomicUsize>,
    pub(crate) retired: AtomicBool,
    cpu: Arc<AtomicUsize>,
    /// Need schedule?
    pub need_schedule: bool,
}

/// Allocate distinct IDs even if multiple CPUs fork before either child
/// reaches the process table. Skip occupied IDs when the counter wraps.
fn find_available_tid() -> KResult<u64> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let processes = super::KERNEL_PROCESS_LIST.read();
    let threads = THREAD_TABLE.read();
    for _ in 0..=processes.len() + threads.len() {
        let id = NEXT.update(Ordering::Relaxed, Ordering::Relaxed, |id| {
            if id == i32::MAX as u64 {
                2
            } else {
                id + 1
            }
        });
        if !threads.contains_key(&id) && !processes.contains_key(&id) {
            return Ok(id);
        }
    }
    Err(Errno::EBUSY)
}

/// Put the current core into sleeping state and wake it up after `duration` time.
///
/// Note, however, that this operation can be interrupted by, e.g., a syscall. The target of this function is to ensure
/// a sleep in the current thread, but not the whole system; the current thread cannot make the system suspend.
pub fn sleep(duration: Duration) {
    // The granularity is 10 ms.
    const TIME_SLICE: u128 = 10_000;

    let mut cnt = (duration.as_millis() / TIME_SLICE).min(u64::MAX as u128) as u64;
    while cnt != 0 {
        countdown(TIME_SLICE as _);
        cnt -= 1;
    }
}

impl Thread {
    pub fn id(&self) -> u64 {
        self.id.load(Ordering::Relaxed)
    }

    pub fn capable(&self, capability: u64) -> bool {
        let caps = self.inner.lock().caps;
        !caps.scoped && caps.effective & capability != 0
    }

    pub fn vm(&self) -> AddressSpace {
        // Only pin the binding for the Arc clone, never for the VM lock.
        self.vm.read().space.clone()
    }

    pub(crate) fn borrows_vm(&self) -> bool {
        self.vm.read().borrowed
    }

    /// Suspended peers can hold buffers from the old image until their
    /// syscalls are dropped. A vfork parent still owns its image as well.
    pub fn exec_space(&self, process: &Process) -> AddressSpace {
        let binding = self.vm.read();
        if binding.borrowed || process.threads.len() > 1 {
            drop(binding);
            Arc::new(VmSpace::new(MemoryManager::new(false)))
        } else {
            binding.space.clone()
        }
    }

    /// Commit after all fallible loading succeeds. The execution turn
    /// excludes other syscalls, and the caller has stopped remote users.
    /// Collect peers here but drop their futures outside process locks.
    pub fn finish_exec(&self, process: &mut Process, space: &AddressSpace) -> Vec<Arc<Thread>> {
        let mut peers = Vec::new();
        let tid = self.id();
        let pid = process.process_id;
        process.cgroup.uncharge(process.threads.len() - 1);
        if process.threads.len() > 1 || tid != pid {
            let mut table = THREAD_TABLE.write();
            for id in process.threads.drain(..) {
                if id != pid {
                    self.pid_ns.remove(id);
                }
                if id != tid {
                    peers.push(table.remove(&id).expect("registered sibling"));
                }
            }
            if tid != pid {
                let caller = table.remove(&tid).expect("registered exec caller");
                self.id.store(pid, Ordering::Relaxed);
                table.insert(pid, caller);
            }
            process.threads.push(pid);
            // Discard signals for the previous leader before reusing its TID.
            process.sig_queue.retain_mut(|(_, dest)| {
                if *dest == tid as i64 {
                    *dest = pid as i64;
                    true
                } else {
                    *dest == -1
                }
            });
        }
        if !Arc::ptr_eq(&process.vm, space) {
            let borrowed = self.vm.read().borrowed;
            process.vm = space.clone();
            self.vm.replace(VmBinding {
                space: space.clone(),
                borrowed: false,
            });
            // Readers never acquire process or address-space locks while pinned.
            self.vm.synchronize();
            if borrowed {
                if let Some(cpu) = super::scheduler::claim_idle_cpu() {
                    self.cpu.store(cpu, Ordering::Release);
                }
            }
        }
        peers
    }

    /// A vfork child may leave its parent's CPU after a successful exec.
    pub(crate) fn unpin(&self) {
        let task = self.inner.lock().task.upgrade();
        if let Some(task) = task {
            task.pin(false);
        }
    }

    pub(crate) fn cancel_peers(&self, peers: Vec<Arc<Thread>>) {
        if peers.is_empty() {
            return;
        }
        for peer in &peers {
            peer.retired.store(true, Ordering::Release);
        }
        // No new user entries are possible. A sibling returning from a
        // trap must be allowed to finish its poll before we join it.
        self.execution.outside(|| {
            for peer in peers {
                let task = peer.inner.lock().task.upgrade();
                if let Some(task) = task {
                    task.cancel();
                }
            }
        });
    }

    /// Prepares the user stack. Returns the stack top.
    ///
    /// The initial stack should contain the arguments as well as some necessary environment variables. One can
    /// easily use gdb to check the top of the user stack, or simply execute the following command.
    ///
    /// ```sh
    /// $ cat /proc/self/map
    ///
    /// 7fded5a5e000-7fded5a5f000 rw-p 00000000 00:00 0
    /// 7ffdbec15000-7ffdbec36000 rw-p 00000000 00:00 0                          [stack]
    /// 7ffdbed9b000-7ffdbed9e000 r--p 00000000 00:00 0                          [vvar]
    /// 7ffdbed9e000-7ffdbed9f000 r-xp 00000000 00:00 0                          [vdso]
    /// ```
    fn prepare_user_stack(vm: &mut MemoryManager<KernelPageTable>, init: &InitInfo) -> usize {
        let sp = init.stack_pointer();
        let mapped_start = sp & !(PAGE_SIZE - 1);
        let flags = ArenaFlags {
            user_accessible: true,
            non_executable: true,
            writable: true,
            mmio: 0,
        };

        // Leave the unused portion of the stack demand-zero. Only the
        // initial argument pages need physical frames before user entry.
        let stack = USER_STACK_START as u64..mapped_start as u64;
        vm.add(Arena {
            range: stack.clone(),
            flags: flags.clone(),
            backing: Backing::Anonymous(UserArenaCallback::new(KernelFrameAllocator, stack)),
            ty: ArenaType::Stack,
            name: "[stack]".into(),
        });
        vm.add(Arena {
            range: mapped_start as u64..(USER_STACK_START + USER_STACK_SIZE) as u64,
            flags,
            backing: Backing::System(SystemArenaCallback::new(KernelFrameAllocator)),
            ty: ArenaType::Stack,
            name: "[stack]".into(),
        });

        // All pages written by the kernel are present before switching CR3.
        unsafe { vm.with(|| init.write()) };
        sp
    }

    /// Activates this thread and registers it to the global thread table `THREAD_TABLE`.
    pub fn register(mut self) -> KResult<Arc<Self>> {
        let id = match self.id() {
            0 => find_available_tid()?,
            id => id,
        };
        *self.id.get_mut() = id;
        let arced_self = Arc::new(self);
        THREAD_TABLE.write().insert(id, arced_self.clone());

        Ok(arced_self)
    }

    /// Start a peer in the same process with its own register state and signal mask.
    pub fn clone_thread(
        &self,
        context: ThreadContext,
        parent_tid: Option<u64>,
        clear_child_tid: u64,
    ) -> KResult<Arc<Self>> {
        // A new thread could otherwise retain the borrowed image after exec.
        if self.vm.read().borrowed {
            return Err(Errno::EBUSY);
        }
        let id = find_available_tid()?;
        let local_tid = self.pid_ns.insert(id)?;
        if let Some(addr) = parent_tid {
            if let Err(e) = crate::syscall::write_user_record(self, addr, local_tid as u32) {
                self.pid_ns.remove(id);
                return Err(e);
            }
        }
        let mut process = self.parent.lock();
        let charge = process.cgroup.charge().inspect_err(|_| {
            self.pid_ns.remove(id);
        })?;
        let (sigmask, caps, filters) = {
            let inner = self.inner.lock();
            (inner.sigmask, inner.caps, inner.filters.clone())
        };
        let child = Self {
            pid_ns: self.pid_ns.clone(),
            id: id.into(),
            parent: self.parent.clone(),
            files: self.files.clone(),
            inner: Arc::new(Mutex::new(ThreadInner {
                sigmask,
                caps,
                filters,
                thread_context: Some(context),
                clear_child_tid,
                ..Default::default()
            })),
            retired: AtomicBool::new(false),
            futex_bucket: Default::default(),
            execution: self.execution.clone(),
            vm: RcuLock::new(VmBinding {
                space: self.vm(),
                borrowed: false,
            }),
            cpu: Arc::new(AtomicUsize::new(process.workers.claim())),
            need_schedule: false,
        };
        let child = child.register()?;
        process.threads.push(id);
        charge.commit();
        Ok(child)
    }

    /// Forks this thread.
    pub fn fork(&self, context: &Context, vfork: bool) -> KResult<Arc<Self>> {
        self.fork_with_namespaces(context, vfork, 0)
    }

    pub(crate) fn fork_with_namespaces(
        &self,
        context: &Context,
        vfork: bool,
        flags: u64,
    ) -> KResult<Arc<Self>> {
        let mut ctx = context.clone();
        ctx.regs.rax = 0;

        let id = find_available_tid()?;
        self.execution.quiesce();
        let mut lock = self.parent.lock();
        if lock.killed() {
            return Err(Errno::EINTR);
        }
        let charge = lock.cgroup.charge()?;
        let mut creds = lock.creds.clone();
        let mut caps = self.inner.lock().caps;
        let filters = self.inner.lock().filters.clone();
        creds.enter_namespaces(&mut caps, flags, &lock.cgroup)?;
        if flags & super::namespace::NEWPID != 0 {
            if self.pid_ns.isolated() {
                return Err(Errno::EOPNOTSUPP);
            }
            creds.pid_ns = super::namespace::PidNamespace::new(id);
        }
        let pid_ns = creds.pid_ns.clone();
        pid_ns.insert(id)?;
        // Only a suspended single-threaded parent can lend its image.
        // Other forks get their own mappings with lazy private pages.
        let borrow = vfork && lock.threads.len() == 1;
        let vm = if borrow {
            lock.vm.clone()
        } else {
            Arc::new(VmSpace::new(lock.vm.lock().clone()))
        };
        let execution = Arc::new(Execution::default());
        let files = Arc::new(self.files.fork());
        let forked_process = Arc::new(Mutex::new(Process {
            process_id: id,
            execution: execution.clone(),
            process_group_id: lock.process_group_id,
            session: lock.session.clone(),
            detached: lock.detached,
            execed: false,
            creds,
            dumpable: lock.dumpable,
            cpu: Default::default(),
            workers: Default::default(),
            real_timer: None,
            timers: Default::default(),
            threads: Vec::new(),
            vm: vm.clone(),
            exe: lock.exe.clone(),
            cmdline: lock.cmdline.clone(),
            auxv: lock.auxv.clone(),
            start_ticks: super::usage::uptime_ticks(),
            cwd: lock.cwd.clone(),
            umask: lock.umask,
            limits: lock.limits,
            files: files.clone(),
            wait_status: 0,
            stopped: false,
            frozen: false,
            cgroup: Default::default(),
            job_status: None,
            name: lock.name.clone(),
            event_bus: EventBus::new(),
            parent: (lock.process_id, Arc::downgrade(&self.parent)),
            parent_tid: self.id(),
            child_subreaper: false,
            exiting: false,
            children: Vec::new(),
            child_pollers: Pollers::new(),
            sig_queue: VecDeque::new(),
            signal_pollers: Mutex::new(Pollers::new()),
            actions: lock.actions,
        }));

        register(&forked_process, id);

        let (sigmask, sigaltstack, saved_signals) = {
            let inner = self.inner.lock();
            (
                inner.sigmask,
                inner.sigaltstack.clone(),
                inner.saved_signals.clone(),
            )
        };
        let thread = Thread {
            pid_ns,
            id: id.into(),
            parent: forked_process,
            files,
            inner: Arc::new(Mutex::new(ThreadInner {
                task: Weak::new(),
                sigmask,
                saved_signals,
                signal_waker: None,
                suspend_mask: None,
                thread_context: Some(ThreadContext {
                    user_context: Box::new(ctx),
                    fp_state: Box::new(FpState::new()),
                    last_wait_woken: false,
                }),
                sigaltstack,
                caps,
                filters,
                parent_death_signal: 0,
                // A forked process has its own address space and TID.
                clear_child_tid: 0,
            })),
            retired: AtomicBool::new(false),
            futex_bucket: Default::default(),
            execution,
            vm: RcuLock::new(VmBinding {
                space: vm,
                borrowed: borrow,
            }),
            // Ordinary fork owns a new page table and may run immediately
            // on another CPU. Keep vfork on the parent CPU until exec.
            cpu: Arc::new(AtomicUsize::new(if vfork {
                cpu_id()
            } else {
                super::scheduler::claim_idle_cpu().unwrap_or_else(cpu_id)
            })),
            need_schedule: false,
        }
        .register()
        .unwrap();

        {
            let mut child = thread.parent.lock();
            child.threads.push(id);
            charge.join(&mut child);
        }
        lock.children
            .push((thread.id(), Arc::downgrade(&thread.parent)));

        Ok(thread)
    }

    pub fn take(&self) -> ThreadContext {
        self.inner.lock().thread_context.take().unwrap()
    }

    pub fn restore(&self, ctx: ThreadContext) {
        self.inner.lock().thread_context.replace(ctx);
    }

    /// Prepare the main image, optional ELF interpreter and entry stack.
    /// Resolve PT_INTERP with the same cwd and credentials as execve.
    pub(crate) fn create_memory(
        inode: &Arc<dyn Inode>,
        name: &str,
        args: ExecArgs,
        vm: &mut MemoryManager<KernelPageTable>,
        creds: &super::credentials::Credentials,
        resolve: impl FnOnce(&str) -> KResult<Opened>,
    ) -> KResult<(u64, u64, Arc<[u8]>)> {
        let elf = ElfFile::load(inode, creds, ElfRole::Program)?;
        let interpreter = if let Some(path) = &elf.interpreter {
            let ld = resolve(path)?;
            let loader = ElfFile::load(&ld.node, creds, ElfRole::Interpreter)?;
            if loader.range.start < elf.range.end && elf.range.start < loader.range.end {
                return Err(Errno::ENOMEM);
            }
            Some((String::from(&*ld.path), loader))
        } else {
            None
        };

        // The loader starts at RIP, but AT_ENTRY and AT_PHDR describe the
        // main program so the loader can relocate it and transfer control.
        let (entry, base) = match &interpreter {
            Some((_, loader)) => (loader.entry, loader.bias),
            None => (elf.entry, 0),
        };
        let mut auxv = elf.get_auxv(base);
        let (uid, gid) = (
            creds.local_ids(creds.uid, false),
            creds.local_ids(creds.gid, true),
        );
        auxv.insert(AT_UID, uid.real as usize);
        auxv.insert(AT_EUID, uid.effective as usize);
        auxv.insert(AT_GID, gid.real as usize);
        auxv.insert(AT_EGID, gid.effective as usize);
        auxv.insert(
            AT_SECURE,
            usize::from(uid.real != uid.effective || gid.real != gid.effective),
        );

        // Finish all fallible work before replacing the old address space.
        let init = InitInfo::new(args, auxv)?;
        vm.clear();
        elf.map(vm, name);
        if let Some((path, loader)) = interpreter {
            loader.map(vm, &path);
        }
        vm.set_heap_end(elf.heap_start());
        vm.set_reserved();

        Ok((Self::prepare_user_stack(vm, &init) as u64, entry, init.auxv))
    }

    pub fn create(
        inode: &Arc<dyn Inode>,
        path: &str,
        name: &str,
        args: Vec<String>,
        envp: Vec<String>,
    ) -> KResult<Arc<Thread>> {
        let cmdline = Process::arguments(&args);
        let mut vm: MemoryManager<KernelPageTable> = MemoryManager::new(false);
        let creds = Default::default();
        let args = ExecArgs {
            filename: path.into(),
            argv: args,
            envp,
        };
        let (stack_top, elf_entry, auxv) =
            Self::create_memory(inode, name, args, &mut vm, &creds, |path| {
                let tree = crate::fs::initial_mounts().tree.read();
                tree.walk(ROOT_INODE.clone(), "", path, true, &|_| Ok(()), &|_| Ok(()))
                    .map(Opened::from)
            })?;
        let vm = Arc::new(VmSpace::new(vm));

        // So we must pretend that 'interrupt' occurs here so that CPU allows to perform `IRETQ`.
        // To this end, we must carefully construct the stack upon return, whose layout should be:
        //
        // SS           <- stack selector before interrupt
        // RSP          <- stack pointer before interrupt
        // RFLAGS       <- flag register before interrupt
        // CS           <- code selector before interrupt
        // RIP          <- instruction pointer register before interupt
        // error_code   <- error code / trap number / syscall number
        // blahblah     <- SS:RSP
        let mut context = Context::default();

        kinfo!(
            "the ELF entry point is 0x{:x}; stack top is 0x{:x}",
            elf_entry,
            stack_top
        );
        context.set_rip(elf_entry);
        context.set_rsp(stack_top);
        context.regs.rflags = Context::USER_RFLAGS;

        // Get stdio files.
        let files = Arc::new(super::fd::FdTable::new(init_stdio()));

        let execution = Arc::new(Execution::default());
        let thread = Thread {
            pid_ns: Default::default(),
            id: AtomicU64::new(0),
            files: files.clone(),
            parent: Arc::new(Mutex::new(Process {
                process_id: DEBUG_PROC_ID,
                execution: execution.clone(),
                process_group_id: 0,
                session: crate::fs::devfs::tty::Session::new(super::INIT_PID),
                detached: false,
                execed: false,
                creds: Default::default(),
                dumpable: true,
                cpu: Default::default(),
                workers: Default::default(),
                real_timer: None,
                timers: Default::default(),
                threads: Vec::new(),
                vm: vm.clone(),
                exe: Some(Arc::new(Opened {
                    node: inode.clone(),
                    path: path.into(),
                    mount: None,
                })),
                cmdline,
                auxv,
                start_ticks: super::usage::uptime_ticks(),
                cwd: "/".into(),
                umask: 0o022,
                limits: Default::default(),
                name: name.into(),
                files,
                wait_status: 0,
                stopped: false,
                frozen: false,
                cgroup: Default::default(),
                job_status: None,
                event_bus: EventBus::new(),
                parent: (0, Weak::new()),
                parent_tid: 0,
                child_subreaper: false,
                exiting: false,
                children: Vec::new(),
                child_pollers: Pollers::new(),
                sig_queue: VecDeque::new(),
                signal_pollers: Mutex::new(Pollers::new()),
                actions: [SigAction::default(); 0x41],
            })),
            inner: Arc::new(Mutex::new(ThreadInner {
                task: Weak::new(),
                sigmask: SigSet::new(),
                saved_signals: Vec::new(),
                signal_waker: None,
                suspend_mask: None,
                thread_context: Some(ThreadContext {
                    user_context: Box::new(context),
                    fp_state: Box::new(FpState::new()),
                    last_wait_woken: false,
                }),
                sigaltstack: SigStack::default(),
                caps: Capabilities::initial(),
                filters: Default::default(),
                parent_death_signal: 0,
                clear_child_tid: 0, // NULL by default.
            })),
            retired: AtomicBool::new(false),
            futex_bucket: Default::default(),
            execution,
            vm: RcuLock::new(VmBinding {
                space: vm,
                borrowed: false,
            }),
            cpu: Arc::new(AtomicUsize::new(cpu_id())),
            need_schedule: false,
        };

        // Add itself into the global thread table.
        let thread_ref = thread.register()?;
        {
            let mut process = thread_ref.parent.lock();
            process.threads.push(thread_ref.id());
            process.process_group_id = thread_ref.id();
        }
        register(&thread_ref.parent, thread_ref.id());

        Ok(thread_ref)
    }
}

#[derive(Default)]
pub struct ThreadInner {
    task: Weak<Task>,
    pub caps: Capabilities,
    pub filters: super::seccomp::Filters,
    /// PR_SET_PDEATHSIG is per task and is not inherited by fork or clone.
    pub parent_death_signal: i32,
    /// Blocked syscall, if any.
    pub signal_waker: Option<Waker>,
    /// Mask to restore on return from a handler interrupting sigsuspend.
    pub suspend_mask: Option<SigSet>,
    pub saved_signals: Vec<SavedSignal>,
    /// Signals blocked by this thread.
    pub sigmask: SigSet,
    /// The thread context.
    pub thread_context: Option<ThreadContext>,
    /// The signal alternative stack.
    pub sigaltstack: SigStack,
    /// The clear_child_td thing. See <https://man7.org/linux/man-pages/man2/set_tid_address.2.html>
    pub clear_child_tid: u64,
}

/// A structure representing the context of a thread.
///
/// This struct contains two fields: `user_context` and `fp_state`.
/// `user_context` is a boxed [`Context`] struct, which represents the user-mode
/// state of the thread. `fp_state` is a boxed [`FpState`] struct, which represents
/// the floating-point state of the thread.
///
/// # Examples
///
/// ```
/// # use kernel::process::thread::ThreadContext;
/// let mut ctx = ThreadContext::new();
/// ```
#[derive(Clone)]
pub struct ThreadContext {
    user_context: Box<Context>,
    fp_state: Box<FpState>,
    // A hint for bounded futex handoffs. No user address survives a poll.
    pub(crate) last_wait_woken: bool,
}

impl ThreadContext {
    pub fn switch(&mut self) -> u64 {
        self.fp_state.fxrstor();
        let start = crate::arch::cpu::tsc();
        self.user_context.start();
        let elapsed = crate::arch::cpu::tsc().saturating_sub(start);
        self.fp_state.fxsave();
        elapsed
    }

    /// Stay in the active set for demand faults and short, synchronous
    /// syscalls. Interrupts and all other traps reacquire the kernel turn.
    fn run_user<'a>(
        &mut self,
        thread: &'a Thread,
        mut fast: crate::syscall::FastSyscalls<'a>,
    ) -> u64 {
        use crate::{
            arch::{
                interrupt::{PAGE_FAULT_INTERRUPT, SYSCALL},
                mm::paging::get_pf_addr,
            },
            mm::{fault::FaultRun, AccessType},
            process::usage,
        };
        let mut cycles = self.switch();
        loop {
            if self.get_trapno() == SYSCALL {
                let Some(result) = fast.try_call(thread, &self.user_context, self.last_wait_woken)
                else {
                    break;
                };
                self.user_context.regs.rax = result;
                cycles = cycles.saturating_add(self.switch());
                continue;
            }
            if self.get_trapno() != PAGE_FAULT_INTERRUPT {
                break;
            }
            let space = thread.vm();
            let mut run = FaultRun::new(&space);
            while self.get_trapno() == PAGE_FAULT_INTERRUPT {
                let addr = get_pf_addr();
                let access = AccessType::from_bits_truncate(self.user_context.errno);
                let before = usage::read_count();
                let Some(resident) = run.resolve(addr, access) else {
                    return cycles;
                };
                usage::record_fault(before, resident);
                cycles = cycles.saturating_add(self.switch());
            }
        }
        cycles
    }

    pub fn get_trapno(&self) -> usize {
        self.user_context.trapno as usize
    }

    pub fn get_user_context(&mut self) -> &mut Box<Context> {
        &mut self.user_context
    }
}

impl Debug for ThreadContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ThreadContext")
            .field("User Context", self.user_context.as_ref())
            .field("Float Point State", self.fp_state.as_ref())
            .finish()
    }
}

pub static mut CURRENT_THREAD_PER_CPU: [Option<Arc<Thread>>; MAX_CPU_NUM] = {
    const THREAD: Option<Arc<Thread>> = None;
    [THREAD; MAX_CPU_NUM]
};

pub static THREAD_TABLE: RwLock<BTreeMap<u64, Arc<Thread>>> = RwLock::new(BTreeMap::new());

/// Gets a handle to the thread that invokes it.
pub fn current() -> KResult<Arc<Thread>> {
    unsafe {
        Ok(CURRENT_THREAD_PER_CPU[cpu_id()]
            .as_ref()
            .ok_or(Errno::EEXIST)?
            .clone())
    }
}

/// A vfork child must stay with its suspended parent until it changes VM.
pub(crate) fn pipe_wait() {
    let Ok(thread) = current() else { return };
    if !thread.vm.read().borrowed {
        let task = thread.inner.lock().task.upgrade();
        if let Some(task) = task {
            task.pipe_wait();
        }
    }
}

/// A helper function that initializes the default stdio for the thread.
fn init_stdio() -> BTreeMap<u64, FileObject> {
    // A terminal is bidirectional. Session managers pass fd 0 to the
    // server and use that same open description for screen updates.
    (0..3)
        .map(|fd| {
            let console = File::new(
                Arc::new(crate::fs::devfs::tty::TerminalNode::Console),
                "/dev/console",
                false,
                FileOpenOption::READ | FileOpenOption::WRITE,
                OpenFile::Console(TTY.clone()),
            );
            (fd, FileObject::File(console))
        })
        .collect()
}

/// This function spawns a new kernel thread from the given [`Thread`] object.
///
/// This function returns a [`KResult`] object, indicating whether the operation was successful. If the thread was
/// successfully spawned, Ok(()) is returned. If an error occurred, an appropriate error code is returned.
pub fn spawn(thread: Arc<Thread>) -> KResult<()> {
    let thread_clone = thread.clone();
    let cpu = thread.cpu.clone();
    let mut exited = false;
    let mut should_yield = false;

    let thread_future = async move {
        loop {
            let fast = {
                let process = thread.parent.lock();
                if process.exited() {
                    break;
                }
                if process.frozen {
                    None
                } else if thread.inner.lock().filters.count() != 0 {
                    // Every syscall of a filtered task must reach the interpreter.
                    Some(Default::default())
                } else {
                    Some(crate::syscall::FastSnapshot::new(&process))
                }
            };
            // The process was frozen while this thread waited for a CPU.
            let Some(mut fast) = fast else {
                core::future::poll_fn(|cx| crate::signal::poll_running(&thread, cx)).await;
                thread.inner.lock().signal_waker = None;
                continue;
            };
            let mut ctx = thread.take();
            // Leave the active set before blocking on the process lock
            // or dispatching a slow syscall. Always acknowledge hardware IRQs,
            // even when an exec or group exit retired us during the trap.
            let mut user_cycles = 0u64;
            loop {
                let cycles = thread
                    .execution
                    .user(|| ctx.run_user(&thread, fast.active()));
                user_cycles = user_cycles.saturating_add(cycles);
                // A short VM edit still gets its ordinary FIFO turn. Avoid
                // the async dispatcher and repeated process/context locks.
                // Rebuild all user-pointer caches on the next active entry.
                if ctx.get_trapno() != crate::arch::interrupt::SYSCALL
                    || thread.retired.load(Ordering::Acquire)
                {
                    break;
                }
                let Some(result) = fast.try_vm(&thread, &ctx.user_context) else {
                    break;
                };
                ctx.user_context.regs.rax = result;
            }
            thread.parent.lock().cpu.charge_user(user_cycles);
            if thread.retired.load(Ordering::Acquire) {
                crate::arch::interrupt::dispatcher::finish_interrupt(ctx.get_trapno());
                break;
            }

            // syscall / trap: anyway, a context switch happens here.
            if !trap_dispatcher_user(&thread, &mut ctx, &mut should_yield, &mut exited).await {
                // TODO: Elegantly kill the process and reclaim all the resources it occupies.
                kerror!(
                    "spawn(): cannot handle context switch. Dumped context is {:#x?}",
                    ctx.user_context
                );
                break;
            }

            // Handle signal or other errors.
            if !exited {
                while !exited {
                    exited = handle_signal(&thread, &mut ctx);
                    if !thread.parent.lock().held() {
                        break;
                    }
                    core::future::poll_fn(|cx| crate::signal::poll_running(&thread, cx)).await;
                    thread.inner.lock().signal_waker = None;
                }
            }

            // Only balance at a time slice boundary. A remote wakeup can
            // also request a yield, but should keep IPC peers in place.
            let trap = ctx.get_trapno();
            thread.restore(ctx);
            if exited {
                break;
            }
            // A blocking syscall may already have resumed on its new CPU.
            // Only an outstanding placement change (e.g. exec) needs a yield.
            if should_yield || thread.cpu.load(Ordering::Acquire) != cpu_id() {
                if should_yield {
                    thread.parent.lock().cpu.preempt();
                    use crate::arch::interrupt::{ipi::IpiType, IRQ_MIN, TIMER_INTERRUPT};
                    if (trap == IRQ_MIN + TIMER_INTERRUPT || trap == IpiType::Sched as usize)
                        && !thread.vm.read().borrowed
                    {
                        SCHEDULER.balance(&thread.cpu);
                    }
                }
                should_yield = false;
                // Suspend execution until is ready.
                ktrace!("spawn(): thread {:#x} yields the CPU.", thread.id());
                Yield::default().await;
            }
        }
    };

    // Yield <- ThreadFuture <- PageTable <- Scheduler
    // Publish the handle before the first take(), including on a remote CPU.
    let borrowed = thread_clone.vm.read().borrowed;
    let mut inner = thread_clone.inner.lock();
    inner.task = SCHEDULER.spawn(
        FutureWithPageTable::new(Box::pin(thread_future), thread_clone.clone()),
        cpu,
        None,
    );
    // It is queued behind the parent, which is still running on this CPU.
    if let Some(task) = inner.task.upgrade().filter(|_| borrowed) {
        task.pin(true);
    }

    Ok(())
}

/// Start the built-in PID 1 or an explicitly configured disk executable.
pub fn init_process(first_proc: &str, args: &str) {
    kinfo!("loading first process {first_proc}");
    let inode: Arc<dyn Inode> = if first_proc == "/init" {
        Arc::new(super::Embedded::Init)
    } else {
        crate::fs::initial_mounts()
            .tree
            .read()
            .walk(
                ROOT_INODE.clone(),
                "",
                first_proc,
                true,
                &|_| Ok(()),
                &|_| Ok(()),
            )
            .map(|place| place.node)
            .unwrap_or_else(|err| panic!("cannot open first process {first_proc}: {err:?}"))
    };
    let mut argv = vec![first_proc.into()];
    argv.extend(args.split_whitespace().map(String::from));
    let mut envp = vec![
        "TERM=xterm-256color".into(),
        "HOME=/".into(),
        "PATH=/bin:/sbin:/usr/bin:/usr/sbin".into(),
        "LD_LIBRARY_PATH=/lib:/usr/lib".into(),
    ];
    if let Some(dns) = option_env!("NEOOS_DNS").filter(|s| !s.is_empty()) {
        envp.push(alloc::format!("NEOOS_DNS={dns}"));
    }
    let thread = Thread::create(&inode, first_proc, first_proc, argv, envp).unwrap();
    {
        kinfo!("{}", thread.vm().lock().get_maps().unwrap());
    }
    thread
        .parent
        .lock()
        .session
        .attach(&TTY, thread.id())
        .unwrap();
    spawn(thread).unwrap();
}
