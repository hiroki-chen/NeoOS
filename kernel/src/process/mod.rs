use core::{future::Future, task::Poll};

use crate::vfs::{Inode, Metadata};
use crate::{
    error::{Errno, KResult},
    fs::{file::FileObject, proc::PROC_FS, AT_FDCWD, ROOT_INODE},
    process::event::Event,
    signal::{send_signal, SigAction, SigInfo, Signal, SignalActionFlags},
    sync::mutex::SpinLockNoInterrupt as Mutex,
    sys::PollEvents,
};
use alloc::{
    collections::{BTreeMap, VecDeque},
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use spin::RwLock;

use event::EventBus;

use self::thread::THREAD_TABLE;

pub mod alarm;
pub mod capabilities;
pub(crate) mod cgroup;
pub mod credentials;
pub mod event;
pub(crate) mod execution;
pub(crate) mod fd;
mod init;
pub(crate) mod poller;
pub mod posix_timer;
pub(crate) use init::Embedded;
pub mod ld;
pub mod limits;
pub mod namespace;
pub mod scheduler;
pub mod seccomp;
pub mod thread;
pub mod usage;

pub static KERNEL_PROCESS_LIST: RwLock<BTreeMap<u64, Arc<Mutex<Process>>>> =
    RwLock::new(BTreeMap::new());

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WaitType {
    AnyChild,
    AnyChildInGroup,
    Target(i64),
}

#[derive(Default)]
pub struct Yield(bool);

impl Future for Yield {
    type Output = ();

    fn poll(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        match self.0 {
            true => Poll::Ready(()),
            false => {
                self.0 = true;
                // Wake me.
                cx.waker().clone().wake();
                Poll::Pending
            }
        }
    }
}

/// Implementation of the OS-level processes. Each process consists of several threads. See
/// kernel/process/thread.rs
pub struct Process {
    /// The process id.
    pub process_id: u64,
    pub(crate) execution: Arc<execution::Execution>,
    /// Process group id.
    pub process_group_id: u64,
    pub session: Arc<crate::fs::devfs::tty::Session>,
    pub detached: bool,
    pub execed: bool,
    pub cpu: usage::Accounting,
    pub(crate) workers: scheduler::WorkerCpus,
    pub real_timer: Option<alarm::Timer>,
    pub timers: posix_timer::Timers,
    pub creds: credentials::Credentials,
    /// Controls cross-process inspection of the executable through procfs.
    pub dumpable: bool,
    /// The thread lists.
    pub threads: Vec<u64>,
    /// struct mm_struct *mm; shared with threads.
    pub vm: thread::AddressSpace,
    /// Current executable path.
    pub exec_path: String,
    /// NUL-separated arguments from the last successful exec, shared across fork.
    pub cmdline: Arc<str>,
    /// Original ELF auxiliary vector through AT_NULL, shared across fork.
    pub(crate) auxv: Arc<[u8]>,
    /// Process creation in USER_HZ ticks since boot, retained across exec.
    pub start_ticks: u64,
    /// Working directory.
    pub cwd: String,
    /// Permission bits masked off when creating files or directories.
    pub umask: u32,
    pub limits: limits::Limits,
    /// The name.
    pub name: String,
    /// Opened files.
    pub(crate) files: Arc<fd::FdTable>,
    pub(crate) fd_dir: Weak<crate::fs::proc::ProcInode>,
    /// Linux wait4 status (exit code in bits 8..15 or terminating signal in bits 0..6).
    pub wait_status: i32,
    pub stopped: bool,
    /// Held by cgroup.freeze, independent of job control.
    pub(crate) frozen: bool,
    pub(crate) cgroup: cgroup::Membership,
    /// Unconsumed WUNTRACED/WCONTINUED notification, independent of exit.
    pub job_status: Option<i32>,
    /// Events like exiting
    pub event_bus: Arc<Mutex<EventBus>>,
    /// Avoid deadlock, put pid out
    /// can be self-referenced.
    pub parent: (u64, Weak<Mutex<Process>>),
    /// The particular thread that forked us, until it exits.
    parent_tid: u64,
    pub(crate) child_subreaper: bool,
    // Set under the process lock before detaching children. Later exits
    // must skip this process when selecting an adoptive parent.
    exiting: bool,
    /// Children process
    pub children: Vec<(u64, Weak<Mutex<Process>>)>,
    /// Threads in wait4. Each may wait for a different child.
    pub(crate) child_pollers: poller::Pollers,
    /// Signal queue.
    pub sig_queue: VecDeque<(SigInfo, i64)>,
    /// Calls polling a signalfd. They wait for signals that are blocked.
    pub(crate) signal_pollers: Mutex<poller::Pollers>,
    /// Signal actions.
    pub actions: [SigAction; 0x41],
}

impl Process {
    pub fn arguments(args: &[String]) -> Arc<str> {
        (args.join("\0") + "\0").into()
    }

    pub fn exited(&self) -> bool {
        self.threads.is_empty()
    }

    /// Whether threads have to wait before they continue.
    pub(crate) fn held(&self) -> bool {
        self.stopped || self.frozen
    }

    /// SIGKILL is pending. Such a process creates no more children.
    pub(crate) fn killed(&self) -> bool {
        let queue = &self.sig_queue;
        queue.iter().any(|(s, _)| s.signo == Signal::SIGKILL as i32)
    }

    pub(crate) fn wake_threads(&self) {
        let table = THREAD_TABLE.read();
        for thread in self.threads.iter().filter_map(|id| table.get(id)) {
            if let Some(waker) = &thread.inner.lock().signal_waker {
                waker.wake_by_ref();
            }
        }
    }

    pub(crate) fn free_fds(&self, start: u64) -> impl Iterator<Item = u64> + '_ {
        let slots = self.files.read();
        (start..self.limits.nofile()).filter(move |fd| !slots.contains_key(fd))
    }

    pub fn add_file(&mut self, file: FileObject) -> KResult<u64> {
        let fd = self.free_fds(0).next().ok_or(Errno::EMFILE)?;
        self.install_fd(fd, file);
        Ok(fd)
    }

    pub(crate) fn install_fd(&mut self, fd: u64, mut file: FileObject) {
        if let FileObject::Socket(socket) = &mut file {
            socket.set_fd(fd);
        }
        if let Some(dir) = self.fd_dir.upgrade() {
            dir.set_fd(fd, &file);
        }
        if let Some(old) = self.files.install(fd, file) {
            self.close_description(old);
        }
    }

    pub fn stop(&mut self, signo: i32) {
        self.execution.invalidate_syscalls();
        self.stopped = true;
        self.job_status = Some((signo << 8) | 0x7f);
        self.notify_parent(5, signo); // CLD_STOPPED
    }

    pub fn resume(&mut self) {
        if self.stopped {
            self.stopped = false;
            self.job_status = Some(0xffff);
            self.notify_parent(6, Signal::SIGCONT as i32); // CLD_CONTINUED
        }
    }

    fn notify_parent(&self, code: i32, status: i32) {
        let Some(parent) = self.parent.1.upgrade() else {
            return;
        };
        // Declared first, so that it wakes them after releasing the lock.
        let woken;
        let (pid, uid) = {
            let mut parent = parent.lock();
            woken = parent.child_pollers.take(PollEvents::IN);
            if matches!(code, 5 | 6)
                && parent.actions[Signal::SIGCHLD as usize]
                    .sa_flags
                    .contains(SignalActionFlags::NOCLDSTOP)
            {
                return;
            }
            (
                parent.creds.pid_ns.local(self.process_id),
                parent.creds.visible(self.creds.uid.real, false),
            )
        };
        drop(woken);
        let mut info = SigInfo::new(Signal::SIGCHLD as i32, code);
        info.sifields.pid = pid as i32;
        info.sifields.uid = uid;
        info.sifields.status = status;
        send_signal(parent, -1, info);
    }

    fn notify_exit(&self) {
        let status = self.wait_status;
        let killed = status & 0x7f != 0;
        self.notify_parent(
            if killed { 2 } else { 1 },
            if killed { status & 0x7f } else { status >> 8 },
        );
    }

    // UID/GID changes in NeoOS affect the whole process, but each task
    // has its own capabilities, securebits and parent-death signal.
    pub(crate) fn credentials_changed(&self, old_uid: credentials::Ids, effective_changed: bool) {
        let table = THREAD_TABLE.read();
        for tid in &self.threads {
            if let Some(thread) = table.get(tid) {
                let mut inner = thread.inner.lock();
                inner.caps.change_uid(old_uid, self.creds.uid);
                if effective_changed {
                    inner.parent_death_signal = 0;
                }
            }
        }
    }

    // Each task can request a signal, but delivery targets the entire process.
    // Release the table and thread locks before waking any signal recipients.
    fn parent_died(&mut self, pid: u64, uid: u32) {
        for i in 0..self.threads.len() {
            let signo = THREAD_TABLE
                .read()
                .get(&self.threads[i])
                .map_or(0, |t| t.inner.lock().parent_death_signal);
            if signo != 0 {
                let mut info = SigInfo::new(signo, 0);
                info.sifields.pid = pid as i32;
                info.sifields.uid = uid;
                crate::signal::send_signal_locked(self, -1, info);
            }
        }
    }

    /// The process has a base working directory and we can invoke this function to lookup a certain inode at a given
    /// path. If the Inode is found, we return a reference count to it.
    ///
    /// # Cases
    ///
    /// - `path` is absolute, i.e., it starts with `/`. We read from the root inode.
    /// - `path` is relative. We append it with the base directory indicated by `dirfd`.
    /// - `dirfd` is `AT_FDCWD`. We append it with the working directory of the current process.
    pub fn read_inode_at(
        &self,
        dirfd: u64,
        path: &str,
        follow_symlink: bool,
    ) -> KResult<Arc<dyn Inode>> {
        self.resolve_at(dirfd, path, follow_symlink, &self.creds)
            .map(|(inode, _)| inode)
    }

    pub fn resolve_at(
        &self,
        dirfd: u64,
        path: &str,
        follow: bool,
        creds: &credentials::Credentials,
    ) -> KResult<(Arc<dyn Inode>, String)> {
        self.lookup_at(dirfd, path, follow, creds)
            .map(|(node, path, _)| (node, path))
    }

    /// Look up a program or interpreter that is about to start.
    pub(crate) fn resolve_program(
        &self,
        path: &str,
        creds: &credentials::Credentials,
    ) -> KResult<(Arc<dyn Inode>, String)> {
        let (inode, path) = self.resolve_at(AT_FDCWD as _, path, true, creds)?;
        if creds.mounts().tree.read().flags(&path) & crate::fs::mount::NOEXEC != 0 {
            return Err(Errno::EACCES);
        }
        Ok((inode, path))
    }

    /// Reuse metadata obtained during this walk only. A subsequent syscall
    /// must observe changes to permissions, directory entries and file size.
    pub(crate) fn resolve_with_metadata(
        &self,
        dirfd: u64,
        path: &str,
        follow: bool,
    ) -> KResult<(Arc<dyn Inode>, String, Metadata)> {
        let (node, path, meta) = self.lookup_at(dirfd, path, follow, &self.creds)?;
        let meta = match meta {
            Some(meta) => meta,
            None => node.metadata()?,
        };
        Ok((node, path, meta))
    }

    fn lookup_at(
        &self,
        dirfd: u64,
        path: &str,
        follow: bool,
        creds: &credentials::Credentials,
    ) -> KResult<(Arc<dyn Inode>, String, Option<Metadata>)> {
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        let root = || ROOT_INODE.clone();
        if path.starts_with('/') {
            return walk(root(), "", path, follow, creds);
        }
        if dirfd as i32 == AT_FDCWD as i32 {
            return walk(
                root(),
                "",
                &alloc::format!("{}/{}", self.cwd, path),
                follow,
                creds,
            );
        }
        match self.files.pin(dirfd)? {
            FileObject::File(dir) if creds.mount_ns.is_some() => {
                // Re-enter through the current root. A pre-pivot directory
                // descriptor must not bypass a bind or read-only remount.
                let old = dir.metadata()?;
                let (visible, base, _) = match walk(root(), "", &dir.path, true, creds) {
                    Err(Errno::ENOENT) => {
                        // bubblewrap retains its procfs descriptor while
                        // /proc moves under put_old. Recheck the visible
                        // path, never walk from a detached inode.
                        let alias = creds
                            .mount_ns
                            .as_ref()
                            .and_then(|ns| ns.tree.read().visible_root(&old))
                            .ok_or(Errno::ENOENT)?;
                        walk(root(), "", &alias, true, creds)?
                    }
                    result => result?,
                };
                let new = visible.metadata()?;
                if (old.dev, old.inode) != (new.dev, new.inode) {
                    return Err(Errno::ENOENT);
                }
                walk(root(), "", &alloc::format!("{base}/{path}"), follow, creds)
            }
            FileObject::File(dir) => walk(dir.inode(), &dir.path, path, follow, creds),
            _ => Err(Errno::ENOTDIR),
        }
    }

    #[inline]
    pub fn remove_file(&mut self, fd: u64) -> KResult<()> {
        let file = self.files.remove(fd)?;
        if let Some(dir) = self.fd_dir.upgrade() {
            dir.remove_fd(fd);
        }
        self.close_description(file);
        Ok(())
    }

    fn close_description(&self, file: FileObject) {
        crate::fs::record_lock::close(self.process_id, &file);
        drop(file);
        for file in self.files.read().values() {
            if let FileObject::Epoll(epoll) = file {
                epoll.prune();
            }
        }
    }

    #[inline]
    pub fn read_inode(&self, path: &str) -> KResult<Arc<dyn Inode>> {
        self.read_inode_at(AT_FDCWD as _, path, true)
    }
}

fn walk(
    node: Arc<dyn Inode>,
    base: &str,
    path: &str,
    follow: bool,
    creds: &credentials::Credentials,
) -> KResult<(Arc<dyn Inode>, String, Option<Metadata>)> {
    creds.mounts().tree.read().walk(
        node,
        base,
        path,
        follow,
        |meta| creds.check(meta, credentials::EXEC),
        |link| crate::fs::proc::check_access(link, creds),
    )
}

pub const INIT_PID: u64 = 1;

/// A thread can exit while its process remains alive. On exec only the
/// caller survives, possibly taking the TID of the old group leader.
pub(crate) fn reparent_thread_children(thread: &thread::Thread, exec_tid: Option<u64>) {
    let (pid, uid, survivor, children) = {
        let p = thread.parent.lock();
        (
            p.process_id,
            p.creds.uid.real,
            p.threads[0],
            p.children.clone(),
        )
    };
    for (_, weak) in children {
        let Some(child) = weak.upgrade() else {
            continue;
        };
        let mut child = child.lock();
        if let Some(caller) = exec_tid {
            if child.parent_tid != caller {
                child.parent_died(pid, uid);
            }
        } else if child.parent_tid == thread.id() {
            child.parent_died(pid, uid);
        } else {
            continue;
        }
        child.parent_tid = survivor;
    }
}

/// Transfer both living children and zombies before the old parent becomes
/// waitable. A child may be exiting and notifying its parent concurrently,
/// so never take a child lock while holding its parent's lock.
fn adopt_children(process: &Arc<Mutex<Process>>) {
    let (pid, uid, children) = {
        let mut p = process.lock();
        p.exiting = true;
        if p.children.is_empty() || p.process_id == INIT_PID {
            return;
        }
        (
            p.process_id,
            p.creds.uid.real,
            core::mem::take(&mut p.children),
        )
    };
    let Ok(init) = search_by_id(INIT_PID) else {
        return;
    };
    for (id, weak) in children {
        let Some(child) = weak.upgrade() else {
            continue;
        };
        let mut child = child.lock();
        // Walk upwards without holding more than one ancestor lock. Check
        // liveness and insert under that same lock, so a concurrent exit
        // either takes the new child with it or is skipped here.
        let mut ancestor = process.lock().parent.1.upgrade();
        loop {
            let target = ancestor.take().unwrap_or_else(|| init.clone());
            let mut reaper = target.lock();
            if reaper.process_id == INIT_PID
                || ((reaper.child_subreaper || reaper.creds.pid_ns.is_init(reaper.process_id))
                    && !reaper.exiting
                    && !reaper.exited())
            {
                child.parent = (reaper.process_id, Arc::downgrade(&target));
                // Adoption can race a getppid loop even without a death signal.
                child.execution.invalidate_syscalls();
                child.parent_tid = reaper.threads.first().copied().unwrap_or(reaper.process_id);
                reaper.children.push((id, weak));
                break;
            }
            ancestor = reaper.parent.1.upgrade();
        }
        if child.exited() {
            child.notify_exit();
        } else {
            child.parent_died(pid, uid);
        }
    }
}

pub fn exit_process(thread: &thread::Thread, status: i32) {
    thread.execution.quiesce();
    let process = &thread.parent;
    let peers = {
        let p = process.lock();
        let table = THREAD_TABLE.read();
        p.threads
            .iter()
            .filter(|&&tid| tid != thread.id())
            .filter_map(|tid| table.get(tid).cloned())
            .collect()
    };
    thread.cancel_peers(peers);
    crate::mm::writeback::before_exit(thread);
    let pid = process.lock().process_id;
    thread.pid_ns.shutdown(pid);
    adopt_children(process);
    let mut p = process.lock();
    alarm::cancel(&mut p);
    posix_timer::cancel_all(&mut p);
    p.stopped = false;
    p.frozen = false;
    p.wait_status = status;
    crate::fs::record_lock::exit(p.process_id);
    p.files.clear();
    if let Some(dir) = p.fd_dir.upgrade() {
        dir.clear_fds();
    }
    if p.process_id == p.session.id {
        p.session.disconnect();
    }
    let threads = p.threads.len();
    {
        let mut table = THREAD_TABLE.write();
        for id in p.threads.drain(..) {
            if id != pid {
                thread.pid_ns.remove(id);
            }
            if let Some(thread) = table.remove(&id) {
                // A blocked sibling must drop its pending syscall on exit_group.
                if let Some(waker) = thread.inner.lock().signal_waker.take() {
                    waker.wake();
                }
            }
        }
    }
    // Freeze the final sample before wait4 can observe the zombie.
    p.cmdline = Arc::default();
    PROC_FS.refresh(&p);
    p.cpu.pause();
    p.cgroup.exit(pid, threads, p.cpu.current().cycles());
    p.event_bus.lock().set(Event::PROCESS_QUIT);
    p.notify_exit();
    kdebug!("process {} exit with {}", p.process_id, p.wait_status);
}

pub fn register(process: &Arc<Mutex<Process>>, id: u64) {
    let mut table = KERNEL_PROCESS_LIST.write();
    {
        let mut p = process.lock();
        p.process_id = id;
        p.execution.set_pid(id);
    }
    table.insert(id, process.clone());
    // Create /proc.
    PROC_FS.add_new(id, Arc::downgrade(process));
}

pub fn search_by_id(id: u64) -> KResult<Arc<Mutex<Process>>> {
    KERNEL_PROCESS_LIST
        .read()
        .get(&id)
        .cloned()
        // The target process or process group does not exist.
        .ok_or(Errno::ESRCH)
}

pub fn remove_by_id(id: u64) {
    // Remove procfs state before the ID becomes available for reuse.
    PROC_FS.remove_pid(id);
    let removed = KERNEL_PROCESS_LIST.write().remove(&id);
    if let Some(p) = removed {
        let p = p.lock();
        p.creds.pid_ns.remove(id);
        p.cgroup.uncharge(1);
    }
}

pub fn search_by_group_id(id: u64) -> Vec<Arc<Mutex<Process>>> {
    // fork holds the parent's lock while registering a new process.
    // Release the process table before acquiring any individual process lock.
    let mut processes: Vec<_> = KERNEL_PROCESS_LIST.read().values().cloned().collect();
    processes.retain(|p| {
        let p = p.lock();
        p.process_group_id == id && !p.exited()
    });
    processes
}

pub fn search_by_thread(id: u64) -> KResult<Arc<Mutex<Process>>> {
    THREAD_TABLE
        .read()
        .get(&id)
        .map(|thread| thread.parent.clone())
        .ok_or(Errno::ESRCH)
}
