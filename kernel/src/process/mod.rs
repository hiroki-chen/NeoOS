use core::{future::Future, task::Poll};

use crate::{
    arch::mm::paging::KernelPageTable,
    error::{fserror_to_kerror, Errno, KResult},
    fs::{file::FileObject, proc::PROC_FS, AT_FDCWD, MAXIMUM_FOLLOW, ROOT_INODE},
    mm::MemoryManager,
    process::event::Event,
    signal::{send_signal, SigAction, SigInfo, Signal, SignalActionFlags},
    sync::{futex::Futexes, mutex::SpinLockNoInterrupt as Mutex},
};
use alloc::{
    collections::{BTreeMap, VecDeque},
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use lazy_static::lazy_static;
use rcore_fs::vfs::{FileType, INode};
use spin::RwLock;

use event::EventBus;

use self::thread::THREAD_TABLE;

pub mod alarm;
pub mod credentials;
pub mod event;
mod init;
pub(crate) use init::Embedded;
pub mod ld;
pub mod limits;
pub mod scheduler;
pub mod thread;
pub mod usage;

lazy_static! {
    pub static ref KERNEL_PROCESS_LIST: RwLock<BTreeMap<u64, Arc<Mutex<Process>>>> =
        RwLock::new(BTreeMap::new());
}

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
    /// Process group id.
    pub process_group_id: u64,
    pub session: Arc<crate::fs::devfs::tty::Session>,
    pub detached: bool,
    pub execed: bool,
    pub cpu: usage::Accounting,
    pub real_timer: Option<alarm::Timer>,
    pub creds: credentials::Credentials,
    /// The thread lists.
    pub threads: Vec<u64>,
    /// struct mm_struct *mm; shared with threads.
    pub vm: Arc<Mutex<MemoryManager<KernelPageTable>>>,
    /// Current executable path.
    pub exec_path: String,
    /// NUL-separated arguments from the last successful exec, shared across fork.
    pub cmdline: Arc<str>,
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
    pub opened_files: BTreeMap<u64, FileObject>,
    /// Linux wait4 status (exit code in bits 8..15 or terminating signal in bits 0..6).
    pub wait_status: i32,
    pub stopped: bool,
    /// Unconsumed WUNTRACED/WCONTINUED notification, independent of exit.
    pub job_status: Option<i32>,
    /// Events like exiting
    pub event_bus: Arc<Mutex<EventBus>>,
    pub futexes: Futexes,
    /// Avoid deadlock, put pid out
    /// can be self-referenced.
    pub parent: (u64, Weak<Mutex<Process>>),
    /// Children process
    pub children: Vec<(u64, Weak<Mutex<Process>>)>,
    /// Signal queue.
    pub sig_queue: VecDeque<(SigInfo, i64)>,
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

    pub(crate) fn free_fds(&self, start: u64) -> impl Iterator<Item = u64> + '_ {
        (start..self.limits.nofile()).filter(|fd| !self.opened_files.contains_key(fd))
    }

    pub fn get_fd(&mut self, fd: u64) -> KResult<&mut FileObject> {
        self.opened_files.get_mut(&fd).ok_or(Errno::EBADF)
    }

    pub fn get_fd_ref(&self, fd: u64) -> KResult<&FileObject> {
        // Prevent multiple mutable borrows.
        self.opened_files.get(&fd).ok_or(Errno::EBADF)
    }

    pub fn fd_exists(&self, fd: u64) -> bool {
        self.opened_files.contains_key(&fd)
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
        self.opened_files.insert(fd, file);
    }

    pub fn stop(&mut self, signo: i32) {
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
        {
            let parent = parent.lock();
            parent.event_bus.lock().set(Event::CHILD_STATE_CHANGED);
            if matches!(code, 5 | 6)
                && parent.actions[Signal::SIGCHLD as usize]
                    .sa_flags
                    .contains(SignalActionFlags::NOCLDSTOP)
            {
                return;
            }
        }
        let mut info = SigInfo::new(Signal::SIGCHLD as i32, code);
        info.sifields.pid = self.process_id as i32;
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

    /// The process has a base working directory and we can invoke this function to lookup a certain inode at a given
    /// path. If the INode is found, we return a reference count to it.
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
    ) -> KResult<Arc<dyn INode>> {
        self.resolve_at(dirfd, path, follow_symlink, &self.creds)
            .map(|(inode, _)| inode)
    }

    pub fn resolve_at(
        &self,
        dirfd: u64,
        path: &str,
        follow: bool,
        creds: &credentials::Credentials,
    ) -> KResult<(Arc<dyn INode>, String)> {
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        if path.starts_with('/') {
            return walk(ROOT_INODE.clone(), path, follow, creds);
        }
        if dirfd as i32 == AT_FDCWD as i32 {
            return walk(
                ROOT_INODE.clone(),
                &alloc::format!("{}/{}", self.cwd, path),
                follow,
                creds,
            );
        }
        match self.get_fd_ref(dirfd)? {
            FileObject::File(dir) => walk(dir.inode(), path, follow, creds),
            _ => Err(Errno::ENOTDIR),
        }
    }

    #[inline]
    pub fn remove_file(&mut self, fd: u64) -> KResult<()> {
        self.opened_files.remove(&fd).ok_or(Errno::EBADF)?;
        for file in self.opened_files.values() {
            if let FileObject::Epoll(epoll) = file {
                epoll.events.lock().remove(&fd);
            }
        }
        Ok(())
    }

    #[inline]
    pub fn read_inode(&self, path: &str) -> KResult<Arc<dyn INode>> {
        self.read_inode_at(AT_FDCWD as _, path, true)
    }
}

/// Check search permission before *each* component, including ".." and
/// symlink targets. The returned path is absolute when starting at the root.
fn walk(
    mut node: Arc<dyn INode>,
    path: &str,
    follow: bool,
    creds: &credentials::Credentials,
) -> KResult<(Arc<dyn INode>, String)> {
    let mut pending = String::from(path);
    let mut remaining = MAXIMUM_FOLLOW;
    let mut canonical = String::new();
    loop {
        if pending.len() + canonical.len() > 4096 {
            return Err(Errno::ENAMETOOLONG);
        }
        let mut rest = pending.trim_start_matches('/');
        let mut link = None;
        while !rest.is_empty() {
            let meta = node.metadata().map_err(fserror_to_kerror)?;
            if meta.type_ != FileType::Dir {
                return Err(Errno::ENOTDIR);
            }
            creds.check(&meta, credentials::EXEC)?;
            let (name, suffix) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
            let next = node.find(name).map_err(fserror_to_kerror)?;
            if (follow || !suffix.is_empty())
                && next.metadata().map_err(fserror_to_kerror)?.type_ == FileType::SymLink
            {
                remaining = remaining.checked_sub(1).ok_or(Errno::ELOOP)?;
                let mut buf = alloc::vec![0u8;4096];
                let len = next.read_at(0, &mut buf).map_err(fserror_to_kerror)?;
                if len == 0 {
                    return Err(Errno::ENOENT);
                }
                let target = core::str::from_utf8(&buf[..len]).map_err(|_| Errno::EINVAL)?;
                if target.starts_with('/') {
                    node = ROOT_INODE.clone();
                    canonical.clear();
                }
                link = Some(String::from(target) + suffix);
                break;
            }
            match name {
                "." => (),
                ".." => canonical.truncate(canonical.rfind('/').unwrap_or(0)),
                _ => {
                    canonical.push('/');
                    canonical.push_str(name);
                }
            }
            node = next;
            rest = suffix.trim_start_matches('/');
        }
        if let Some(target) = link {
            pending = target;
            continue;
        }
        if pending.ends_with('/')
            && node.metadata().map_err(fserror_to_kerror)?.type_ != FileType::Dir
        {
            return Err(Errno::ENOTDIR);
        }
        if canonical.is_empty() {
            canonical.push('/');
        }
        return Ok((node, canonical));
    }
}

pub const INIT_PID: u64 = 1;

/// Transfer both living children and zombies before the old parent becomes
/// waitable. A child may be exiting and notifying its parent concurrently,
/// so never take a child lock while holding its parent's lock.
fn adopt_children(process: &Arc<Mutex<Process>>) {
    let children = {
        let mut p = process.lock();
        if p.children.is_empty() || p.process_id == INIT_PID {
            return;
        }
        core::mem::take(&mut p.children)
    };
    let Ok(init) = search_by_id(INIT_PID) else {
        return;
    };
    for (id, weak) in children {
        let Some(child) = weak.upgrade() else {
            continue;
        };
        let mut child = child.lock();
        child.parent = (INIT_PID, Arc::downgrade(&init));
        init.lock().children.push((id, weak));
        if child.exited() {
            child.notify_exit();
        }
    }
}

pub fn exit_process(process: &Arc<Mutex<Process>>, status: i32) {
    adopt_children(process);
    let mut p = process.lock();
    alarm::cancel(&mut p);
    p.stopped = false;
    p.wait_status = status;
    p.opened_files.clear();
    if p.process_id == p.session.id {
        p.session.disconnect();
    }
    {
        let mut table = THREAD_TABLE.write();
        for id in p.threads.drain(..) {
            if let Some(thread) = table.remove(&id) {
                // A blocked sibling must drop its pending syscall on exit_group.
                if let Some(waker) = thread.inner.lock().signal_waker.take() {
                    waker.wake();
                }
            }
        }
    }
    // Freeze the final sample before wait4 can observe the zombie.
    p.cpu.pause();
    p.event_bus.lock().set(Event::PROCESS_QUIT);
    p.notify_exit();
    kdebug!("process {} exit with {}", p.process_id, p.wait_status);
}

pub fn register(process: &Arc<Mutex<Process>>, id: u64) {
    let mut table = KERNEL_PROCESS_LIST.write();
    process.lock().process_id = id;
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
    drop(removed);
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
