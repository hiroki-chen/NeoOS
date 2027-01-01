//! Per-process files. Directory metadata and symlink traversal must never
//! acquire the process lock because path lookup already holds the caller's.
use super::{
    Arc, Content, FsError, MapFile, Mutex, Process, Result, RwLock, String, UserNamespace, Weak,
};
use crate::{
    arch::{cpu::CPU_NUM, PAGE_SIZE},
    mm::MemoryUsage,
    process::{credentials::Ids, thread::THREAD_TABLE},
    signal::{SIG_DFL, SIG_IGN},
    sync::OnceLock,
};
use alloc::format;
use core::fmt::Write;

#[derive(Clone, Copy)]
pub(super) enum TaskFile {
    IdMap(MapFile),
    Mounts(bool),
    UserNs,
    MountNs,
    NetNs,
    IpcNs,
    UtsNs,
    PidNs,
    CgroupNs,
    Cgroup,
    Status,
    Stat,
    Statm,
    Comm,
    Cmdline,
    Auxv,
    Io,
    Maps,
    Exe,
    Cwd,
    Root,
}

impl TaskFile {
    pub const FILES: &[(&'static str, Self)] = &[
        ("mounts", Self::Mounts(false)),
        ("mountinfo", Self::Mounts(true)),
        ("uid_map", Self::IdMap(MapFile::Uid)),
        ("gid_map", Self::IdMap(MapFile::Gid)),
        ("setgroups", Self::IdMap(MapFile::Setgroups)),
        ("cgroup", Self::Cgroup),
        ("status", Self::Status),
        ("stat", Self::Stat),
        ("statm", Self::Statm),
        ("comm", Self::Comm),
        ("cmdline", Self::Cmdline),
        ("auxv", Self::Auxv),
        ("io", Self::Io),
        ("maps", Self::Maps),
        ("exe", Self::Exe),
        ("cwd", Self::Cwd),
        ("root", Self::Root),
    ];
}

#[derive(Default)]
struct Identity {
    user_ns: Option<Arc<UserNamespace>>,
    mount_id: u64,
    pid_id: u64,
    net_id: u64,
    ipc_id: u64,
    uts_id: u64,
    cgroup_id: u64,
    uid: Ids,
    gid: Ids,
    dumpable: bool,
    cmdline: Arc<str>,
    auxv: Arc<[u8]>,
    exe: String,
    cwd: String,
}

fn uniform(ids: Ids) -> Option<u32> {
    (ids.real == ids.effective && ids.saved == ids.effective).then_some(ids.effective)
}

impl Identity {
    fn reader(&self) -> Option<(u32, u32)> {
        uniform(self.uid)
            .zip(uniform(self.gid))
            .filter(|_| self.dumpable)
    }
}

pub(super) struct Task {
    target: Weak<Mutex<Process>>,
    identity: RwLock<Identity>,
}

impl Task {
    pub fn new(target: Weak<Mutex<Process>>) -> Self {
        let task = Self {
            target,
            identity: RwLock::new(Identity::default()),
        };
        if let Some(p) = task.target.upgrade() {
            task.refresh(&p.lock());
        }
        task
    }

    pub fn refresh(&self, p: &Process) {
        let mut id = self.identity.write();
        id.user_ns = p.creds.user_ns.clone();
        id.mount_id = p.creds.mount_ns.as_ref().map_or(2, |ns| ns.id);
        id.pid_id = p.creds.pid_ns.id();
        id.net_id = p.creds.net_ns.id();
        id.ipc_id = p.creds.ipc_ns.max(4);
        id.uts_id = p.creds.uts_ns.as_ref().map_or(5, |ns| ns.id);
        id.cgroup_id = p.creds.cgroup_ns.as_ref().map_or(7, |ns| ns.id);
        id.uid = p.creds.uid;
        id.gid = p.creds.gid;
        id.dumpable = p.dumpable;
        id.cmdline = p.cmdline.clone();
        id.auxv = p.auxv.clone();
        id.exe.clone_from(&p.exec_path);
        id.cwd.clone_from(&p.cwd);
    }

    pub fn is_self(&self, caller: &Arc<Mutex<Process>>) -> bool {
        self.target.as_ptr() == Arc::as_ptr(caller)
    }

    pub fn private_network(&self) -> bool {
        self.identity.read().net_id != crate::net::NetNamespace::default().id()
    }

    pub fn owner(&self) -> (usize, usize) {
        let id = self.identity.read();
        (id.uid.effective as usize, id.gid.effective as usize)
    }

    pub fn io_visible(&self, creds: &crate::process::credentials::Credentials) -> bool {
        self.identity.read().reader() == Some((creds.uid.effective, creds.gid.effective))
    }

    // Capture the access decision inputs with the actual bytes. An exec or
    // credential change between lookup and open must not mix two identities.
    pub(super) fn content(&self, file: TaskFile) -> Content {
        let id = self.identity.read();
        let reader = id.reader();
        match file {
            TaskFile::UserNs => {
                Content::Namespace("user", id.user_ns.as_ref().map_or(1, |ns| ns.id))
            }
            TaskFile::PidNs => Content::Namespace("pid", id.pid_id),
            TaskFile::NetNs => Content::Namespace("net", id.net_id),
            TaskFile::IpcNs => Content::Namespace("ipc", id.ipc_id),
            TaskFile::UtsNs => Content::Namespace("uts", id.uts_id),
            TaskFile::CgroupNs => Content::Namespace("cgroup", id.cgroup_id),
            TaskFile::MountNs => Content::Namespace("mnt", id.mount_id),
            TaskFile::IdMap(file) => Content::IdMap(
                file,
                id.user_ns.clone(),
                UserNamespace::read(id.user_ns.as_deref(), file),
            ),
            // NeoOS keeps arguments private across users. Unlike exe this
            // does not require a matching group or a dumpable target.
            TaskFile::Cmdline => Content::Cmdline {
                args: id.cmdline.clone(),
                reader: uniform(id.uid),
            },
            TaskFile::Exe => Content::Exe {
                path: id.exe.clone(),
                reader,
            },
            TaskFile::Auxv => Content::Auxv {
                bytes: id.auxv.clone(),
                reader,
            },
            TaskFile::Cwd => Content::Link(id.cwd.clone()),
            TaskFile::Root => Content::Link("/".into()),
            _ => Content::Task(file, OnceLock::new()),
        }
    }

    pub fn render(&self, file: TaskFile) -> Result<String> {
        let reader = if matches!(
            file,
            TaskFile::Status | TaskFile::Stat | TaskFile::Io | TaskFile::Cgroup
        ) {
            crate::process::thread::current()
                .ok()
                .map(|t| t.parent.lock().creds.clone())
        } else {
            None
        };
        let proc = self.target.upgrade().ok_or(FsError::EntryNotFound)?;
        let p = proc.lock();
        match file {
            TaskFile::Mounts(info) => {
                let ns = p.creds.mount_ns.clone();
                drop(p);
                return Ok(match ns {
                    Some(ns) => ns.tree.read().render(info),
                    None if info => super::system::mountinfo(),
                    None => super::mounts(),
                });
            }
            TaskFile::Cgroup => {
                let root = reader.as_ref().unwrap_or(&p.creds).cgroup_root();
                return Ok(format!("0::{}\n", p.cgroup.group().path_from(&root)));
            }
            TaskFile::Comm => return Ok(format!("{}\n", name(&p))),
            TaskFile::Io => {
                // The target may have changed credentials since path lookup.
                let caller =
                    crate::process::thread::current().map_err(|_| FsError::EntryNotFound)?;
                let creds = reader.as_ref().ok_or(FsError::EntryNotFound)?;
                if !self.is_self(&caller.parent)
                    && !creds.capable(crate::process::capabilities::SYS_PTRACE)
                    && !self.io_visible(creds)
                {
                    return Err(FsError::EntryNotFound);
                }
                let usage = p.cpu.current();
                return Ok(format!(
                    "read_bytes: {}\nwrite_bytes: {}\n",
                    usage.read_bytes, usage.write_bytes
                ));
            }
            TaskFile::Maps => {
                if p.exited() {
                    return Ok(String::new());
                }
                let vm = p.vm.clone();
                drop(p);
                let result = vm.lock().get_maps().map_err(|_| FsError::DeviceError);
                return result;
            }
            _ => {}
        }
        let usage = if p.exited() {
            MemoryUsage::default()
        } else {
            p.vm.lock().usage()
        };
        match file {
            TaskFile::Stat => Ok(stat(
                &p,
                &usage,
                &reader.as_ref().unwrap_or(&p.creds).pid_ns,
            )),
            TaskFile::Status => Ok(status(&p, &usage, reader.as_ref().unwrap_or(&p.creds))),
            TaskFile::Statm => Ok(format!(
                "{} {} {} {} 0 {} 0\n",
                usage.size,
                usage.resident,
                usage.file_resident,
                usage.text,
                usage.data + usage.stack
            )),
            _ => Err(FsError::NotFile),
        }
    }
}

fn name(p: &Process) -> &str {
    let name = p.name.rsplit('/').next().unwrap_or_default();
    &name[..name.floor_char_boundary(15)]
}

fn state(p: &Process) -> &'static str {
    if p.exited() {
        "Z (zombie)"
    } else if p.stopped {
        "T (stopped)"
    } else if p.cpu.running() {
        "R (running)"
    } else {
        "S (sleeping)"
    }
}

fn stat(p: &Process, vm: &MemoryUsage, ns: &crate::process::namespace::PidNamespace) -> String {
    let (tty, foreground) = p.session.terminal_info();
    let own = p.cpu.current();
    let [user, system] = own.ticks();
    let [child_user, child_system] = p.cpu.children.ticks();
    // Linux /proc/PID/stat. Keep all 52 fields at their ABI positions, using
    // zero for unsupported counters and addresses that must remain private.
    format!(
        "{} ({}) {} {} {} {} {tty} {foreground} \
         0 {} {} {} {} {user} {system} {child_user} {child_system} \
         20 0 {} 0 {} {} {} {} \
         0 0 0 0 0 0 0 0 0 0 0 0 17 {} 0 0 0 0 0 0 0 0 0 0 0 0 {}\n",
        ns.local(p.process_id),
        name(p).replace('\n', " "),
        &state(p)[..1],
        ns.local(p.parent.0),
        ns.local(p.process_group_id),
        ns.local(p.session.id),
        own.minor,
        p.cpu.children.minor,
        own.major,
        p.cpu.children.major,
        p.threads.len(),
        p.start_ticks,
        vm.size * PAGE_SIZE as u64,
        vm.resident,
        u64::MAX,
        p.cpu.last_cpu(),
        p.wait_status,
    )
}

fn status(
    p: &Process,
    vm: &MemoryUsage,
    reader: &crate::process::credentials::Credentials,
) -> String {
    let pid = reader.pid_ns.local(p.process_id);
    let uid = reader.local_ids(p.creds.uid, false);
    let gid = reader.local_ids(p.creds.gid, true);
    let mut out = format!(
        "Name:\t{}\nUmask:\t{:04o}\nState:\t{}\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{}\nTracerPid:\t0\n\
         Uid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nGroups:",
        name(p).replace('\\', "\\\\").replace('\n', "\\n"), p.umask, state(p), reader.pid_ns.local(p.parent.0),
        uid.real,uid.effective,uid.saved,uid.effective, gid.real,gid.effective,gid.saved,gid.effective,
    );
    for gid in p.creds.groups.iter() {
        let _ = write!(out, " {}", reader.visible(*gid, true));
    }
    out.push('\n');
    let own = p.cpu.current();
    for (field, pages) in [
        ("VmSize", vm.size),
        ("VmHWM", own.peak_pages.max(vm.resident)),
        ("VmRSS", vm.resident),
        ("RssAnon", vm.resident - vm.file_resident),
        ("RssFile", vm.file_resident),
        ("RssShmem", 0),
        ("VmData", vm.data),
        ("VmStk", vm.stack),
        ("VmExe", vm.text),
        ("VmSwap", 0),
    ] {
        let _ = writeln!(out, "{field}:\t{} kB", pages * (PAGE_SIZE / 1024) as u64);
    }
    let leader = THREAD_TABLE.read().get(&p.process_id).cloned();
    let (blocked, caps, filters) = leader.map_or_else(Default::default, |t| {
        let inner = t.inner.lock();
        (inner.sigmask.0, inner.caps, inner.filters.count())
    });
    let (mut ignored, mut caught, mut pending, mut shared) = (0u64, 0u64, 0u64, 0u64);
    for (i, action) in p.actions[1..].iter().enumerate() {
        match action.sa_handler {
            SIG_IGN => ignored |= 1 << i,
            SIG_DFL => (),
            _ => caught |= 1 << i,
        }
    }
    for (info, tid) in &p.sig_queue {
        if (1..=64).contains(&info.signo) {
            let mask = 1 << (info.signo - 1);
            if *tid < 0 {
                shared |= mask
            } else if *tid as u64 == p.process_id {
                pending |= mask
            }
        }
    }
    let _ = writeln!(
        out,
        "Threads:\t{}\nSigPnd:\t{pending:016x}\nShdPnd:\t{shared:016x}\n\
        SigBlk:\t{blocked:016x}\nSigIgn:\t{ignored:016x}\nSigCgt:\t{caught:016x}",
        p.threads.len()
    );
    let _ = writeln!(
        out,
        "CapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\nNoNewPrivs:\t{}",
        caps.inheritable, caps.permitted, caps.effective, caps.bounding, caps.ambient, caps.no_new_privs as u8
    );
    let _ = writeln!(
        out,
        "Seccomp:\t{}\nSeccomp_filters:\t{filters}",
        if filters == 0 { 0 } else { 2 }
    );
    #[cfg(feature = "turn_stats")]
    {
        let (count, contended, wait_ns, held_ns) = p.execution.turn_stats();
        let _ = writeln!(out, "KernelTurns:\t{count}\nKernelTurnsContended:\t{contended}\nKernelTurnWaitNs:\t{wait_ns}\nKernelTurnHeldNs:\t{held_ns}");
    }
    let cpus = CPU_NUM.get().copied().unwrap_or(1);
    out.push_str("Cpus_allowed:\t");
    for i in (0..cpus.div_ceil(32)).rev() {
        let _ = write!(out, "{:08x}", u32::MAX >> (32 - (cpus - i * 32).min(32)));
        if i > 0 {
            out.push(',');
        }
    }
    out.push_str("\nCpus_allowed_list:\t0");
    if cpus > 1 {
        let _ = write!(out, "-{}", cpus - 1);
    }
    let _ = writeln!(
        out,
        "\nvoluntary_ctxt_switches:\t{}\nnonvoluntary_ctxt_switches:\t{}",
        own.voluntary, own.involuntary
    );
    out
}
