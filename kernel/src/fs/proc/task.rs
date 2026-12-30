//! Per-process files. Directory metadata and symlink traversal must never
//! acquire the process lock because path lookup already holds the caller's.
use super::{Arc, FsError, Mutex, Process, Result, RwLock, String, Weak};
use crate::{
    arch::{cpu::CPU_NUM, PAGE_SIZE},
    mm::MemoryUsage,
    process::thread::THREAD_TABLE,
    signal::{SIG_DFL, SIG_IGN},
};
use alloc::format;
use core::fmt::Write;

#[derive(Clone, Copy)]
pub(super) enum TaskFile {
    Status,
    Stat,
    Statm,
    Comm,
    Cmdline,
    Maps,
    Exe,
    Cwd,
    Root,
}

impl TaskFile {
    pub const FILES: &[(&'static str, Self)] = &[
        ("status", Self::Status),
        ("stat", Self::Stat),
        ("statm", Self::Statm),
        ("comm", Self::Comm),
        ("cmdline", Self::Cmdline),
        ("maps", Self::Maps),
        ("exe", Self::Exe),
        ("cwd", Self::Cwd),
        ("root", Self::Root),
    ];
}

#[derive(Default)]
struct Identity {
    uid: usize,
    gid: usize,
    exe: String,
    cwd: String,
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
        id.uid = p.creds.uid.effective as usize;
        id.gid = p.creds.gid.effective as usize;
        id.exe.clone_from(&p.exec_path);
        id.cwd.clone_from(&p.cwd);
    }

    pub fn is_self(&self, caller: &Arc<Mutex<Process>>) -> bool {
        self.target.as_ptr() == Arc::as_ptr(caller)
    }

    pub fn owner(&self) -> (usize, usize) {
        let id = self.identity.read();
        (id.uid, id.gid)
    }

    pub fn link(&self, file: TaskFile) -> Option<String> {
        match file {
            TaskFile::Exe => Some(self.identity.read().exe.clone()),
            TaskFile::Cwd => Some(self.identity.read().cwd.clone()),
            TaskFile::Root => Some("/".into()),
            _ => None,
        }
    }

    pub fn render(&self, file: TaskFile) -> Result<String> {
        let proc = self.target.upgrade().ok_or(FsError::EntryNotFound)?;
        let p = proc.lock();
        match file {
            TaskFile::Comm => return Ok(format!("{}\n", name(&p))),
            TaskFile::Cmdline => {
                return Ok(if p.exited() {
                    String::new()
                } else {
                    String::from(&*p.cmdline)
                })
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
            TaskFile::Stat => Ok(stat(&p, &usage)),
            TaskFile::Status => Ok(status(&p, &usage)),
            TaskFile::Statm => Ok(format!(
                "{} {} 0 {} 0 {} 0\n",
                usage.size,
                usage.resident,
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

fn stat(p: &Process, vm: &MemoryUsage) -> String {
    let (tty, foreground) = p.session.terminal_info();
    let [user, system] = p.cpu.current().ticks();
    let [child_user, child_system] = p.cpu.children.ticks();
    // Linux /proc/PID/stat. Keep all 52 fields at their ABI positions, using
    // zero for unsupported counters and addresses that must remain private.
    format!(
        "{} ({}) {} {} {} {} {tty} {foreground} \
         0 0 0 0 0 {user} {system} {child_user} {child_system} \
         20 0 {} 0 {} {} {} {} \
         0 0 0 0 0 0 0 0 0 0 0 0 17 {} 0 0 0 0 0 0 0 0 0 0 0 0 {}\n",
        p.process_id,
        name(p).replace('\n', " "),
        &state(p)[..1],
        p.parent.0,
        p.process_group_id,
        p.session.id,
        p.threads.len(),
        p.start_ticks,
        vm.size * PAGE_SIZE as u64,
        vm.resident,
        u64::MAX,
        p.cpu.last_cpu(),
        p.wait_status,
    )
}

fn status(p: &Process, vm: &MemoryUsage) -> String {
    let pid = p.process_id;
    let uid = p.creds.uid;
    let gid = p.creds.gid;
    let mut out = format!(
        "Name:\t{}\nUmask:\t{:04o}\nState:\t{}\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{}\nTracerPid:\t0\n\
         Uid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nGroups:",
        name(p).replace('\\', "\\\\").replace('\n', "\\n"), p.umask, state(p), p.parent.0,
        uid.real,uid.effective,uid.saved,uid.effective, gid.real,gid.effective,gid.saved,gid.effective,
    );
    for gid in p.creds.groups.iter() {
        let _ = write!(out, " {gid}");
    }
    out.push('\n');
    for (field, pages) in [
        ("VmSize", vm.size),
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
    let leader = THREAD_TABLE.read().get(&pid).cloned();
    let blocked = leader.map_or(0, |t| t.inner.lock().sigmask.0);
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
            } else if *tid as u64 == pid {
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
    out.push('\n');
    out
}
