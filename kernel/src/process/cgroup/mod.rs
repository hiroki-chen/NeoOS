//! Control groups version 2. The hierarchy holds whole processes and covers
//! membership, freezing, killing, CPU time, the pids controller and device
//! filters. Controllers that the kernel cannot enforce are not listed in
//! cgroup.controllers, so that runtimes do not rely on them.
//!
//! Lock order: process, then HIERARCHY, then one group's state (or a parent
//! followed by its child). Take a list of members and release all of these
//! locks before taking the lock of a member.
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    sync::Arc,
    vec,
    vec::Vec,
};
use core::{
    iter::successors,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

use self::device::{Access, Program};
use super::{search_by_id, Process, KERNEL_PROCESS_LIST};
use crate::{
    error::{Errno, KResult},
    signal::{send_signal, SigInfo, Signal},
    sync::{mutex::SpinLockNoInterrupt as Mutex, LazyLock},
    vfs::Metadata,
};

pub(crate) mod device;

/// Also the limit without a value, "max".
const UNLIMITED: u64 = u64::MAX;
const MAX_DEPTH: usize = 32;
const MAX_GROUPS: u64 = 4096;
const MAX_FILTERS: usize = 64;
static GROUPS: AtomicU64 = AtomicU64::new(1);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Serializes changes to the shape of the tree and its controllers.
static HIERARCHY: Mutex<()> = Mutex::new(());

pub(crate) static ROOT: LazyLock<Arc<Cgroup>> =
    LazyLock::new(|| Arc::new(Cgroup::new(None, String::new())));

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owner {
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
}

pub(crate) struct Cgroup {
    pub id: u64,
    name: String,
    parent: Option<Arc<Cgroup>>,
    frozen: AtomicBool,
    // The pids controller counts the threads of the whole subtree. The root
    // has no counters, so ordinary forks do not share a cache line.
    tasks: AtomicU64,
    peak: AtomicU64,
    limit: AtomicU64,
    refused: AtomicU64,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    children: BTreeMap<String, Arc<Cgroup>>,
    /// Live processes. Empty in the root, which owns all others.
    members: BTreeSet<u64>,
    dead: bool,
    /// Whether subtree_control enables pids, the only controller.
    pids: bool,
    /// User and total cycles of processes that exited or moved away.
    departed: [u64; 2],
    /// The highest times in cpu.stat so far. A process that leaves during
    /// the sum is missing there, but reported times must not decrease.
    reported: [u64; 2],
    filters: Vec<Arc<Program>>,
    /// Files with an owner other than the creator of the group. The name of
    /// the directory itself is empty.
    owners: BTreeMap<&'static str, Owner>,
    creator: (u32, u32),
}

impl State {
    fn owner(&self, file: &'static str, mode: u16) -> Owner {
        let (uid, gid) = self.creator;
        let default = Owner { uid, gid, mode };
        self.owners.get(file).copied().unwrap_or(default)
    }
}

/// The cgroup of a process. Protected by the process lock.
#[derive(Default)]
pub(crate) struct Membership {
    /// None stands for the root.
    group: Option<Arc<Cgroup>>,
    /// Cycles already charged to earlier groups.
    base: [u64; 2],
}

/// Room for one new thread. Dropping it returns the room.
pub(crate) struct Charge(Option<Arc<Cgroup>>);

impl Drop for Charge {
    fn drop(&mut self) {
        if let Some(group) = &self.0 {
            group.uncharge(1);
        }
    }
}

impl Charge {
    /// The caller has added a thread to a process of this group.
    pub fn commit(mut self) {
        self.0 = None;
    }

    /// The new process is still unknown to its parent, whose lock the caller
    /// holds. A concurrent kill or freeze takes that lock for the parent, so
    /// it either finds the child here or precedes the fork.
    pub fn join(mut self, child: &mut Process) {
        let Some(group) = self.0.take() else { return };
        group.state.lock().members.insert(child.process_id);
        child.frozen = group.frozen();
        child.cgroup.group = Some(group);
    }
}

impl Membership {
    pub fn group(&self) -> Arc<Cgroup> {
        self.group.as_ref().unwrap_or(&ROOT).clone()
    }

    pub fn charge(&self) -> KResult<Charge> {
        if let Some(group) = &self.group {
            group.try_charge()?;
        }
        Ok(Charge(self.group.clone()))
    }

    pub fn uncharge(&self, threads: usize) {
        if let Some(group) = &self.group {
            group.uncharge(threads as u64);
        }
    }

    /// `want` uses the permission bits of the credentials module.
    pub fn allows_device(&self, meta: &Metadata, want: u16) -> bool {
        self.allows(Access::new(meta, want))
    }

    pub fn allows_mknod(&self, block: bool, number: usize) -> bool {
        self.allows(Access::mknod(block, number))
    }

    fn allows(&self, access: Access) -> bool {
        let group = self.group.as_ref().unwrap_or(&ROOT);
        group.allows_device(access)
    }

    /// A zombie no longer populates its group, but counts as one task until
    /// its parent has reaped it.
    pub fn exit(&self, pid: u64, threads: usize, cycles: [u64; 2]) {
        if let Some(group) = &self.group {
            group.uncharge(threads.saturating_sub(1) as u64);
            group.leave(pid, self.used(cycles));
        }
    }

    fn used(&self, cycles: [u64; 2]) -> [u64; 2] {
        [0, 1].map(|i| cycles[i].saturating_sub(self.base[i]))
    }
}

impl Process {
    /// Hold all threads before they return to userspace or continue a system
    /// call. A pending SIGKILL takes precedence.
    fn set_frozen(&mut self, frozen: bool) {
        let frozen = frozen && !self.killed();
        if self.frozen != frozen {
            self.frozen = frozen;
            self.execution.invalidate_syscalls();
            if !frozen {
                self.wake_threads();
            }
        }
    }
}

/// /proc/cgroups. Hierarchy 0 is the unified one.
pub(crate) fn controllers() -> String {
    let groups = GROUPS.load(Ordering::Relaxed);
    format!("#subsys_name\thierarchy\tnum_cgroups\tenabled\npids\t0\t{groups}\t1\n")
}

fn sum(total: &mut [u64; 2], other: [u64; 2]) {
    for (total, other) in total.iter_mut().zip(other) {
        *total = total.saturating_add(other);
    }
}

impl Cgroup {
    fn new(parent: Option<Arc<Self>>, name: String) -> Self {
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            name,
            parent,
            frozen: AtomicBool::new(false),
            tasks: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            limit: AtomicU64::new(UNLIMITED),
            refused: AtomicU64::new(0),
            state: Mutex::new(State::default()),
        }
    }

    pub fn is_root(&self) -> bool {
        self.parent.is_none()
    }

    pub fn parent(&self) -> Option<&Arc<Self>> {
        self.parent.as_ref()
    }

    /// This group and all of its ancestors.
    fn lineage(&self) -> impl Iterator<Item = &Self> {
        successors(Some(self), |group| group.parent.as_deref())
    }

    pub fn dead(&self) -> bool {
        self.state.lock().dead
    }

    // Counters

    fn try_charge(&self) -> KResult<()> {
        for group in self.lineage().filter(|g| !g.is_root()) {
            let count = group.tasks.fetch_add(1, Ordering::Relaxed) + 1;
            if count > group.limit.load(Ordering::Relaxed) {
                group.refused.fetch_add(1, Ordering::Relaxed);
                for charged in self.lineage() {
                    charged.tasks.fetch_sub(1, Ordering::Relaxed);
                    if core::ptr::eq(charged, group) {
                        break;
                    }
                }
                return Err(Errno::EAGAIN);
            }
            group.peak.fetch_max(count, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Moving a process may exceed a limit.
    fn charge(&self, threads: u64) {
        for group in self.lineage().filter(|g| !g.is_root()) {
            let count = group.tasks.fetch_add(threads, Ordering::Relaxed) + threads;
            group.peak.fetch_max(count, Ordering::Relaxed);
        }
    }

    fn uncharge(&self, threads: u64) {
        for group in self.lineage().filter(|g| !g.is_root()) {
            group.tasks.fetch_sub(threads, Ordering::Relaxed);
        }
    }

    fn leave(&self, pid: u64, cycles: [u64; 2]) {
        let mut state = self.state.lock();
        state.members.remove(&pid);
        sum(&mut state.departed, cycles);
    }

    // Tree

    /// This group and its descendants, parents first.
    fn subtree(self: &Arc<Self>) -> Vec<Arc<Self>> {
        let mut groups = vec![self.clone()];
        let mut next = 0;
        while next < groups.len() {
            let group = groups[next].clone();
            groups.extend(group.state.lock().children.values().cloned());
            next += 1;
        }
        groups
    }

    pub fn children(&self) -> Vec<(String, Arc<Self>)> {
        let state = self.state.lock();
        let children = state.children.iter();
        children.map(|(n, g)| (n.clone(), g.clone())).collect()
    }

    pub fn child(&self, name: &str) -> Option<Arc<Self>> {
        self.state.lock().children.get(name).cloned()
    }

    /// The control files belong to the creator. A later chown of the
    /// directory does not hand over the limits that apply to it.
    pub fn create(self: &Arc<Self>, name: &str, owner: Owner) -> KResult<Arc<Self>> {
        if name.len() > 255 || name.contains('\n') {
            return Err(Errno::EINVAL);
        }
        let _hierarchy = HIERARCHY.lock();
        let mut state = self.state.lock();
        if state.dead {
            return Err(Errno::ENOENT);
        }
        if state.children.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        if self.lineage().count() > MAX_DEPTH || GROUPS.load(Ordering::Relaxed) >= MAX_GROUPS {
            return Err(Errno::ENOSPC);
        }
        GROUPS.fetch_add(1, Ordering::Relaxed);
        let child = Arc::new(Self::new(Some(self.clone()), name.into()));
        {
            let mut state = child.state.lock();
            state.creator = (owner.uid, owner.gid);
            state.owners.insert("", owner);
        }
        state.children.insert(name.into(), child.clone());
        Ok(child)
    }

    pub fn remove(&self, name: &str) -> KResult<()> {
        let _hierarchy = HIERARCHY.lock();
        let mut state = self.state.lock();
        let child = state.children.get(name).cloned().ok_or(Errno::ENOENT)?;
        {
            let mut child = child.state.lock();
            if !child.members.is_empty() || !child.children.is_empty() {
                return Err(Errno::EBUSY);
            }
            child.dead = true;
            child.filters.clear();
            sum(&mut state.departed, child.departed);
        }
        state.children.remove(name);
        GROUPS.fetch_sub(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn contains(&self, other: &Self) -> bool {
        other.lineage().any(|group| core::ptr::eq(group, self))
    }

    /// The path of this group as seen from the root of a cgroup namespace.
    pub fn path_from(&self, root: &Self) -> String {
        let mut path = String::new();
        let common = root.lineage().find(|g| g.contains(self)).unwrap_or(&ROOT);
        for _ in root.lineage().take_while(|g| !core::ptr::eq(*g, common)) {
            path.push_str("/..");
        }
        let mut names: Vec<_> = self
            .lineage()
            .take_while(|g| !core::ptr::eq(*g, common))
            .map(|g| g.name.as_str())
            .collect();
        names.reverse();
        for name in names {
            path.push('/');
            path.push_str(name);
        }
        if path.is_empty() {
            path.push('/');
        }
        if self.dead() {
            path.push_str(" (deleted)");
        }
        path
    }

    // Membership

    /// Move a whole process here. `allowed` receives the closest common
    /// ancestor of both groups and decides about the caller's permission.
    pub fn attach(
        self: &Arc<Self>,
        process: &Mutex<Process>,
        allowed: impl FnOnce(&Self, &Self) -> KResult<()>,
    ) -> KResult<()> {
        let mut p = process.lock();
        if p.exited() {
            return Err(Errno::ESRCH);
        }
        let pid = p.process_id;
        let old = p.cgroup.group();
        let common = old.lineage().find(|g| g.contains(self)).unwrap_or(&ROOT);
        allowed(&old, common)?;
        {
            let mut state = self.state.lock();
            if state.dead {
                return Err(Errno::ENODEV);
            }
            if !self.is_root() {
                // Processes live in the leaves of a controlled subtree.
                if state.pids {
                    return Err(Errno::EBUSY);
                }
                state.members.insert(pid);
            }
        }
        if Arc::ptr_eq(&old, self) {
            return Ok(());
        }
        let threads = p.threads.len() as u64;
        let cycles = p.cpu.current().cycles();
        self.charge(threads);
        old.uncharge(threads);
        old.leave(pid, p.cgroup.used(cycles));
        p.cgroup = Membership {
            group: (!self.is_root()).then(|| self.clone()),
            base: cycles,
        };
        p.set_frozen(self.frozen());
        Ok(())
    }

    /// The live processes of this group alone.
    pub fn members(&self) -> Vec<u64> {
        if !self.is_root() {
            return self.state.lock().members.iter().copied().collect();
        }
        let processes: Vec<_> = KERNEL_PROCESS_LIST.read().values().cloned().collect();
        let mut members = Vec::new();
        for process in processes {
            let p = process.lock();
            if p.cgroup.group.is_none() && !p.exited() {
                members.push(p.process_id);
            }
        }
        members
    }

    fn all_members(self: &Arc<Self>) -> Vec<u64> {
        self.subtree().iter().flat_map(|g| g.members()).collect()
    }

    // Control

    fn frozen(&self) -> bool {
        self.lineage().any(|g| g.frozen.load(Ordering::SeqCst))
    }

    pub fn freeze_requested(&self) -> bool {
        self.frozen.load(Ordering::SeqCst)
    }

    pub fn freeze(self: &Arc<Self>, freeze: bool) {
        self.frozen.store(freeze, Ordering::SeqCst);
        // A process that arrives after this snapshot finds the new state.
        for pid in self.all_members() {
            if let Ok(process) = search_by_id(pid) {
                let mut p = process.lock();
                // It may have moved in the meantime.
                let frozen = p.cgroup.group().frozen();
                p.set_frozen(frozen);
            }
        }
    }

    /// Send SIGKILL to the subtree. Fork fails once its caller has been
    /// killed, so this ends after the children of the last forks.
    pub fn kill(self: &Arc<Self>) {
        let mut killed = BTreeSet::new();
        loop {
            let mut members = self.all_members();
            members.retain(|pid| killed.insert(*pid));
            if members.is_empty() {
                return;
            }
            for process in members.into_iter().filter_map(|pid| search_by_id(pid).ok()) {
                send_signal(process, -1, SigInfo::new(Signal::SIGKILL as i32, 128));
            }
        }
    }

    pub fn has_pids(&self) -> bool {
        self.parent.as_ref().is_none_or(|p| p.state.lock().pids)
    }

    pub fn subtree_pids(&self) -> bool {
        self.state.lock().pids
    }

    pub fn control_subtree(&self, text: &str) -> KResult<()> {
        const UNAVAILABLE: [&str; 7] = ["cpu", "cpuset", "io", "memory", "hugetlb", "rdma", "misc"];
        let mut pids = None;
        for token in text.split_ascii_whitespace() {
            let (name, enable) = match token.split_at_checked(1) {
                Some(("+", name)) => (name, true),
                Some(("-", name)) => (name, false),
                _ => return Err(Errno::EINVAL),
            };
            match name {
                "pids" => pids = Some(enable),
                name if UNAVAILABLE.contains(&name) && !enable => (),
                name if UNAVAILABLE.contains(&name) => return Err(Errno::ENOENT),
                _ => return Err(Errno::EINVAL),
            }
        }
        let Some(enable) = pids else { return Ok(()) };
        let _hierarchy = HIERARCHY.lock();
        if enable && !self.has_pids() {
            return Err(Errno::ENOENT);
        }
        let mut state = self.state.lock();
        if state.dead {
            return Err(Errno::ENODEV);
        }
        if state.pids == enable {
            return Ok(());
        }
        if enable {
            if !state.members.is_empty() {
                return Err(Errno::EBUSY);
            }
        } else {
            if state.children.values().any(|g| g.state.lock().pids) {
                return Err(Errno::EBUSY);
            }
            for child in state.children.values() {
                child.limit.store(UNLIMITED, Ordering::Relaxed);
            }
        }
        state.pids = enable;
        Ok(())
    }

    pub fn limit_pids(&self, text: &str) -> KResult<()> {
        let limit = match text {
            "max" => UNLIMITED,
            text => text.parse::<u32>().map_err(|_| Errno::EINVAL)?.into(),
        };
        // Disabling the controller resets the limit under the same lock.
        let _hierarchy = HIERARCHY.lock();
        if !self.has_pids() {
            return Err(Errno::ENODEV);
        }
        self.limit.store(limit, Ordering::Relaxed);
        Ok(())
    }

    // Reports

    pub fn events(self: &Arc<Self>) -> String {
        let members = self.all_members();
        // Report a freeze only when no thread can still be executing.
        let frozen = self.frozen()
            && members.iter().all(|&pid| {
                search_by_id(pid).is_ok_and(|p| {
                    let p = p.lock();
                    p.exited() || (p.frozen && !p.cpu.running())
                })
            });
        let populated = !members.is_empty();
        format!(
            "populated {}\nfrozen {}\n",
            u8::from(populated),
            u8::from(frozen)
        )
    }

    pub fn stat(self: &Arc<Self>) -> String {
        let descendants = self.subtree().len() - 1;
        format!("nr_descendants {descendants}\nnr_dying_descendants 0\n")
    }

    pub fn cpu_stat(self: &Arc<Self>) -> String {
        let mut cycles = [0; 2];
        if self.is_root() {
            cycles = super::usage::total_cycles();
        } else {
            for group in self.subtree() {
                let (members, departed) = {
                    let state = group.state.lock();
                    (state.members.clone(), state.departed)
                };
                sum(&mut cycles, departed);
                for process in members.iter().filter_map(|&pid| search_by_id(pid).ok()) {
                    let p = process.lock();
                    if p.cgroup
                        .group
                        .as_ref()
                        .is_some_and(|g| Arc::ptr_eq(g, &group))
                    {
                        sum(&mut cycles, p.cgroup.used(p.cpu.current().cycles()));
                    }
                }
            }
            let reported = &mut self.state.lock().reported;
            for (reported, cycles) in reported.iter_mut().zip(&mut cycles) {
                *cycles = (*cycles).max(*reported);
                *reported = *cycles;
            }
        }
        let [user, total] = cycles.map(|c| crate::arch::cpu::tsc_duration(c).as_micros());
        let system = total.saturating_sub(user);
        format!("usage_usec {total}\nuser_usec {user}\nsystem_usec {system}\n")
    }

    pub fn pids_current(&self) -> u64 {
        self.tasks.load(Ordering::Relaxed)
    }

    pub fn pids_peak(&self) -> u64 {
        self.peak.load(Ordering::Relaxed)
    }

    pub fn pids_refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    pub fn pids_limit(&self) -> Option<u64> {
        Some(self.limit.load(Ordering::Relaxed)).filter(|&n| n != UNLIMITED)
    }

    // Ownership

    pub fn owner(&self, file: &'static str, mode: u16) -> Owner {
        self.state.lock().owner(file, mode)
    }

    /// Check and replace the owner in one step.
    pub fn change_owner(
        &self,
        file: &'static str,
        mode: u16,
        change: impl FnOnce(Owner) -> KResult<Owner>,
    ) -> KResult<()> {
        let mut state = self.state.lock();
        let old = state.owner(file, mode);
        let new = change(old)?;
        if new != old {
            state.owners.insert(file, new);
        }
        Ok(())
    }

    // Device filters

    /// Every filter of the group and its ancestors has to agree.
    pub fn allows_device(&self, access: Access) -> bool {
        self.lineage().all(|group| {
            let filters = group.state.lock().filters.clone();
            filters.iter().all(|filter| filter.allows(access))
        })
    }

    pub fn attach_filter(&self, filter: Arc<Program>, old: Option<&Program>) -> KResult<()> {
        let mut state = self.state.lock();
        if state.dead {
            return Err(Errno::ENODEV);
        }
        let filters = &mut state.filters;
        if filters.iter().any(|f| Arc::ptr_eq(f, &filter)) {
            return Err(Errno::EINVAL);
        }
        if let Some(old) = old {
            let slot = filters.iter_mut().find(|f| core::ptr::eq(&***f, old));
            *slot.ok_or(Errno::ENOENT)? = filter;
        } else if filters.len() == MAX_FILTERS {
            return Err(Errno::E2BIG);
        } else {
            filters.push(filter);
        }
        Ok(())
    }

    pub fn detach_filter(&self, filter: &Program) -> KResult<()> {
        let filters = &mut self.state.lock().filters;
        let position = filters.iter().position(|f| core::ptr::eq(&**f, filter));
        filters.remove(position.ok_or(Errno::ENOENT)?);
        Ok(())
    }

    pub fn filters(&self) -> Vec<Arc<Program>> {
        self.state.lock().filters.clone()
    }
}
