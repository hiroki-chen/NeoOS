//! Per-CPU execution queues with round-robin user time slices and a FIFO fallback.

use core::{
    future::Future,
    marker::PhantomData,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};

use alloc::{
    boxed::Box,
    collections::VecDeque,
    sync::{Arc, Weak},
    vec::Vec,
};
use lazy_static::lazy_static;
use spin::Once;
use woke::{waker_ref, Woke};

use crate::{
    arch::{
        cpu::{cpu_id, BSP_ID, CPU_NUM, MAX_CPU_NUM},
        interrupt::ipi::{preempt_cpus, wake_cpu},
    },
    sync::mutex::{MutexGuard, SpinLockNoInterrupt as Mutex, SpinNoInterrupt},
};

// Running and ready tasks both count. State transitions are serialized by
// the task's lock so repeated wakes only contribute once.
static RUNNABLE: AtomicU64 = AtomicU64::new(0);
static IDLE: [AtomicBool; MAX_CPU_NUM] = [const { AtomicBool::new(false) }; MAX_CPU_NUM];

fn try_claim(cpu: usize) -> bool {
    let idle = &IDLE[cpu];
    idle.load(Ordering::Relaxed) && idle.swap(false, Ordering::AcqRel)
}

/// Prefer CPUs that ran a previous batch of this process's workers.
/// Only exiting threads contribute hints. A blocked worker may wake
/// again and needs a separate CPU from its newly created peers.
#[derive(Default)]
pub(crate) struct WorkerCpus([u64; MAX_CPU_NUM.div_ceil(64)]);

impl WorkerCpus {
    pub(crate) fn release(&mut self) {
        let cpu = cpu_id();
        self.0[cpu / 64] |= 1 << (cpu % 64);
    }

    pub(super) fn claim(&mut self) -> usize {
        for (i, word) in self.0.iter_mut().enumerate() {
            while *word != 0 {
                let cpu = i * 64 + word.trailing_zeros() as usize;
                *word &= *word - 1;
                if try_claim(cpu) {
                    return cpu;
                }
            }
        }
        claim_idle_cpu().unwrap_or_else(cpu_id)
    }
}

/// Spread independent tasks over idle processors. A short-lived worker
/// can go back to sleep before its next sibling is forked. Start scanning
/// after the last claim so that worker's CPU doesn't collect every sibling.
pub fn claim_idle_cpu() -> Option<usize> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let count = (*CPU_NUM.get()?).min(IDLE.len());
    if count <= 1 {
        return None;
    }
    // NEXT is only a hint. The atomic swap arbitrates competing claims.
    let start = NEXT.load(Ordering::Relaxed);
    let cpu = (start..count).chain(0..start).find(|&cpu| try_claim(cpu))?;
    NEXT.store((cpu + 1) % count, Ordering::Relaxed);
    Some(cpu)
}
pub fn runnable() -> u64 {
    RUNNABLE.load(Ordering::Relaxed)
}

lazy_static! {
    static ref WAITERS: Mutex<Vec<Waker>> = Mutex::new(Vec::new());
    pub static ref SCHEDULER: Scheduler = if cfg!(feature = "fifo_scheduler") {
        Scheduler::new(Box::new(Fifo::new()))
    } else {
        Scheduler::new(Box::new(RoundRobin::new(1)))
    };
}

/// Wake outside the interrupt handler, after devices have been serviced.
pub fn notify_waiters() {
    let waiters = core::mem::take(&mut *WAITERS.lock());
    for waiter in waiters {
        waiter.wake();
    }
}

/// Wake a task after the next device interrupt or scheduler timer tick.
pub(crate) fn wake_on_interrupt(waker: &Waker) {
    WAITERS.lock().push(waker.clone());
}

/// Sleep until the next device interrupt or scheduler timer tick.
pub async fn wait_for_interrupt() {
    let mut registered = false;
    core::future::poll_fn(|cx| {
        if registered {
            return Poll::Ready(());
        }
        registered = true;
        wake_on_interrupt(cx.waker());
        Poll::Pending
    })
    .await
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScheduleType {
    Fifo,
    RoundRobin,
    Priority,
}

/// An abstract task type; must be asynchronous. A task is simply a top most level future. Executors will poll on
/// a list of task futures that will poll their child executors.
pub struct Task {
    /// A task can be executed by different threads, so we need to protect the future by a mutual exclusive lock.
    future: Mutex<Pin<Box<dyn Future<Output = ()> + 'static + Send>>>,
    state: Mutex<TaskState>,
    cpu: Arc<AtomicUsize>,
    pinned: AtomicBool,
}

// Only the poller may publish a Running or Notified task. In particular,
// an exec can change its target CPU before returning Pending.
enum TaskState {
    Queued,
    Running(u64),
    PipeRead,
    Notified,
    Sleeping {
        queue: Weak<RunQueue>,
        slot: usize,
        peers: Option<Weak<[Arc<RunQueue>]>>,
    },
    Complete,
}

impl Task {
    /// Keep the task on its CPU even if that CPU is vacated.
    pub(super) fn pin(&self, pinned: bool) {
        self.pinned.store(pinned, Ordering::Release);
    }

    /// Only a short poll ending in a blocking pipe read may follow a
    /// handoff. Leave compute-heavy stages on their own CPUs.
    pub(super) fn pipe_wait(&self) {
        let mut state = self.state.lock();
        if let TaskState::Running(start) = *state {
            let elapsed = crate::arch::cpu::tsc().wrapping_sub(start);
            if crate::arch::cpu::tsc_duration(elapsed).as_micros() < 40 {
                *state = TaskState::PipeRead;
            }
        }
    }

    /// The thread is retired and cannot resume in userspace. The future
    /// lock joins a poll still finishing on a remote CPU. Release it
    /// before dropping pending syscalls, which may take process locks.
    pub(super) fn cancel(&self) {
        let old = core::mem::replace(&mut *self.future.lock(), Box::pin(core::future::ready(())));
        drop(old);
        self.set_waiting();
    }

    fn set_waiting(&self) {
        let mut state = self.state.lock();
        match &*state {
            TaskState::Sleeping { queue, slot, peers } => {
                let Some(queue) = queue.upgrade() else { return };
                let slot = *slot;
                // A claim can clear IDLE before a CPU actually wakes. Treat
                // that as a reason to keep the existing placement.
                let peers = peers
                    .as_ref()
                    .filter(|_| IDLE[queue.cpu].load(Ordering::Acquire))
                    .and_then(Weak::upgrade);
                // Claim the slot exactly once. The queue retains the strong
                // reference even when no event source kept a Waker.
                *state = TaskState::Queued;
                RUNNABLE.fetch_add(1, Ordering::Relaxed);
                drop(state);
                queue.wake(slot, peers.as_deref());
            }
            TaskState::Running(_) | TaskState::PipeRead => *state = TaskState::Notified,
            TaskState::Notified | TaskState::Queued | TaskState::Complete => {}
        }
    }
}

impl Woke for Task {
    fn wake_by_ref(arc_self: &Arc<Self>) {
        arc_self.set_waiting()
    }
}

/// Some additional task information.
#[derive(Debug, Default, Clone, Copy)]
pub struct TaskInfo {
    urgent: bool,
    arrival_time: u64,
    burst_time: u64,
    completion_time: u64,
    start_time: u64,
    waiting_time: u64,
}

impl TaskInfo {
    /// Give a newly submitted kernel task the next available FIFO turn.
    /// Subsequent wakeups and yields keep the normal scheduling order.
    pub(crate) fn urgent() -> Self {
        Self {
            urgent: true,
            ..Self::default()
        }
    }
}

/// The scheduling algorithm trait.
pub trait SchedAlgorithm: Send + Sync {
    /// Round-robin slice in bootstrap CPU timer ticks, or legacy FIFO timing.
    fn quantum(&self) -> Option<usize> {
        None
    }
    /// Called by an outgoing user thread before it yields its time slice.
    fn balance(&self, _target: &AtomicUsize) {}
    /// Given a task list, decide which one should be executed; is there is no task, the scheduler needs to idle.
    fn schedule(&self) -> Option<Arc<Task>>;
    /// Pops out the first runnable process.
    fn first_ready(&self) -> Option<(Arc<Task>, Option<TaskInfo>)>;
    /// Push a task into the algorithm.
    fn add_task(&self, task: Arc<Task>, task_info: Option<TaskInfo>);
    /// Park a pending task or requeue it if woken during poll.
    fn pending(&self, task: Arc<Task>);
    /// Get the type.
    fn ty(&self) -> ScheduleType;
    /// Check if there is runnable task.
    fn is_empty(&self) -> bool;
    /// Init the algorithm.
    fn init(&self);
    /// Move the ready tasks of this CPU to others.
    fn vacate(&self) -> Option<Vacancy> {
        None
    }
}

/// The current CPU accepts no tasks until this is dropped.
pub struct Vacancy {
    queue: Arc<RunQueue>,
    // Drop it on the same CPU, before the poll returns.
    _cpu_local: PhantomData<*mut ()>,
}

impl Drop for Vacancy {
    fn drop(&mut self) {
        self.queue.inner.lock().vacated = None;
    }
}

/// Rotation uses the same enqueue, sleep and wake transitions as FIFO.
/// A time-slice interrupt also rotates a user task that never blocks.
pub struct RoundRobin {
    fifo: Fifo,
    time_quantum: usize,
    next_cpu: AtomicUsize,
}

// A remote enqueue can race with a local dequeue. Keep adjacent CPUs'
// queue locks and mutable deque headers on separate cache lines.
#[repr(align(64))]
struct RunQueue {
    cpu: usize,
    polling: AtomicBool,
    inner: Mutex<QueueState>,
}

#[derive(Default)]
struct QueueState {
    ready: VecDeque<Arc<Task>>,
    sleepers: slab::Slab<Arc<Task>>,
    kick_pending: bool,
    last_sender: Option<usize>,
    poll_budget: usize,
    // The queues to use instead during long synchronous work on this CPU.
    vacated: Option<Arc<[Arc<RunQueue>]>>,
}

const REPLY_SPINS: usize = 1024;
// A halted vCPU can take several ordinary polling windows to resume.
// Allow a single longer window only after forwarding a short pipe wake
// to a halted CPU with no polling peer to take it.
const COLD_REPLY_SPINS: usize = 6 * REPLY_SPINS;

impl RunQueue {
    /// In a serial chain A -> B -> C, A may already be waiting for a
    /// reply when B wakes C. Prefer that polling CPU over waking a halted
    /// CPU. Never wait for a second queue lock while holding the first.
    fn wake(&self, slot: usize, peers: Option<&[Arc<RunQueue>]>) {
        let sender = cpu_id();
        let candidate = peers.and_then(|queues| {
            let mut src = queues.get(sender)?.inner.try_lock()?;
            let cpu = src.last_sender?;
            if sender == self.cpu || cpu == sender || !src.ready.is_empty() {
                return None;
            }
            let previous = queues.get(cpu)?;
            if cpu != self.cpu && previous.polling.load(Ordering::Relaxed) {
                Some(previous)
            } else {
                src.poll_budget = COLD_REPLY_SPINS;
                None
            }
        });
        if let Some(peer) = candidate {
            // The Sleeping -> Queued transition gives us sole ownership
            // of this slot. A timeout in between must fall back to home.
            let task = self.inner.lock().sleepers.remove(slot);
            if let Some(mut dest) = peer.inner.try_lock() {
                if peer.polling.load(Ordering::Relaxed) && dest.ready.is_empty() {
                    task.cpu.store(peer.cpu, Ordering::Release);
                    dest.ready.push_back(task);
                    dest.last_sender = Some(sender);
                    dest.poll_budget = REPLY_SPINS;
                    peer.polling.store(false, Ordering::Relaxed);
                    return;
                }
            }
            self.publish(sender, true, false, |_| task);
        } else {
            self.publish(sender, true, false, |q| q.sleepers.remove(slot));
        }
    }

    fn publish(
        &self,
        sender: usize,
        wake: bool,
        urgent: bool,
        take: impl FnOnce(&mut QueueState) -> Arc<Task>,
    ) {
        let mut q = self.inner.lock();
        let task = take(&mut q);
        if let Some(peers) = &q.vacated {
            if !task.pinned.load(Ordering::Acquire) {
                let peers = peers.clone();
                drop(q);
                return self.relocate(task, &peers, sender, wake, urgent);
            }
        }
        self.enqueue(q, task, sender, wake, urgent);
    }

    /// Prefer an idle CPU, then any other, and the boot CPU last. The
    /// caller owns the queued task but holds no queue lock. If all CPUs
    /// are vacated, the task has to wait for its own.
    fn relocate(
        &self,
        task: Arc<Task>,
        peers: &[Arc<RunQueue>],
        sender: usize,
        wake: bool,
        urgent: bool,
    ) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let start = NEXT.fetch_add(1, Ordering::Relaxed);
        let primary = BSP_ID.get().copied().unwrap_or(0) as usize;
        let others = (0..peers.len())
            .map(|i| start.wrapping_add(i) % peers.len())
            .filter(|&cpu| cpu != primary);
        for cpu in claim_idle_cpu().into_iter().chain(others).chain([primary]) {
            let Some(peer) = peers.get(cpu).filter(|_| cpu != self.cpu) else {
                continue;
            };
            let q = peer.inner.lock();
            if q.vacated.is_none() {
                task.cpu.store(cpu, Ordering::Release);
                return peer.enqueue(q, task, sender, wake, urgent);
            }
        }
        self.enqueue(self.inner.lock(), task, sender, wake, urgent);
    }

    fn enqueue(
        &self,
        mut q: MutexGuard<'_, QueueState, SpinNoInterrupt>,
        task: Arc<Task>,
        sender: usize,
        wake: bool,
        urgent: bool,
    ) {
        let remote = self.cpu != sender;
        if urgent {
            q.ready.push_front(task);
        } else {
            q.ready.push_back(task);
        }
        q.last_sender = (wake && remote && q.ready.len() == 1).then_some(sender);
        // Preserve a remote wake's polling opportunity across local
        // handoffs, even though those invalidate the placement hint.
        if wake && remote {
            q.poll_budget = REPLY_SPINS;
        }
        // A busy CPU may need preemption even with a local backlog.
        // Coalesce only until its next dequeue, under the same lock as
        // the final empty check before STI + HLT. IDLE is a placement
        // hint that can be cleared by a fork, not a wakeup handshake.
        if remote && !q.kick_pending {
            q.kick_pending = true;
            if self.polling.load(Ordering::Relaxed) {
                self.polling.store(false, Ordering::Relaxed);
                return;
            }
            drop(q);
            wake_cpu(self.cpu);
        }
    }

    fn pop(&self) -> Option<Arc<Task>> {
        let mut q = self.inner.lock();
        // A peer just woke a sleeper here. Give a short pipe/futex reply
        // one chance to arrive before halting an AP. Do not spin on timer
        // wakeups or delay the boot CPU's device service.
        let budget = if q.ready.is_empty() {
            q.last_sender = None;
            core::mem::take(&mut q.poll_budget)
        } else {
            0
        };
        if budget != 0 && self.cpu != BSP_ID.get().copied().unwrap_or(0) as usize && runnable() != 0
        {
            self.polling.store(true, Ordering::Relaxed);
            drop(q);
            for _ in 0..budget {
                if !self.polling.load(Ordering::Relaxed) {
                    break;
                }
                core::hint::spin_loop();
            }
            // A sender can skip the IPI only between these two locked
            // checks. The flag is a hint; the lock publishes the task.
            q = self.inner.lock();
            self.polling.store(false, Ordering::Relaxed);
        }
        q.kick_pending = false;
        q.ready.pop_front()
    }
}

/// The CPU set is fixed before the first task is spawned. Publish the
/// index once so scheduling never modifies a shared reader counter.
pub struct Fifo {
    queues: Once<Arc<[Arc<RunQueue>]>>,
}

impl Fifo {
    pub const fn new() -> Self {
        Self {
            queues: Once::new(),
        }
    }

    fn queue(&self, cpu: usize) -> Option<&Arc<RunQueue>> {
        self.queues.get()?.get(cpu)
    }
}

impl SchedAlgorithm for Fifo {
    fn add_task(&self, task: Arc<Task>, task_info: Option<TaskInfo>) {
        let cpu = task.cpu.load(Ordering::Acquire);
        let queue = self.queue(cpu).expect("invalid target CPU");
        let urgent = task_info.is_some_and(|info| info.urgent);
        queue.publish(cpu_id(), false, urgent, |_| task);
    }

    fn pending(&self, task: Arc<Task>) {
        let mut state = task.state.lock();
        if matches!(*state, TaskState::Notified) {
            *state = TaskState::Queued;
            drop(state);
            self.add_task(task, None);
        } else {
            debug_assert!(matches!(
                *state,
                TaskState::Running(_) | TaskState::PipeRead
            ));
            let cpu = task.cpu.load(Ordering::Acquire);
            let queue = self.queue(cpu).expect("invalid target CPU");
            // Lock order is task then queue. Dequeue must drop the queue
            // lock before touching task state. No waker can see a half-park.
            let slot = queue.inner.lock().sleepers.insert(task.clone());
            *state = TaskState::Sleeping {
                queue: Arc::downgrade(queue),
                slot,
                peers: matches!(*state, TaskState::PipeRead)
                    .then(|| Arc::downgrade(self.queues.get().unwrap())),
            };
            RUNNABLE.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn first_ready(&self) -> Option<(Arc<Task>, Option<TaskInfo>)> {
        Some((self.queue(cpu_id())?.pop()?, None))
    }

    fn schedule(&self) -> Option<Arc<Task>> {
        self.first_ready().map(|(task, _)| task)
    }

    fn ty(&self) -> ScheduleType {
        ScheduleType::Fifo
    }

    fn is_empty(&self) -> bool {
        self.queue(cpu_id())
            .is_none_or(|queue| queue.inner.lock().ready.is_empty())
    }

    fn init(&self) {
        self.queues.call_once(|| {
            (0..*CPU_NUM.get().unwrap())
                .map(|cpu| {
                    Arc::new(RunQueue {
                        cpu,
                        polling: AtomicBool::new(false),
                        inner: Mutex::new(QueueState::default()),
                    })
                })
                .collect()
        });
    }

    fn vacate(&self) -> Option<Vacancy> {
        let peers = self.queues.get()?;
        let cpu = cpu_id();
        let queue = peers.get(cpu)?;
        let ready = {
            let mut q = queue.inner.lock();
            if peers.len() < 2 || q.vacated.is_some() {
                return None;
            }
            q.vacated = Some(peers.clone());
            core::mem::take(&mut q.ready)
        };
        for task in ready {
            queue.publish(cpu, false, false, |_| task);
        }
        Some(Vacancy {
            queue: queue.clone(),
            _cpu_local: PhantomData,
        })
    }
}

impl SchedAlgorithm for RoundRobin {
    fn quantum(&self) -> Option<usize> {
        Some(self.time_quantum)
    }

    fn balance(&self, target: &AtomicUsize) {
        let here = cpu_id();
        // Keep explicit CPU changes (e.g. exec). Only move the outgoing
        // thread if another local task is already ready to take its place.
        if target.load(Ordering::Acquire) != here || self.fifo.is_empty() {
            return;
        }
        let count = self.fifo.queues.get().unwrap().len();
        let probes = count.min(4);
        let start = self.next_cpu.fetch_add(probes, Ordering::Relaxed);
        for offset in 0..probes {
            let cpu = start.wrapping_add(offset) % count;
            if cpu != here && try_claim(cpu) {
                // The task is still exclusively owned by its poller. Only
                // pending() can publish it after restoring the previous CR3.
                target.store(cpu, Ordering::Release);
                break;
            }
        }
    }

    fn pending(&self, task: Arc<Task>) {
        self.fifo.pending(task);
    }

    fn schedule(&self) -> Option<Arc<Task>> {
        self.fifo.schedule()
    }

    fn add_task(&self, task: Arc<Task>, task_info: Option<TaskInfo>) {
        self.fifo.add_task(task, task_info);
    }

    fn first_ready(&self) -> Option<(Arc<Task>, Option<TaskInfo>)> {
        self.fifo.first_ready()
    }

    fn ty(&self) -> ScheduleType {
        ScheduleType::RoundRobin
    }

    fn is_empty(&self) -> bool {
        self.fifo.is_empty()
    }

    fn init(&self) {
        self.fifo.init();
    }

    fn vacate(&self) -> Option<Vacancy> {
        self.fifo.vacate()
    }
}

impl RoundRobin {
    pub const fn new(time_quantum: usize) -> Self {
        assert!(time_quantum > 0);
        Self {
            fifo: Fifo::new(),
            time_quantum,
            next_cpu: AtomicUsize::new(0),
        }
    }
}

/// Each secondary CPU owns its bit. A placement claim can consume IDLE
/// without the CPU leaving HLT, so the timer needs a separate active set.
pub struct Scheduler {
    algorithm: Box<dyn SchedAlgorithm>,
    active: [AtomicU64; MAX_CPU_NUM.div_ceil(64)],
}

impl Scheduler {
    pub const fn new(algorithm: Box<dyn SchedAlgorithm>) -> Self {
        Self {
            algorithm,
            active: [const { AtomicU64::new(0) }; MAX_CPU_NUM.div_ceil(64)],
        }
    }

    pub fn spawn<F>(
        &self,
        future: F,
        cpu: Arc<AtomicUsize>,
        task_info: Option<TaskInfo>,
    ) -> Weak<Task>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        kdebug!(
            "spawn(): the scheduler {:?} is spawning new thread!",
            self.algorithm.ty()
        );

        RUNNABLE.fetch_add(1, Ordering::Relaxed);
        let task = Arc::new(Task {
            future: Mutex::new(Box::pin(future)),
            state: Mutex::new(TaskState::Queued),
            cpu,
            pinned: AtomicBool::new(false),
        });
        let handle = Arc::downgrade(&task);
        self.add_task(task, task_info);
        handle
    }

    fn add_task(&self, task: Arc<Task>, task_info: Option<TaskInfo>) {
        self.algorithm.add_task(task, task_info);
    }

    /// Secondary CPUs register before the first user poll and after HLT.
    pub fn online(&self, cpu: usize) {
        self.active[cpu / 64].fetch_or(1 << (cpu % 64), Ordering::Relaxed);
    }

    /// Called with local interrupts disabled. A remote enqueue either
    /// precedes this final queue check or leaves an IPI pending for STI+HLT.
    pub fn idle(&self, primary: bool) {
        let cpu = cpu_id();
        let idle = &IDLE[cpu];
        if !primary {
            self.active[cpu / 64].fetch_and(!(1 << (cpu % 64)), Ordering::Relaxed);
            idle.store(true, Ordering::Release);
        }
        if self.algorithm.is_empty() {
            crate::arch::interrupt::wait();
        }
        idle.store(false, Ordering::Release);
        if !primary {
            self.online(cpu);
        }
    }

    /// Poll one ready task. Only an empty local run queue permits HLT.
    pub fn start_schedule(&self) -> bool {
        // Pick only one thread/process/task (anyway, in the view of the kernel, they are the same) at once.
        let Some((task, _)) = self.algorithm.first_ready() else {
            return false;
        };
        *task.state.lock() = TaskState::Running(crate::arch::cpu::tsc());
        let result = {
            let waker = waker_ref(&task);
            let mut ctx = Context::from_waker(&waker);
            task.future.lock().as_mut().poll(&mut ctx)
        };
        if result.is_pending() {
            self.algorithm.pending(task);
        } else {
            *task.state.lock() = TaskState::Complete;
            RUNNABLE.fetch_sub(1, Ordering::Relaxed);
        }
        true
    }

    pub fn init(&self) {
        self.algorithm.init();
    }

    pub(super) fn balance(&self, target: &AtomicUsize) {
        self.algorithm.balance(target);
    }

    /// Call this before synchronous work that can hold the CPU for much
    /// longer than a time slice. Tasks that are ready here or wake up in
    /// the meantime run on other CPUs, except for a vfork child.
    pub fn vacate(&self) -> Option<Vacancy> {
        self.algorithm.vacate()
    }

    /// Only the boot CPU supplies timer ticks. Rotate busy APs even when
    /// running a single user thread, so pending signals can be delivered.
    /// The IRQ path neither takes run-queue locks nor migrates tasks.
    pub fn schedule_tick(&self, ticks: usize) -> bool {
        let quantum = self.algorithm.quantum();
        // FIFO keeps the original three-tick AP interval and each BSP tick.
        let expired = ticks.is_multiple_of(quantum.unwrap_or(3));
        if expired {
            preempt_cpus(&self.active);
        }
        expired || quantum.is_none()
    }
}

#[cfg(test)]
mod handoff_tests {
    use super::*;

    #[test]
    fn only_an_empty_still_polling_sender_accepts_the_reader() {
        // Simulate the three queues independently of the test runner's
        // global CPU count. CPU 0 is currently passing the token.
        let sender = cpu_id();
        let prior = sender + 1;
        let home = sender + 2;
        let queues: Vec<_> = (0..=home)
            .map(|cpu| {
                Arc::new(RunQueue {
                    cpu,
                    polling: AtomicBool::new(false),
                    inner: Mutex::new(QueueState::default()),
                })
            })
            .collect();
        let task = || {
            Arc::new(Task {
                cpu: Arc::new(AtomicUsize::new(home)),
                state: Mutex::new(TaskState::Queued),
                future: Mutex::new(Box::pin(core::future::ready(()))),
                pinned: AtomicBool::new(false),
            })
        };

        for (polling, busy, expected) in [
            (true, false, prior),
            (false, false, home),
            (true, true, home),
        ] {
            queues[sender].inner.lock().last_sender = Some(prior);
            queues[prior].polling.store(polling, Ordering::Relaxed);
            if busy {
                queues[prior].inner.lock().ready.push_back(task());
            }
            let reader = task();
            let slot = queues[home].inner.lock().sleepers.insert(reader.clone());
            queues[home].wake(slot, Some(&queues));
            assert_eq!(reader.cpu.load(Ordering::Acquire), expected);
            assert!(queues[home].inner.lock().sleepers.is_empty());
            assert!(Arc::ptr_eq(&queues[expected].pop().unwrap(), &reader));
            if busy {
                assert!(!Arc::ptr_eq(&queues[prior].pop().unwrap(), &reader));
            }
            assert!(queues
                .iter()
                .all(|queue| queue.inner.lock().ready.is_empty()));
            if expected == prior {
                assert!(!queues[prior].polling.load(Ordering::Relaxed));
            }
        }
    }
}
