//! A scheduler is a part of the operating system kernel that manages the allocation of CPU time to various processes and
//! threads. The scheduler ensures that each process and thread receives a fair share of the CPU time, and also determines
//! the order in which processes and threads are executed.
//!
//! For our simple kernel, we choose to design the most popular scheduling algorithm (Round-Robin) and Priority-based one.

use core::{
    future::Future,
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
        cpu::{cpu_id, CPU_NUM, MAX_CPU_NUM},
        interrupt::ipi::wake_cpu,
    },
    sync::mutex::SpinLockNoInterrupt as Mutex,
};

use super::thread::ThreadState;

type RRTask = (Task, TaskInfo);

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
    pub static ref FIFO_SCHEDULER: Scheduler = Scheduler::new(Box::new(Fifo::new()));

    // TODO: Choose time quantum?
    pub static ref RR_SCHEDULER: Scheduler = Scheduler::new(Box::new(RoundRobin::new(100)));

}

/// Wake outside the interrupt handler, after devices have been serviced.
pub fn notify_waiters() {
    let waiters = core::mem::take(&mut *WAITERS.lock());
    for waiter in waiters {
        waiter.wake();
    }
}

/// Sleep until the next device interrupt or scheduler timer tick.
pub async fn wait_for_interrupt() {
    let mut registered = false;
    core::future::poll_fn(|cx| {
        if registered {
            return Poll::Ready(());
        }
        registered = true;
        WAITERS.lock().push(cx.waker().clone());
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
    /// The state of the current task.
    state: Mutex<ThreadState>,
    cpu: Arc<AtomicUsize>,
}

impl Task {
    /// The thread is retired and cannot resume in userspace. The future
    /// lock joins a poll still finishing on a remote CPU. Release it
    /// before dropping pending syscalls, which may take process locks.
    pub(super) fn cancel(&self) {
        let old = core::mem::replace(&mut *self.future.lock(), Box::pin(core::future::ready(())));
        drop(old);
        self.set_waiting();
    }

    pub fn sleeping(&self) -> bool {
        let state = *self.state.lock();
        matches!(state, ThreadState::SLEEPING)
    }

    pub fn running(&self) -> bool {
        let state = *self.state.lock();
        matches!(state, ThreadState::RUNNING)
    }

    pub fn waiting(&self) -> bool {
        let state = *self.state.lock();
        matches!(state, ThreadState::WAITING)
    }

    pub fn set_running(&self) {
        *self.state.lock() = ThreadState::RUNNING;
    }

    pub fn set_waiting(&self) {
        let mut state = self.state.lock();
        if matches!(*state, ThreadState::SLEEPING) {
            RUNNABLE.fetch_add(1, Ordering::Relaxed);
            *state = ThreadState::WAITING;
            drop(state);
            wake_cpu(self.cpu.load(Ordering::Acquire));
            return;
        }
        *state = ThreadState::WAITING;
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
    /// Given a task list, decide which one should be executed; is there is no task, the scheduler needs to idle.
    fn schedule(&self) -> Option<Arc<Task>>;
    /// Pops out the first runnable process.
    fn first_ready(&self) -> Option<(Arc<Task>, Option<TaskInfo>)>;
    /// Push a task into the algorithm.
    fn add_task(&self, task: Arc<Task>, task_info: Option<TaskInfo>);
    /// Get the type.
    fn ty(&self) -> ScheduleType;
    /// Check if there is runnable task.
    fn is_empty(&self) -> bool;
    /// Init the algorithm.
    fn init(&self);
}

/// The round robin scheduling algorithm, a widely used algorithm in traditional OS. This algorithm is a real-time
/// algorithm as it responds to an event within a specific time limit.
pub struct RoundRobin {
    /// The task list.
    task_list: Mutex<VecDeque<Arc<RRTask>>>,
    ready_queue: Mutex<VecDeque<Arc<RRTask>>>,
    time_quantum: u64,
}

// A remote enqueue can race with a local dequeue. Keep adjacent CPUs'
// queue locks and mutable deque headers on separate cache lines.
#[repr(align(64))]
struct RunQueue(Mutex<VecDeque<Arc<Task>>>);

/// The CPU set is fixed before the first task is spawned. Publish the
/// index once so scheduling never modifies a shared reader counter.
pub struct Fifo {
    queues: Once<Box<[RunQueue]>>,
}

impl Fifo {
    pub const fn new() -> Self {
        Self {
            queues: Once::new(),
        }
    }

    fn queue(&self, cpu: usize) -> Option<&Mutex<VecDeque<Arc<Task>>>> {
        Some(&self.queues.get()?.get(cpu)?.0)
    }
}

impl SchedAlgorithm for Fifo {
    fn add_task(&self, task: Arc<Task>, task_info: Option<TaskInfo>) {
        let cpu = task.cpu.load(Ordering::Acquire);
        // Need to check whether this task has been already put into the queue.
        let mut task_list = self.queue(cpu).expect("invalid target CPU").lock();

        match task_list.iter().position(|cur| Arc::ptr_eq(cur, &task)) {
            Some(idx) => {
                let task = task_list.remove(idx).unwrap();
                task_list.push_back(task);
            }

            None if task_info.is_some_and(|info| info.urgent) => task_list.push_front(task),
            None => task_list.push_back(task),
        }
        drop(task_list);
        wake_cpu(cpu);
    }

    fn first_ready(&self) -> Option<(Arc<Task>, Option<TaskInfo>)> {
        let mut queue = self.queue(cpu_id())?.lock();
        let idx = queue.iter().position(|task| task.waiting())?;
        Some((queue.remove(idx)?, None))
    }

    fn schedule(&self) -> Option<Arc<Task>> {
        self.first_ready().map(|(task, _)| task)
    }

    fn ty(&self) -> ScheduleType {
        ScheduleType::Fifo
    }

    fn is_empty(&self) -> bool {
        self.queue(cpu_id())
            .is_none_or(|queue| !queue.lock().iter().any(|task| task.waiting()))
    }

    fn init(&self) {
        self.queues.call_once(|| {
            (0..*CPU_NUM.get().unwrap())
                .map(|_| RunQueue(Mutex::new(VecDeque::new())))
                .collect()
        });
    }
}

impl SchedAlgorithm for RoundRobin {
    fn schedule(&self) -> Option<Arc<Task>> {
        unimplemented!()
    }

    fn add_task(&self, task: Arc<Task>, task_info: Option<TaskInfo>) {
        unimplemented!()
    }

    fn first_ready(&self) -> Option<(Arc<Task>, Option<TaskInfo>)> {
        unimplemented!()
    }

    fn ty(&self) -> ScheduleType {
        ScheduleType::RoundRobin
    }

    fn is_empty(&self) -> bool {
        unimplemented!()
    }

    fn init(&self) {
        unimplemented!()
    }
}

impl RoundRobin {
    pub const fn new(time_quantum: u64) -> Self {
        Self {
            task_list: Mutex::new(VecDeque::new()),
            ready_queue: Mutex::new(VecDeque::new()),
            time_quantum,
        }
    }
}

/// The kernel scheduler. It uses a set of policies and rules to determine how to allocate CPU time. For example, the CFS
/// scheduler uses a concept called "fairness" to determine which process or thread should receive CPU time next. The CFS
/// scheduler also maintains a red-black tree of all runnable processes, which allows it to quickly find the process that
/// has been waiting the longest.
pub struct Scheduler {
    /// The scheduling algorithm trait object.
    algorithm: Box<dyn SchedAlgorithm>,
}

impl Scheduler {
    pub const fn new(algorithm: Box<dyn SchedAlgorithm>) -> Self {
        Self { algorithm }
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
            state: Mutex::new(ThreadState::WAITING),
            cpu,
        });
        let handle = Arc::downgrade(&task);
        self.add_task(task, task_info);
        handle
    }

    fn add_task(&self, task: Arc<Task>, task_info: Option<TaskInfo>) {
        self.algorithm.add_task(task, task_info);
    }

    pub fn yield_and_add(&self, task: Arc<Task>) {
        self.algorithm.add_task(task, None);
    }

    /// Called with local interrupts disabled. A remote enqueue either
    /// precedes this final queue check or leaves an IPI pending for STI+HLT.
    pub fn idle(&self, primary: bool) {
        let idle = &IDLE[cpu_id()];
        if !primary {
            idle.store(true, Ordering::Release);
        }
        if self.algorithm.is_empty() {
            crate::arch::interrupt::wait();
        }
        idle.store(false, Ordering::Release);
    }

    /// Poll one ready task. Only an empty local run queue permits HLT.
    pub fn start_schedule(&self) -> bool {
        // Pick only one thread/process/task (anyway, in the view of the kernel, they are the same) at once.
        if let Some((task, task_info)) = self.algorithm.first_ready() {
            task.set_running();

            // Make an explicit poll.
            let waker = waker_ref(&task);
            let mut ctx = Context::from_waker(&waker);

            // Still not ok. Add to the task list again.
            if task.future.lock().as_mut().poll(&mut ctx).is_pending() {
                // A wake during poll (including yield_now) must survive Pending.
                let mut state = task.state.lock();
                if matches!(*state, ThreadState::RUNNING) {
                    *state = ThreadState::SLEEPING;
                    RUNNABLE.fetch_sub(1, Ordering::Relaxed);
                }
                drop(state);
                self.add_task(task.clone(), task_info);
            } else {
                RUNNABLE.fetch_sub(1, Ordering::Relaxed);
            }
            return true;
        }
        false
    }

    pub fn init(&self) {
        self.algorithm.init();
    }

    /// This function gets called by the timer code, with HZ frequency. We call it with interrupts disabled.
    pub fn schedule_tick(&self) {
        // TODO.
    }
}
