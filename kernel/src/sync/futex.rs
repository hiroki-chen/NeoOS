//! Process-local futex queues. Each bucket serializes compare-and-enqueue
//! with wake, including clear_child_tid. No bucket holder may acquire the
//! process or VM lock, sleep, or wait for a kernel turn.
use alloc::{collections::VecDeque, sync::Arc};
use core::{
    future::poll_fn,
    sync::atomic::{fence, AtomicBool, AtomicU32, AtomicUsize, Ordering},
    task::{Poll, Waker},
    time::Duration,
};

use crate::{
    arch::{
        cpu::{cpu_id, CPU_NUM, MAX_CPU_NUM},
        interrupt::timer::monotonic,
        mm::paging::PageTableBehaviors,
    },
    error::{Errno, KResult},
    process::{scheduler::wait_for_interrupt, thread::Thread},
    sync::mutex::SpinLockNoInterrupt as Mutex,
};

/// Only valid while this CPU stays active in the address space. A
/// missing page must fault in through the ordinary syscall path.
pub(crate) fn resident_word(thread: &Thread, addr: u64, retry_busy: bool) -> Option<&AtomicU32> {
    let space = thread.vm();
    // A broadcast can send many peers through this check at once.
    // Use only bounded try-locks while active. A thread invalidating
    // mappings may itself be waiting for us to leave the active set.
    let mut lock = space.try_lock();
    if retry_busy && lock.is_none() {
        for _ in 0..16 {
            for _ in 0..8 {
                core::hint::spin_loop();
            }
            lock = space.try_lock();
            if lock.is_some() {
                break;
            }
        }
    }
    let mut vm = lock?;
    let word = vm.get_slice::<AtomicU32>(addr, 1).ok()?;
    let page = x86_64::VirtAddr::new(addr);
    let entry = vm.page_table().get_entry(page).ok()?;
    (entry.present() && entry.user()).then_some(&word[0])
}

// Keep unrelated addresses on independent cache lines. Retain the small
// FIFO across wakeups to avoid allocating on every lock handoff.
#[repr(align(64))]
struct Bucket {
    occupied: AtomicBool,
    queue: Mutex<VecDeque<Registration>>,
}

impl Default for Bucket {
    fn default() -> Self {
        Self {
            occupied: AtomicBool::new(false),
            queue: Mutex::new(VecDeque::new()),
        }
    }
}

impl Bucket {
    // Both kinds of waiter publish occupancy before the final comparison.
    fn enqueue(
        &self,
        word: &AtomicU32,
        expected: u32,
        deadline: Option<Duration>,
        reg: Registration,
    ) -> KResult<()> {
        let mut queue = self.queue.lock();
        self.occupied.store(true, Ordering::SeqCst);
        let error = if word.load(Ordering::SeqCst) != expected {
            Errno::EAGAIN
        } else if deadline.is_some_and(|end| monotonic() >= end) {
            Errno::ETIMEDOUT
        } else {
            queue.push_back(reg);
            return Ok(());
        };
        if queue.is_empty() {
            self.occupied.store(false, Ordering::Release);
        }
        Err(error)
    }

    fn with_queue<R>(&self, f: impl FnOnce(&mut VecDeque<Registration>) -> R) -> R {
        let mut queue = self.queue.lock();
        let result = f(&mut queue);
        if queue.is_empty() {
            self.occupied.store(false, Ordering::Release);
        }
        result
    }
}

#[derive(Default)]
pub(crate) struct Futexes {
    buckets: [Bucket; 16],
}

// Only one synchronous wait can run on a CPU with interrupts disabled.
// Its slot must be unlinked before that CPU can enter another wait.
#[repr(align(64))]
struct Handoff(AtomicBool);
static HANDOFF: [Handoff; MAX_CPU_NUM] = [const { Handoff(AtomicBool::new(false)) }; MAX_CPU_NUM];

enum Notify {
    Active(&'static AtomicBool),
    Parked(Waker, Arc<AtomicUsize>),
}

struct Registration {
    addr: u64,
    tid: u64,
    mask: u32,
    notify: Notify,
}

impl Futexes {
    fn index(addr: u64) -> usize {
        // Mix page bits too. Many thread-local locks have equal offsets.
        let word = addr >> 2;
        let hash = word.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        (hash >> 60) as usize
    }

    fn bucket(&self, addr: u64) -> &Bucket {
        &self.buckets[Self::index(addr)]
    }

    /// Try to complete an untimed WAIT without taking a process ticket.
    /// The active set pins the word. No user reference goes into the queue.
    pub(crate) fn try_handoff(
        &self,
        word: &AtomicU32,
        expected: u32,
        tid: u64,
        last_wait_woken: bool,
    ) -> bool {
        if CPU_NUM.get().copied().unwrap_or(1) < 2 {
            return false;
        }
        let addr = word.as_ptr() as u64;
        let bucket = self.bucket(addr);
        let done = &HANDOFF[cpu_id()].0;
        // The previous registration was removed before this CPU could
        // return to userspace. Only the new waker can write this slot.
        done.store(false, Ordering::Relaxed);
        let reg = Registration {
            addr,
            tid,
            mask: u32::MAX,
            notify: Notify::Active(done),
        };
        if bucket.enqueue(word, expected, None, reg).is_err() {
            return false;
        }
        // A previous wake warrants a longer window for the waker to
        // reach us in a batch. Bound the time spent with interrupts off.
        // Poll only the local slot, without holding the bucket lock.
        let spins = if last_wait_woken { 1536 } else { 256 };
        for _ in 0..spins {
            if done.load(Ordering::Acquire) {
                return true;
            }
            core::hint::spin_loop();
        }
        // WAKE publishes completion while holding the same lock. Either
        // it selected us, or our unobserved probe is withdrawn and the
        // full syscall must compare the word again before sleeping.
        bucket.with_queue(|q| {
            if let Some(i) = q.iter().position(|r| r.tid == tid) {
                q.remove(i);
                false
            } else {
                debug_assert!(done.load(Ordering::Acquire));
                true
            }
        })
    }

    pub fn wake(&self, addr: u64, count: usize) -> usize {
        self.wake_mask(addr, count, u32::MAX)
    }

    pub fn wake_mask(&self, addr: u64, count: usize, mask: u32) -> usize {
        let bucket = self.bucket(addr);
        // Order the caller's store before checking for waiters. Paired
        // with the waiter's store before rechecking the user word, this
        // prevents both parties from missing the other's update.
        fence(Ordering::SeqCst);
        if count == 0 || !bucket.occupied.load(Ordering::Acquire) {
            return 0;
        }
        let matches = |r: &Registration| r.addr == addr && r.mask & mask != 0;
        if count == 1 {
            // Signal active slots under the lock so withdrawal cannot
            // race a late store. Wake a scheduled task after unlocking.
            let mut parked = None;
            let count = bucket.with_queue(|q| {
                let Some(index) = q.iter().position(matches) else {
                    return 0;
                };
                match q.remove(index).unwrap().notify {
                    Notify::Active(done) => done.store(true, Ordering::Release),
                    Notify::Parked(waker, _) => parked = Some(waker),
                }
                1
            });
            if let Some(waker) = parked {
                waker.wake();
            }
            return count;
        }
        bucket.with_queue(|q| {
            let mut woken = 0;
            q.retain(|r| {
                if woken == count || !matches(r) {
                    return true;
                }
                match &r.notify {
                    Notify::Active(done) => done.store(true, Ordering::Release),
                    Notify::Parked(waker, _) => waker.wake_by_ref(),
                }
                woken += 1;
                false
            });
            woken
        })
    }

    /// Wake the first waiters, then transfer the next ones without waking
    /// them. musl uses this to hand a condition variable to its mutex.
    pub fn requeue(
        &self,
        from: u64,
        to: u64,
        wake: usize,
        count: usize,
        compare: Option<(&AtomicU32, u32)>,
    ) -> KResult<usize> {
        let src = Self::index(from);
        let dst = Self::index(to);
        loop {
            // Always lock in bucket order. Two distinct words may collide.
            let mut first = self.buckets[src.min(dst)].queue.lock();
            let mut second = (src != dst).then(|| self.buckets[src.max(dst)].queue.lock());
            let (source, mut target) = if src > dst {
                (second.as_deref_mut().unwrap(), Some(&mut *first))
            } else {
                (&mut *first, second.as_deref_mut())
            };
            // A synchronous probe must withdraw from its original bucket.
            // Release both locks and let its bounded spin finish before
            // moving it. A probe selected for wake can complete in place.
            if source
                .iter()
                .filter(|r| r.addr == from)
                .skip(wake)
                .take(count)
                .any(|r| matches!(r.notify, Notify::Active(_)))
            {
                continue;
            }
            self.buckets[dst].occupied.store(true, Ordering::SeqCst);
            let result = if compare
                .is_some_and(|(word, expected)| word.load(Ordering::SeqCst) != expected)
            {
                Err(Errno::EAGAIN)
            } else {
                let mut affected = 0;
                // Stage colliding transfers until all existing destination
                // waiters have regained their position in the shared FIFO.
                let mut moved = VecDeque::new();
                for _ in 0..source.len() {
                    let mut reg = source.pop_front().unwrap();
                    if reg.addr != from || affected == wake + count {
                        source.push_back(reg);
                        continue;
                    }
                    if affected < wake {
                        match reg.notify {
                            Notify::Active(done) => done.store(true, Ordering::Release),
                            Notify::Parked(waker, _) => waker.wake(),
                        }
                    } else {
                        let Notify::Parked(_, bucket) = &reg.notify else {
                            unreachable!()
                        };
                        bucket.store(dst, Ordering::Release);
                        reg.addr = to;
                        if from == to {
                            source.push_back(reg);
                        } else {
                            target.as_deref_mut().unwrap_or(&mut moved).push_back(reg);
                        }
                    }
                    affected += 1;
                }
                source.append(&mut moved);
                Ok(affected)
            };
            if source.is_empty() {
                self.buckets[src].occupied.store(false, Ordering::Release);
            }
            if target.is_some_and(|q| q.is_empty()) {
                self.buckets[dst].occupied.store(false, Ordering::Release);
            }
            return result;
        }
    }
}

/// A thread has at most one blocking futex syscall at a time.
struct Waiter<'a> {
    futexes: &'a Futexes,
    location: &'a AtomicUsize,
    tid: u64,
    queued: bool,
}

impl Waiter<'_> {
    fn registered(&self, remove: bool) -> bool {
        loop {
            let index = self.location.load(Ordering::Acquire);
            let bucket = &self.futexes.buckets[index];
            let mut q = bucket.queue.lock();
            if self.location.load(Ordering::Acquire) != index {
                continue;
            }
            let Some(i) = q.iter().position(|r| r.tid == self.tid) else {
                return false;
            };
            if remove {
                q.remove(i);
                if q.is_empty() {
                    bucket.occupied.store(false, Ordering::Release);
                }
            }
            return true;
        }
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        if self.queued {
            self.registered(true);
        }
    }
}

pub async fn wait(
    thread: &Thread,
    addr: u64,
    expected: u32,
    mask: u32,
    deadline: Option<Duration>,
) -> KResult<usize> {
    let futexes = &thread.execution.futexes;
    let index = Futexes::index(addr);
    let bucket = &futexes.buckets[index];
    thread.futex_bucket.store(index, Ordering::Relaxed);
    let mut waiter = Waiter {
        futexes,
        location: &thread.futex_bucket,
        tid: thread.id(),
        queued: false,
    };
    loop {
        let ready = poll_fn(|cx| {
            if !waiter.queued {
                let word = thread.vm().lock().get_slice::<AtomicU32>(addr, 1)?;
                // Fault in the page outside the bucket lock. The kernel
                // turn pins this mapping until the second comparison.
                if word[0].load(Ordering::SeqCst) != expected {
                    return Poll::Ready(Err(Errno::EAGAIN));
                }
                bucket.enqueue(
                    &word[0],
                    expected,
                    deadline,
                    Registration {
                        addr,
                        tid: waiter.tid,
                        mask,
                        notify: Notify::Parked(cx.waker().clone(), thread.futex_bucket.clone()),
                    },
                )?;
                waiter.queued = true;
            } else if !waiter.registered(false) {
                waiter.queued = false;
                return Poll::Ready(Ok(true));
            }
            match deadline {
                None => Poll::Pending,
                Some(end) if monotonic() >= end => Poll::Ready(Err(Errno::ETIMEDOUT)),
                Some(_) => Poll::Ready(Ok(false)),
            }
        })
        .await?;
        if ready {
            return Ok(0);
        }
        wait_for_interrupt().await;
    }
}
