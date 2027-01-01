//! Event registrations for poll, select, epoll and blocking socket calls.
//!
//! A call that finds nothing ready registers a `Poller` with each object it
//! examines, checks them once more and sleeps. The object keeps a weak
//! reference in its `Pollers` and wakes it on the next change. Nothing has
//! to be removed when the call returns or is interrupted by a signal.
//! Registrations last for one wakeup. A call that sleeps again registers
//! again, since a wakeup can also change the set of objects to watch.
use crate::{
    arch::{cpu::cpu_id, interrupt::timer::monotonic},
    process::scheduler::wake_on_interrupt,
    sync::mutex::SpinLockNoInterrupt as Mutex,
    sys::PollEvents,
};
use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{cell::Cell, future::poll_fn, mem, task::Poll, task::Waker, time::Duration};

/// One sleep of a call waiting for any of several objects.
pub struct Poller {
    waker: Arc<Waker>,
    deadline: Cell<Option<Duration>>,
    tick: Cell<bool>,
    shard: Option<usize>,
}

impl Poller {
    fn new(waker: &Waker, deadline: Option<Duration>) -> Self {
        Self {
            waker: Arc::new(waker.clone()),
            deadline: Cell::new(deadline),
            tick: Cell::new(false),
            shard: None,
        }
    }

    /// An object without event support, or whose state also depends on the
    /// time. Look at it again after the next device interrupt or timer tick.
    pub fn tick(&self) {
        self.tick.set(true);
    }

    /// The state of an object can change at this time without an event.
    pub fn wake_at(&self, time: Duration) {
        let end = self.deadline.get().map_or(time, |end| end.min(time));
        self.deadline.set(Some(end));
    }

    // Called last, when the task is about to sleep.
    fn arm(&mut self) {
        if self.tick.get() {
            // This also rechecks the deadline on every tick.
            wake_on_interrupt(&self.waker);
        } else if let Some(key) = self.key() {
            let shard = cpu_id() % SHARDS;
            self.shard = Some(shard);
            TIMERS[shard]
                .0
                .lock()
                .insert(key, Arc::downgrade(&self.waker));
        }
    }

    // A live waker's address distinguishes equal deadlines.
    fn key(&self) -> Option<(Duration, usize)> {
        Some((self.deadline.get()?, Arc::as_ptr(&self.waker) as usize))
    }
}

impl Drop for Poller {
    fn drop(&mut self) {
        if let (Some(shard), Some(key)) = (self.shard, self.key()) {
            TIMERS[shard].0.lock().remove(&key);
        }
    }
}

/// The sleeping calls to wake when an object changes. Keep this under the
/// lock that protects the object's state.
#[derive(Default)]
pub(crate) struct Pollers(Vec<(Weak<Waker>, u16)>);

impl Pollers {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Call this before checking the object's state for the last time.
    /// Errors and hangups are always of interest.
    pub fn add(&mut self, poller: &Poller, events: u16) {
        // Drop the entries of calls that have returned, once per doubling.
        if self.0.len() == self.0.capacity() {
            self.0.retain(|(waker, _)| waker.strong_count() != 0);
        }
        let events = events | (PollEvents::ERR | PollEvents::HUP).bits();
        self.0.push((Arc::downgrade(&poller.waker), events));
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether `take` would find anybody to wake.
    pub fn waiting(&self, events: PollEvents) -> bool {
        self.0
            .iter()
            .any(|(waker, mask)| mask & events.bits() != 0 && waker.strong_count() != 0)
    }

    /// Remove the calls waiting for any of these events. HUP selects all of
    /// them, including those to register elsewhere after a new connection.
    pub fn take(&mut self, events: PollEvents) -> Wakeups {
        let selected = |mask: u16| mask & events.bits() != 0;
        if self.0.iter().all(|&(_, mask)| selected(mask)) {
            return Wakeups(mem::take(&mut self.0));
        }
        let mut taken = Vec::new();
        self.0.retain_mut(|(waker, mask)| {
            if selected(*mask) {
                taken.push((mem::take(waker), *mask));
            }
            !selected(*mask)
        });
        Wakeups(taken)
    }
}

/// Wakes its calls when dropped. Release the object's lock first.
#[derive(Default)]
#[must_use = "dropping this under the object's lock delays the woken tasks"]
pub(crate) struct Wakeups(Vec<(Weak<Waker>, u16)>);

impl Drop for Wakeups {
    fn drop(&mut self) {
        for (waker, _) in &self.0 {
            if let Some(waker) = waker.upgrade() {
                waker.wake_by_ref();
            }
        }
    }
}

// Calls with a timeout insert and remove one entry each time they sleep.
// Spread them over the CPUs. Only the boot CPU visits all of the shards.
const SHARDS: usize = 64;
type Queue = BTreeMap<(Duration, usize), Weak<Waker>>;
#[repr(align(64))]
struct Shard(Mutex<Queue>);
static TIMERS: [Shard; SHARDS] = [const { Shard(Mutex::new(BTreeMap::new())) }; SHARDS];

#[cfg(test)]
pub(crate) fn armed(cpu: usize) -> usize {
    TIMERS[cpu % SHARDS].0.lock().len()
}

/// Wake the calls whose timeout has passed. Run this after each timer tick,
/// outside the interrupt handler.
pub(crate) fn expire(now: Duration) {
    for shard in &TIMERS {
        let mut due = Vec::new();
        {
            let mut queue = shard.0.lock();
            while let Some(entry) = queue.first_entry().filter(|e| e.key().0 <= now) {
                due.push((entry.remove(), 0));
            }
        }
        drop(Wakeups(due));
    }
}

/// Call `scan` after every wakeup until it returns a value, or return None
/// when the deadline has passed. If `scan` receives a poller, it must
/// register it with every object before checking that object's state.
pub(crate) async fn wait<T>(
    deadline: Option<Duration>,
    mut scan: impl FnMut(Option<&Poller>) -> Option<T>,
) -> Option<T> {
    let mut sleeping = None;
    poll_fn(|cx| {
        // Calls that do not sleep should not pay for any registration.
        if let Some(result) = scan(None) {
            return Poll::Ready(Some(result));
        }
        if deadline.is_some_and(|end| monotonic() >= end) {
            return Poll::Ready(None);
        }
        let mut poller = Poller::new(cx.waker(), deadline);
        if let Some(result) = scan(Some(&poller)) {
            return Poll::Ready(Some(result));
        }
        poller.arm();
        sleeping = Some(poller);
        Poll::Pending
    })
    .await
}
