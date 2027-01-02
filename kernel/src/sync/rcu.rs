//! Read-copy-update for small, infrequently changed kernel tables.
//!
//! Readers pin one of two generations. A writer publishes a complete
//! replacement and queues the old value for reclamation. Once a generation
//! is closed, later readers use the other counter, so a continuous stream
//! of short reads need not leave the whole lock idle for a grace period.
//!
//! Reads, including nested interrupt reads, take no locks, allocate nothing,
//! and run no user destructors. Keep read guards local and short. Do not
//! suspend or wait for a grace period while holding one. Publication and
//! collection are for ordinary kernel context, including early boot.

use alloc::{sync::Arc, vec::Vec};
use core::{
    convert::Infallible,
    hint::spin_loop,
    mem,
    ops::Deref,
    sync::atomic::{AtomicPtr, AtomicUsize, Ordering::SeqCst},
};
use spin::Mutex;

struct Published<T> {
    current: Arc<T>,
    retired: Vec<Arc<T>>,
}

/// Pinned readers of either generation, apart from data that others read.
#[repr(align(64))]
struct Readers([AtomicUsize; 2]);

/// A snapshot protected by a per-lock RCU grace period.
///
/// With more than one shard, CPUs count their readers in different cache
/// lines. That is worth the space for a lock that all CPUs read all the time.
pub struct RcuLock<T, const SHARDS: usize = 1> {
    readers: [Readers; SHARDS],
    pointer: AtomicPtr<T>,
    active: AtomicUsize,
    // Serializes updates. Never held while waiting for readers.
    published: Mutex<Published<T>>,
    // Serializes generation flips and owns the previously closed batch.
    closed: Mutex<Vec<Arc<T>>>,
}

/// A borrowed snapshot. References obtained through Deref expire with this
/// guard. The raw pointer also prevents moving the guard to another task.
#[must_use]
pub struct RcuReadGuard<'a, T> {
    counter: &'a AtomicUsize,
    pointer: *const T,
}

impl<T> RcuLock<T> {
    pub fn new(value: T) -> Self {
        Self::sharded(value)
    }
}

impl<T, const SHARDS: usize> RcuLock<T, SHARDS> {
    pub fn sharded(value: T) -> Self {
        let current = Arc::new(value);
        Self {
            pointer: AtomicPtr::new(Arc::as_ptr(&current).cast_mut()),
            active: AtomicUsize::new(0),
            readers: [const { Readers([const { AtomicUsize::new(0) }; 2]) }; SHARDS],
            published: Mutex::new(Published {
                current,
                retired: Vec::new(),
            }),
            closed: Mutex::new(Vec::new()),
        }
    }

    /// Pin the current snapshot without disabling interrupts.
    #[inline]
    pub fn read(&self) -> RcuReadGuard<'_, T> {
        // The guard remembers the counter, so the thread can move to
        // another CPU at any point.
        let shard = match SHARDS {
            1 => 0,
            _ => super::cpu_id() % SHARDS,
        };
        loop {
            let slot = self.active.load(SeqCst);
            let counter = &self.readers[shard].0[slot];
            // Even a forgotten guard must never let the counter wrap.
            counter
                .try_update(SeqCst, SeqCst, |n| n.checked_add(1))
                .expect("RCU reader count overflow");
            // In the sequentially consistent order, either the collector
            // sees this pin, or we see the flip and retry. Fetch the pointer
            // *after* validation so even reuse of the same slot is safe.
            if self.active.load(SeqCst) == slot {
                return RcuReadGuard {
                    counter,
                    pointer: self.pointer.load(SeqCst),
                };
            }
            counter.fetch_sub(1, SeqCst);
        }
    }

    /// Publish a replacement without waiting for readers.
    pub fn replace(&self, value: T) {
        self.update(|_| value);
    }

    /// Run a serialized read-modify-publish operation. The closure sees the
    /// latest value and runs once under the writer lock. It must not block
    /// or recursively update or synchronize this lock.
    pub fn update(&self, f: impl FnOnce(&T) -> T) {
        let Ok(()) = self.try_update(|value| Ok::<_, Infallible>(f(value)));
    }

    /// The same for an operation that can fail. An error leaves the current
    /// value in place.
    pub fn try_update<E>(&self, f: impl FnOnce(&T) -> Result<T, E>) -> Result<(), E> {
        {
            let mut state = self.published.lock();
            state.retired.reserve(1);
            let replacement = Arc::new(f(&state.current)?);
            let old = mem::replace(&mut state.current, replacement);
            state.retired.push(old);
            self.pointer
                .store(Arc::as_ptr(&state.current).cast_mut(), SeqCst);
        }
        self.try_collect();
        Ok(())
    }

    /// Reclaim available batches without waiting for readers or either
    /// lock. Returns the number of retired snapshots released. Call this
    /// again or synchronize after a long read if there are no more writes.
    pub fn try_collect(&self) -> usize {
        self.collect(false)
    }

    /// Wait for all pre-existing read guards to leave. New readers after
    /// the flip do not delay this grace period. Never call from an interrupt,
    /// from a read section, or while holding a lock needed by a reader.
    pub fn synchronize(&self) {
        self.collect(true);
    }

    /// Whether all readers have left a closed generation. Each of them
    /// leaves the counter it pinned, and no new one stays, so the shards can
    /// be checked one after the other.
    fn quiescent(&self, slot: usize, wait: bool) -> bool {
        for shard in &self.readers {
            while shard.0[slot].load(SeqCst) != 0 {
                if !wait {
                    return false;
                }
                spin_loop();
            }
        }
        true
    }

    fn collect(&self, wait: bool) -> usize {
        let mut closed = if wait {
            self.closed.lock()
        } else if let Some(guard) = self.closed.try_lock() {
            guard
        } else {
            return 0;
        };

        // A reader pinned just before the previous flip may have loaded
        // a value published just after it. Drain that generation before
        // reusing its slot or reclaiming any later batch.
        let slot = self.active.load(SeqCst);
        if !self.quiescent(slot ^ 1, wait) {
            return 0;
        }
        let mut state = if wait {
            self.published.lock()
        } else if let Some(guard) = self.published.try_lock() {
            guard
        } else {
            return 0;
        };
        let prior = mem::take(&mut *closed);
        let flip = wait || !state.retired.is_empty();
        if flip {
            *closed = mem::take(&mut state.retired);
            self.active.store(slot ^ 1, SeqCst);
        }
        drop(state);
        let batch = if flip && self.quiescent(slot, wait) {
            mem::take(&mut *closed)
        } else {
            Vec::new()
        };
        drop(closed);
        // Run T::drop only after releasing both locks, on this caller.
        prior.len() + batch.len()
    }
}

impl<T> Deref for RcuReadGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: The pointer comes from a live Arc. Its ownership moves
        // from current to retired to closed. The pinned generation must
        // drain before that Arc can be released, and we borrow the lock.
        unsafe { &*self.pointer }
    }
}

impl<T> Drop for RcuReadGuard<'_, T> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, SeqCst);
    }
}
