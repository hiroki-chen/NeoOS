//! Reference: https://docs.rs/spin/0.5.2/spin/struct.Mutex.html

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::interrupt;

pub type SpinLock<T> = Mutex<T, Spin>;
pub type SpinLockNoInterrupt<T> = Mutex<T, SpinNoInterrupt>;

unsafe impl<T: ?Sized + Send, S: MutexSupport> Sync for Mutex<T, S> {}

pub trait MutexSupport {
    type GuardData;

    fn lock_prologue() -> Self::GuardData;
}

pub struct Spin;
pub struct SpinNoInterrupt;

impl MutexSupport for Spin {
    type GuardData = ();
    fn lock_prologue() {}
}

impl MutexSupport for SpinNoInterrupt {
    type GuardData = FlagsGuard;
    fn lock_prologue() -> FlagsGuard {
        FlagsGuard::no_irq_region()
    }
}

pub struct MutexGuard<'a, T: ?Sized + 'a, S: MutexSupport + 'a> {
    pub(super) mutex: &'a Mutex<T, S>,

    #[allow(unused)]
    guard: S::GuardData,
}

/// Contains RFLAGS before disable interrupt, will auto restore it when dropping
pub struct FlagsGuard {
    flags: usize,
    _cpu_local: PhantomData<*mut ()>,
}

/// A generic type for mutual exclusive variable. We use the spin lock to implement it.
/// The low-level implementation is wrapped within `MutexSupport`.
pub struct Mutex<T: ?Sized, S: MutexSupport> {
    lock: AtomicBool,
    support: PhantomData<S>,
    data: UnsafeCell<T>,
}

impl Drop for FlagsGuard {
    fn drop(&mut self) {
        unsafe { interrupt::restore(self.flags) };
    }
}

impl FlagsGuard {
    pub fn no_irq_region() -> Self {
        Self {
            flags: unsafe { interrupt::disable_and_store() },
            _cpu_local: PhantomData,
        }
    }
}

impl<T, S: MutexSupport> Mutex<T, S> {
    /// Creates a new spinlock wrapping the supplied data.
    ///
    /// # Example
    /// ```
    /// lazy_static! {
    ///     static ref LOCK: Mutex<()> = Mutex::new();
    /// }
    /// ```
    pub const fn new(user_data: T) -> Self {
        Self {
            lock: AtomicBool::new(false),
            data: UnsafeCell::new(user_data),
            support: PhantomData,
        }
    }

    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: ?Sized, S: MutexSupport> Mutex<T, S> {
    /// A failed attempt drops the prologue guard and restores the IRQ state.
    #[inline]
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T, S>> {
        if self.lock.load(Ordering::Relaxed) {
            return None;
        }
        let guard = S::lock_prologue();
        self.lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(MutexGuard { mutex: self, guard })
    }

    fn get_lock(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.lock.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }

    /// Locks the [`Mutex`] and returns a guard that permits access to the inner data.
    ///
    /// The returned value may be dereferenced for data access
    /// and the lock will be dropped when the guard falls out of scope.
    ///
    /// ```
    /// use kernel::sync::SpinLock as Mutex;
    ///
    /// let lock = Mutex::new(0);
    /// {
    ///     let mut data = lock.lock();
    ///     // The lock is now locked and the data can be accessed
    ///     *data += 1;
    ///     // The lock is implicitly dropped at the end of the scope
    /// }
    /// ```
    #[inline(always)]
    pub fn lock(&self) -> MutexGuard<'_, T, S> {
        let guard = S::lock_prologue();
        self.get_lock();

        MutexGuard { mutex: self, guard }
    }
}

/// Allows direct operation on `MutexGuard`.
impl<'a, T: ?Sized, S: MutexSupport> Deref for MutexGuard<'a, T, S> {
    fn deref(&self) -> &Self::Target {
        unsafe { &*self.mutex.data.get() }
    }

    type Target = T;
}

impl<'a, T: ?Sized, S: MutexSupport> DerefMut for MutexGuard<'a, T, S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<'a, T: ?Sized, S: MutexSupport> Drop for MutexGuard<'a, T, S> {
    fn drop(&mut self) {
        // The guard restores the previous IRQ state after the release.
        self.mutex.lock.store(false, Ordering::Release);
    }
}
