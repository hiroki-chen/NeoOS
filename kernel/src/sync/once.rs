//! Values that are initialized once and never change afterwards.
//!
//! Without threads to park, a CPU that needs a value while another CPU is
//! initializing it has to spin. Initializers keep the interrupt state of their
//! caller. Masking interrupts would hold up the timer and all devices for as
//! long as it takes to mount the root filesystem, and would still not stop an
//! initializer from asking for its own value.
//!
//! An initializer never changes its CPU and cannot be suspended. A second
//! request on the same CPU therefore comes from the initializer itself or from
//! a handler that interrupted it, and waiting would hang forever. It panics
//! instead. What an interrupt handler uses must be const or initialized before
//! that interrupt is enabled.
//!
//! The kernel does not unwind. If an initializer panics, its CPU halts and the
//! others wait for the value forever. In host tests the value stays
//! uninitialized, and the next request runs an initializer again.

use super::cpu_id;
use core::{
    any::type_name,
    cell::UnsafeCell,
    convert::Infallible,
    hint::spin_loop,
    mem::{self, MaybeUninit},
    ops::Deref,
    sync::atomic::{
        AtomicU32,
        Ordering::{Acquire, Relaxed, Release},
    },
};

const EMPTY: u32 = 0;
const READY: u32 = 1;
/// Added to the index of the CPU that is running the initializer.
const OWNED: u32 = 2;

/// A cell that is written at most once.
pub struct OnceLock<T> {
    state: AtomicU32,
    // Initialized while the state is READY. Otherwise, only the CPU that
    // the state names may access it.
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: All CPUs can get a &T, which needs T: Sync. They can also store a
// value that another CPU drops, which needs T: Send.
unsafe impl<T: Send + Sync> Sync for OnceLock<T> {}

/// Gives up an initialization that returned an error or unwound.
struct Abandon<'a>(&'a AtomicU32);

impl Drop for Abandon<'_> {
    fn drop(&mut self) {
        self.0.store(EMPTY, Release);
    }
}

impl<T> OnceLock<T> {
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(EMPTY),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Never waits. None if the value is missing or still being initialized.
    #[inline]
    pub fn get(&self) -> Option<&T> {
        // SAFETY: This pairs with the Release store of READY. The value does
        // not change again until the cell is dropped.
        (self.state.load(Acquire) == READY)
            .then(|| unsafe { (*self.value.get()).assume_init_ref() })
    }

    /// Waits for a running initializer. Fails with the argument if the cell
    /// already has a value.
    #[track_caller]
    pub fn set(&self, value: T) -> Result<(), T> {
        let mut value = Some(value);
        self.get_or_init(|| value.take().unwrap());
        value.map_or(Ok(()), Err)
    }

    #[inline]
    #[track_caller]
    pub fn get_or_init(&self, init: impl FnOnce() -> T) -> &T {
        let Ok(value) = self.get_or_try_init(|| Ok::<_, Infallible>(init()));
        value
    }

    /// An error leaves the cell empty.
    #[inline]
    #[track_caller]
    pub fn get_or_try_init<E>(&self, init: impl FnOnce() -> Result<T, E>) -> Result<&T, E> {
        match self.get() {
            Some(value) => Ok(value),
            None => self.initialize(init),
        }
    }

    fn claim(&self, owned: u32) -> bool {
        self.state
            .compare_exchange(EMPTY, owned, Acquire, Relaxed)
            .is_ok()
    }

    #[cold]
    #[track_caller]
    fn initialize<E>(&self, init: impl FnOnce() -> Result<T, E>) -> Result<&T, E> {
        // This is valid from the first instruction of each CPU.
        let owned = OWNED + cpu_id() as u32;
        loop {
            match self.state.load(Acquire) {
                READY => return Ok(self.get().unwrap()),
                EMPTY if self.claim(owned) => break,
                state => assert!(
                    state != owned,
                    "{} is needed on the CPU that is initializing it",
                    type_name::<T>()
                ),
            }
            spin_loop();
        }
        let abandon = Abandon(&self.state);
        let value = init()?;
        mem::forget(abandon);
        // SAFETY: The state names this CPU, and the cell has no value to drop.
        let value: &T = unsafe { (*self.value.get()).write(value) };
        self.state.store(READY, Release);
        Ok(value)
    }
}

impl<T> Drop for OnceLock<T> {
    fn drop(&mut self) {
        if *self.state.get_mut() == READY {
            // SAFETY: The value is initialized, and &mut self excludes readers.
            unsafe { self.value.get_mut().assume_init_drop() }
        }
    }
}

/// A value that is initialized by its first use.
pub struct LazyLock<T> {
    cell: OnceLock<T>,
    init: fn() -> T,
}

impl<T> LazyLock<T> {
    pub const fn new(init: fn() -> T) -> Self {
        Self {
            cell: OnceLock::new(),
            init,
        }
    }

    /// Out of line to keep the many inlined uses of a value small.
    #[cold]
    #[track_caller]
    fn force(&self) -> &T {
        self.cell.get_or_init(self.init)
    }
}

impl<T> Deref for LazyLock<T> {
    type Target = T;

    #[inline]
    #[track_caller]
    fn deref(&self) -> &T {
        match self.cell.get() {
            Some(value) => value,
            None => self.force(),
        }
    }
}
