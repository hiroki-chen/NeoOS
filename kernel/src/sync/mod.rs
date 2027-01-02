pub mod futex;
pub mod irq_alloc;
pub mod mutex;
pub mod once;
pub mod raw_mutex;
pub mod rcu;

pub use once::{LazyLock, OnceLock};
pub use raw_mutex::*;
pub use rcu::RcuLock;

// For once.rs and rcu.rs. Host tests and the AArch64 kernel supply their own.
use crate::arch::cpu::cpu_id;
