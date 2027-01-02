#![cfg_attr(not(test), no_std)]
#![no_main]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::uninit_assumed_init)]
#![allow(clippy::new_without_default)]
#![allow(clippy::fn_to_numeric_cast)]
#![allow(clippy::empty_loop)]
#![allow(clippy::identity_op)]
#![allow(clippy::upper_case_acronyms)]
#![allow(clippy::declare_interior_mutable_const)]
#![allow(unused_variables)]
#![allow(unreachable_code)]
#![allow(dead_code)]
#![cfg_attr(
    target_arch = "x86_64",
    feature(c_size_t, btree_cursors, linkage, alloc_error_handler)
)]

extern crate alloc;

#[macro_use]
pub mod error;
#[path = "elf/headers.rs"]
mod elf_headers;
mod heap;
#[path = "sync/irq_alloc.rs"]
mod irq_alloc;
#[path = "memory/runs.rs"]
mod runs;
pub mod vfs;

#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64/mod.rs"]
pub mod arch;
#[cfg(target_arch = "aarch64")]
mod platform;
#[cfg(all(target_arch = "aarch64", not(feature = "apple")))]
#[path = "fs/sfs/mod.rs"]
mod sfs;

#[cfg(target_arch = "x86_64")]
pub mod debug;
#[cfg(target_arch = "x86_64")]
pub mod drivers;
#[cfg(target_arch = "x86_64")]
pub mod elf;
#[cfg(target_arch = "x86_64")]
pub mod fs;
#[cfg(target_arch = "x86_64")]
pub mod irq;
#[cfg(target_arch = "x86_64")]
pub mod net;
#[cfg(target_arch = "x86_64")]
pub mod sys;

#[cfg(target_arch = "x86_64")]
#[macro_use]
pub mod logging;
#[cfg(target_arch = "x86_64")]
#[macro_use]
pub mod memory;

#[cfg(target_arch = "x86_64")]
pub mod mm;
#[cfg(target_arch = "x86_64")]
pub mod process;
#[cfg(target_arch = "x86_64")]
mod random;
#[cfg(target_arch = "x86_64")]
pub mod signal;
#[cfg(target_arch = "aarch64")]
mod sync {
    pub mod mutex;
}
#[cfg(target_arch = "x86_64")]
pub mod sync;
#[cfg(target_arch = "x86_64")]
pub mod syscall;
#[cfg(target_arch = "x86_64")]
pub mod time;
#[cfg(target_arch = "x86_64")]
pub mod trigger;
#[cfg(target_arch = "x86_64")]
pub mod utils;

#[cfg(target_arch = "x86_64")]
pub mod f32;
#[cfg(target_arch = "x86_64")]
pub mod f64;
#[cfg(target_arch = "x86_64")]
pub mod float;

#[cfg(target_arch = "x86_64")]
#[path = "arch/x86_64/mod.rs"]
pub mod arch;
#[cfg(target_arch = "x86_64")]
#[path = "arch/x86_64/runtime.rs"]
mod runtime;
#[cfg(target_arch = "x86_64")]
pub use runtime::*;
