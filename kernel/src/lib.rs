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
#![feature(c_size_t, btree_cursors, linkage, alloc_error_handler)]

extern crate alloc;

#[macro_use]
pub mod error;
#[path = "elf/headers.rs"]
mod elf_headers;

pub mod drivers;
pub mod elf;
pub mod fs;
pub mod io;
pub mod irq;
pub mod net;
pub mod sys;

#[macro_use]
pub mod logging;
#[macro_use]
pub mod memory;

#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64/mod.rs"]
pub mod arch;
#[cfg(target_arch = "x86_64")]
#[path = "arch/x86_64/mod.rs"]
pub mod arch;
pub mod hal;
#[cfg(target_arch = "aarch64")]
mod platform;

pub mod mm;
pub mod process;
mod random;
pub mod signal;
pub mod sync;
pub mod syscall;
pub mod time;
pub mod trigger;
pub mod utils;

pub mod f32;
pub mod f64;
pub mod float;

mod runtime;
pub use runtime::*;
