//! A `no_std` library for our operating system. This library partially rewrites the std library of Rust.

#![no_std]
#![allow(unused)]
#![feature(linkage)]

extern crate alloc;

use core::{alloc::Layout, panic::PanicInfo};

use buddy_system_allocator::LockedHeap;
use io::init_logger;
use sys::sys_exit;

#[macro_use]
pub mod io;

pub mod fs;
pub mod sys;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // println!("program panicked: {}", info);
    loop {}
}

// Linked when loading.
#[linkage = "weak"]
#[no_mangle]
fn main() {
    panic!("No main() found.");
}

/// Called before `main`. The workflow is: kernel loader --> _start() -> linked main() --> _start() quit.
#[no_mangle]
pub unsafe extern "C" fn _start(_argc: isize, _argv: *const *const u8) {
    heap_init();
    init_logger();
    main();
    sys_exit(0);
}

fn heap_init() {
    const HEAP_SIZE: usize = 0x1000;
    static mut INIT_HEAP: [u8; HEAP_SIZE] = [0u8; HEAP_SIZE];
    unsafe {
        ALLOCATOR
            .lock()
            .init(&raw mut INIT_HEAP as usize, HEAP_SIZE);
    }
}

#[global_allocator]
static ALLOCATOR: LockedHeap<32> = LockedHeap::new();
