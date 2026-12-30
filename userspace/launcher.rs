//! This disk entry point has no privileges. Authentication lives in the kernel image.
#![no_std]
#![no_main]

use neoos_libc as sys;

#[unsafe(naked)]
#[no_mangle]
unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!("mov rdi, rsp", "and rsp, -16", "call {}", sym enter);
}

unsafe extern "C" fn enter(stack: *const usize) -> ! {
    // Forward the original null-terminated argv, including the applet name.
    let args = sys::argv(stack);
    if !args.is_empty() {
        sys::execve(
            c"/sys/neoos/sudo",
            args.as_ptr(),
            [core::ptr::null()].as_ptr(),
        );
    }
    sys::log("NeoOS authentication helper unavailable\n");
    sys::exit(1)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    sys::exit(1)
}
