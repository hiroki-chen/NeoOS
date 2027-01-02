use alloc::vec::Vec;
use core::{arch::naked_asm, ffi::CStr};
use neoos_libc as sys;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    sys::log("account helper failed\n");
    sys::exit(1)
}

#[unsafe(naked)]
#[no_mangle]
unsafe extern "C" fn _start() -> ! {
    naked_asm!("mov rdi, rsp", "and rsp, -16", "call {}", sym enter);
}

unsafe extern "C" fn enter(stack: *const usize) -> ! {
    // NeoOS writes a null-terminated UTF-8 string for each argv entry.
    let args = sys::argv(stack)
        .iter()
        .map(|&p| CStr::from_ptr(p).to_str())
        .collect::<core::result::Result<Vec<_>, _>>();
    let Ok(args) = args else { sys::exit(1) };
    match super::dispatch(&args) {
        Ok(code) => sys::exit(code),
        Err(message) => {
            sys::log(message);
            sys::log("\n");
            sys::exit(1)
        }
    }
}
