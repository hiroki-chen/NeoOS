use alloc::vec::Vec;
use buddy_system_allocator::LockedHeap;
use core::{arch::naked_asm, ffi::CStr, ptr};
use neoos_libc as sys;

#[global_allocator]
static HEAP: LockedHeap<32> = LockedHeap::empty();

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
    // Only one thread enters a freshly loaded ELF. The demand-paged heap
    // stays in its own BSS and is discarded on exec or exit.
    const SIZE: usize = 2 * 1024 * 1024;
    static mut STORAGE: [u8; SIZE] = [0; SIZE];
    HEAP.lock().init(ptr::addr_of_mut!(STORAGE) as usize, SIZE);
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
