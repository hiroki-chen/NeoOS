//! Stack traces along the frame pointers, which the build keeps.
use crate::{__guard_bottom, __guard_top};
use core::arch::asm;

const DEPTH: usize = 32;
/// Keep in sync with linker.ld.
const EMERGENCY_STACK: usize = 0x8000;

extern "C" {
    static __emergency_stack_top: u8;
    static __stack_bottom: u8;
    static __stack_top: u8;
}

/// Log the chain of callers after a panic.
#[inline(always)]
pub fn backtrace() {
    let frame: usize;
    unsafe { asm!("mov {}, x29", out(reg) frame, options(nomem, nostack)) };
    unwind(frame);
}

/// Each frame starts with the caller's frame pointer and the return address.
fn unwind(mut frame: usize) {
    let text = &raw const __guard_bottom as usize..&raw const __guard_top as usize;
    let emergency = &raw const __emergency_stack_top as usize;
    let stacks = [
        emergency - EMERGENCY_STACK..emergency,
        &raw const __stack_bottom as usize..&raw const __stack_top as usize,
    ];
    log::error!("=========== STACK BACKTRACE ===========");
    for depth in 0..DEPTH {
        if !frame.is_multiple_of(16) || !stacks.iter().any(|stack| stack.contains(&frame)) {
            break;
        }
        // SAFETY: Both words lie on a kernel stack.
        let [next, lr] = unsafe { (frame as *const [usize; 2]).read() };
        if !text.contains(&lr) {
            break;
        }
        // Offsets from the image start match the symbols of the ELF file.
        log::error!("\t#{depth:02} {lr:#018x} (image + {:#x})", lr - text.start);
        // The stacks grow down and the emergency one is below the other.
        if next <= frame {
            break;
        }
        frame = next;
    }
    log::error!("=========== STACK BACKTRACE ===========");
}
