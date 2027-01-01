//! Device register access. A hypervisor can only emulate plain loads and
//! stores. Volatile accesses let the compiler pick forms with writeback,
//! which trap without a usable syndrome.
use core::arch::asm;

/// # Safety
/// `addr` must be a mapped device register that permits this access.
pub unsafe fn read(addr: usize) -> u32 {
    let value;
    asm!("ldr {:w}, [{}]", out(reg) value, in(reg) addr, options(nostack));
    value
}

/// # Safety
/// `addr` must be a mapped device register that permits this access.
pub unsafe fn write(addr: usize, value: u32) {
    asm!("str {:w}, [{}]", in(reg) value, in(reg) addr, options(nostack));
}
