//! Single-core arm64 Image entry shared by the virtual and Apple boards.
use crate::platform;
use core::{
    arch::{asm, global_asm},
    fmt::{self, Write},
    panic::PanicInfo,
};
use fdt::Fdt;

global_asm!(include_str!("boot.S"));

pub(crate) mod interrupt {
    use core::arch::asm;

    pub unsafe fn disable_and_store() -> usize {
        let flags: usize;
        // Kernel code runs at EL1. Keep accesses inside the IRQ guard.
        unsafe {
            asm!("mrs {}, daif", "msr daifset, #3", out(reg) flags, options(nostack));
        }
        flags
    }

    pub unsafe fn restore(flags: usize) {
        // The guard supplies this CPU's saved DAIF after unlocking.
        unsafe {
            asm!("msr daif, {}", in(reg) flags, options(nostack));
        }
    }
}

struct Console;
impl Write for Console {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            if byte == b'\n' {
                platform::put(b'\r');
            }
            platform::put(byte);
        }
        Ok(())
    }
}

pub(crate) fn print(args: fmt::Arguments) {
    let _ = Console.write_fmt(args);
}

pub(crate) fn halt() -> ! {
    loop {
        unsafe { asm!("wfe", options(nomem, nostack)) }
    }
}

pub(crate) fn uptime() -> (u64, u64) {
    let (count, hz): (u64, u64);
    unsafe {
        asm!("isb", "mrs {0}, cntvct_el0", "mrs {1}, cntfrq_el0",
             out(reg) count, out(reg) hz, options(nomem, nostack));
    }
    (count / hz, count % hz * 1_000_000_000 / hz)
}

extern "C" {
    static mut __heap_start: u8;
    static __image_end: u8;
}

#[no_mangle]
unsafe extern "C" fn arm_start(dtb: *const u8, initial_el: usize) -> ! {
    platform::early_init(dtb as usize);
    // Keep the MMU-off Apple path allocation-free.
    #[cfg(not(feature = "apple"))]
    {
        let heap = (&raw mut __heap_start).expose_provenance();
        // This linker range belongs to the bootstrap core until handoff.
        crate::heap::init(heap, &raw const __image_end as usize - heap);
    }
    // The loader must provide a complete, stable, aligned DTB in RAM.
    assert!(!dtb.is_null() && (dtb as usize).is_multiple_of(8));
    let size = u32::from_be(dtb.cast::<u32>().add(1).read()) as usize;
    assert!((40..=2 * 1024 * 1024).contains(&size));
    let tree = Fdt::new(core::slice::from_raw_parts(dtb, size)).expect("invalid FDT");
    platform::init_console(&tree);
    print(format_args!(
        "{}\nNeoOS {} / {} / EL{} -> EL1\n",
        include_str!("../../banner.txt"),
        env!("CARGO_PKG_VERSION"),
        platform::NAME,
        initial_el
    ));
    for range in tree.memory().regions() {
        print(format_args!(
            "RAM {:#x} + {} MiB\n",
            range.starting_address as usize,
            range.size.unwrap_or(0) >> 20
        ));
    }
    platform::boot(&tree)
}

#[no_mangle]
unsafe extern "C" fn arm_exception(
    esr: u64,
    pc: u64,
    far: u64,
    status: u64,
    regs: &mut [usize; 20],
) {
    #[cfg(not(feature = "apple"))]
    if esr >> 26 == 0x15 && status & 0xf == 0 {
        regs[0] = init::syscall(regs).unwrap_or_else(|e| (-(e as isize)) as usize);
        return;
    }
    panic!("exception ESR={esr:#x} PC={pc:#x} FAR={far:#x} SPSR={status:#x}");
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    print(format_args!("NeoOS panic: {info}\n"));
    halt()
}

#[cfg(not(feature = "apple"))]
pub(crate) mod init;
#[cfg(not(feature = "apple"))]
pub(crate) mod mm;
#[cfg(not(feature = "apple"))]
#[path = "../../sync/once.rs"]
mod once;

/// For once.rs. Only the boot core runs.
#[cfg(not(feature = "apple"))]
fn cpu_id() -> usize {
    0
}
