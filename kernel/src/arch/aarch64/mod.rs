//! Single-core arm64 Image entry shared by the virtual and Apple boards.
use crate::platform;
use buddy_system_allocator::LockedHeap;
use core::{
    arch::{asm, global_asm},
    fmt::{self, Write},
    panic::PanicInfo,
};
use fdt::Fdt;

global_asm!(include_str!("boot.S"));

#[global_allocator]
static HEAP: LockedHeap<32> = LockedHeap::empty();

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
    let (count, hz) = (timer::counter(), timer::frequency());
    (count / hz, count % hz * 1_000_000_000 / hz)
}

extern "C" {
    static _start: u8;
    static __heap_start: u8;
    static __image_end: u8;
}

#[no_mangle]
unsafe extern "C" fn arm_start(dtb: usize, initial_el: usize, tables: usize) -> ! {
    mm::init(tables);
    let heap = &raw const __heap_start as usize;
    HEAP.lock()
        .init(heap, &raw const __image_end as usize - heap);
    // The loader must keep the DTB in RAM. arm_early() checked its header.
    let tree = Fdt::new(mm::device_tree(dtb)).expect("invalid FDT");
    platform::init_console(&tree);
    print(format_args!(
        "{}\nNeoOS {} / {} / EL{} -> EL1\n",
        include_str!("../../banner.txt"),
        env!("CARGO_PKG_VERSION"),
        platform::NAME,
        initial_el
    ));
    let image = &raw const _start as usize;
    print(format_args!(
        "Kernel at {image:#x}, physical {:#x}, {} KiB pages\n",
        mm::virt_to_phys(image),
        mm::PAGE >> 10
    ));
    mm::map_ram(&tree);
    platform::boot(&tree)
}

#[no_mangle]
unsafe extern "C" fn arm_exception(
    vector: usize,
    esr: u64,
    pc: u64,
    far: u64,
    status: u64,
    regs: &mut [usize; 20],
) {
    // Entries 4 to 7 come from EL1 and 8 to 11 from 64-bit EL0. ESR_EL1 is
    // only current for synchronous exceptions.
    let from_user = vector / 4 == 2;
    match (vector / 4, vector % 4) {
        #[cfg(not(feature = "apple"))]
        (2, 0) if esr >> 26 == 0x15 => {
            regs[0] = init::syscall(regs).unwrap_or_else(|e| (-(e as isize)) as usize);
        }
        (1 | 2, 1) => irq::dispatch(irq::Line::Irq, from_user),
        (1 | 2, 2) => irq::dispatch(irq::Line::Fiq, from_user),
        _ => panic!("exception {vector} ESR={esr:#x} PC={pc:#x} FAR={far:#x} SPSR={status:#x}"),
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    print(format_args!("NeoOS panic: {info}\n"));
    halt()
}

#[cfg(not(feature = "apple"))]
pub(crate) mod init;
pub(crate) mod irq;
pub(crate) mod mm;
pub(crate) mod mmio;
mod table;
pub(crate) mod timer;
