//! Firmware-assisted bring-up. Expects a Linux FDT with identity-mapped
//! serial registers and the debug UART already configured by the loader.
use crate::arch::{halt, print};
use core::sync::atomic::{AtomicUsize, Ordering};
use fdt::Fdt;

pub const NAME: &str = "Apple Silicon";
static UART: AtomicUsize = AtomicUsize::new(0);

pub unsafe fn early_init(_dtb: usize) {}

pub fn init_console(tree: &Fdt) {
    let Some(path) = tree
        .find_node("/chosen")
        .and_then(|n| n.property("stdout-path"))
        .and_then(|p| p.as_str())
        .and_then(|s| s.split(':').next())
    else {
        halt()
    };
    let node = tree.find_node(path).expect("unknown Apple console");
    if !node
        .compatible()
        .is_some_and(|c| c.all().any(|s| s == "apple,s5l-uart"))
    {
        halt()
    }
    let region = node
        .reg()
        .and_then(|mut r| r.next())
        .expect("missing UART reg");
    let base = region.starting_address as usize;
    if base != 0 && base % 4 == 0 && region.size.is_some_and(|n| n >= 0x24) {
        UART.store(base, Ordering::Relaxed);
    }
}

pub fn put(byte: u8) {
    let base = UART.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    // Samsung-compatible UTRSTAT.TXBE and UTXH.
    unsafe {
        while ((base + 0x10) as *const u32).read_volatile() & 2 == 0 {
            core::hint::spin_loop();
        }
        ((base + 0x20) as *mut u32).write_volatile(byte as u32);
    }
}

pub fn boot(tree: &Fdt) -> ! {
    print(format_args!(
        "{}: Apple early console ready\n",
        tree.root().model()
    ));
    halt()
}
