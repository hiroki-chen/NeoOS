//! From the end of boot.S to the scheduler.
use super::{cpu, mm};
use crate::{
    kmain, logging, memory::init_heap, platform, process::scheduler::SCHEDULER, process::thread,
    random,
};
use fdt::Fdt;

/// Runs in the direct map with the MMU on, a cleared .bss and interrupts
/// masked.
#[no_mangle]
unsafe extern "C" fn arm_start(dtb: usize, level: usize, tables: usize) -> ! {
    mm::init(tables);
    init_heap();
    cpu::init();
    logging::init_env_logger().expect("logger");
    // The loader must keep the DTB in RAM. arm_early() checked its header.
    let tree = Fdt::new(mm::device_tree(dtb)).expect("invalid FDT");
    platform::init_console(&tree);
    kinfo!(
        "{} on {}, entered at EL{level}",
        platform::NAME,
        tree.root().model()
    );

    // Linux defines this property. Loaders create a new seed for every boot.
    let chosen = tree.find_node("/chosen");
    let seed = chosen.and_then(|node| node.property("rng-seed"));
    let mut seed: Option<[u8; 32]> = seed.and_then(|p| p.value.first_chunk().copied());
    random::init("the boot loader", seed.as_mut());

    mm::init_ram(&tree, dtb);
    platform::init(&tree);
    SCHEDULER.init();
    let args = chosen.and_then(|node| node.property("bootargs")?.as_str());
    thread::init_process("/init", args.unwrap_or_default());
    kmain()
}
