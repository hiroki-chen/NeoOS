//! Boot arenas and the physical page supply.
use crate::{
    irq_alloc::{IrqSafeAllocator, Supply},
    runs::{Runs, MAX_ORDER, PAGE},
};
use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    ptr,
};

#[cfg(target_arch = "x86_64")]
use crate::arch::cpu::{local_cpu, MAX_CPU_NUM};

#[cfg(target_arch = "aarch64")]
const MAX_CPU_NUM: usize = 1;
#[cfg(target_arch = "aarch64")]
fn local_cpu() -> Option<usize> {
    Some(0)
}

pub(crate) struct Pages;
#[cfg_attr(target_os = "none", global_allocator)]
pub(crate) static ALLOCATOR: IrqSafeAllocator<Pages, MAX_CPU_NUM> =
    IrqSafeAllocator::new(Pages, local_cpu);

#[cfg(target_arch = "x86_64")]
pub(crate) fn trim() {
    ALLOCATOR.trim();
}

pub(crate) struct Region(UnsafeCell<Runs<'static>>);

// Each index is installed once on the boot CPU with no outstanding
// readers. After boot the run lock and partial bits protect updates.
unsafe impl Sync for Region {}

impl Region {
    const fn new() -> Self {
        Self(UnsafeCell::new(Runs::EMPTY))
    }

    pub fn get(&self) -> &Runs<'static> {
        // The boot protocol excludes concurrent installation.
        unsafe { &*self.0.get() }
    }

    /// # Safety
    /// Only before interrupts or APs, with no index references outstanding.
    pub unsafe fn install(&self, runs: Runs<'static>) {
        // The caller has exclusive access during installation.
        unsafe { self.0.get().write(runs) };
    }
}

static BOOT: Region = Region::new();
pub(crate) static PHYSICAL: Region = Region::new();

/// # Safety
/// The BSP lends this page-aligned range permanently, before first use.
pub(crate) unsafe fn init(start: usize, len: usize) {
    // Allow either linker to place the range on a page boundary.
    const PAGES: usize = 2 * 4096;
    static mut META: [usize; Runs::words(PAGES)] = [0; Runs::words(PAGES)];
    let base = start & !(PAGES / 2 * PAGE - 1);
    let first = (start - base) / PAGE;
    // The BSP gives the index exclusive access to its permanent storage.
    let runs = Runs::new(base, PAGES, unsafe { &mut *(&raw mut META) });
    runs.insert(first..first + len / PAGE);
    // This is the sole installation on the BSP.
    unsafe { BOOT.install(runs) };
}

// The boot and physical regions are disjoint and never change address.
unsafe impl Supply for Pages {
    fn regions(&self) -> [&crate::runs::Slabs<'_>; 2] {
        [&BOOT.get().slabs, &PHYSICAL.get().slabs]
    }
}

// A run is exclusively owned from a successful claim to its matching put.
unsafe impl GlobalAlloc for Pages {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let order = order(layout);
        if order > MAX_ORDER {
            return ptr::null_mut();
        }
        let boot = BOOT.get();
        if let Some(page) = boot.take(order) {
            return ptr::with_exposed_provenance_mut(boot.slabs.base + page * PAGE);
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(page) = crate::memory::borrow_run(order) {
            return ptr::with_exposed_provenance_mut(PHYSICAL.get().slabs.base + page * PAGE);
        }
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        let boot = BOOT.get();
        if boot.slabs.contains(p.addr()) {
            boot.put((p.addr() - boot.slabs.base) / PAGE, order(layout));
        } else {
            #[cfg(target_arch = "x86_64")]
            crate::memory::return_run((p.addr() - PHYSICAL.get().slabs.base) / PAGE, order(layout));
        }
    }
}

fn order(layout: Layout) -> usize {
    (layout
        .size()
        .max(layout.align())
        .max(PAGE)
        .next_power_of_two()
        / PAGE)
        .ilog2() as usize
}
