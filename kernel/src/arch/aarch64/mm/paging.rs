//! The page tables of user address spaces. The kernel has its own tables in
//! TTBR1, so none of its mappings show up here. All address spaces share
//! ASID 0 and a switch forgets the previous one.
use super::{
    table::{ADDRESS, AF, ENTRIES, INNER, LIMIT, PAGE, PXN, RO, TABLE, USER, UXN, VALID},
    NO_USER,
};
use crate::{
    error::{Errno, KResult},
    hal::{EntryBehaviors, PageTableBehaviors, PageTableMoreBehaviors, PhysAddr, VirtAddr},
    memory::{allocate_frame, deallocate_frame, phys_to_virt},
    mm::ArenaFlags,
};
use core::{
    arch::asm,
    fmt::{self, Debug, Formatter},
    sync::atomic::{AtomicUsize, Ordering},
};

/// Tagged with the ASID in the TLB, unlike the entries of the kernel.
const NOT_GLOBAL: usize = 1 << 11;
/// Ignored by the hardware. UXN alone cannot hold this permission, because
/// it also has to stop programs from running pages that they cannot read.
const EXECUTE: usize = 1 << 55;
const LEAF: usize = AF | INNER | NOT_GLOBAL | PXN | TABLE;

type Table = [AtomicUsize; ENTRIES];

fn table(frame: usize) -> &'static Table {
    // SAFETY: Only frames that this module allocated as tables get here.
    unsafe { &*(phys_to_virt(frame as u64) as *const Table) }
}

/// The index of an address at levels 1 to 3.
fn index(level: usize, addr: usize) -> usize {
    addr >> (14 + 11 * (3 - level)) & (ENTRIES - 1)
}

fn allocate() -> usize {
    let frame = allocate_frame()
        .expect("no memory for a page table")
        .as_u64() as usize;
    for entry in table(frame) {
        entry.store(0, Ordering::Relaxed);
    }
    frame
}

fn release(frame: usize) {
    deallocate_frame(frame as u64).expect("page table frame");
}

/// Make new entries visible to the table walker. An entry that was invalid
/// before cannot be in the TLB.
fn publish() {
    unsafe { asm!("dsb ishst", "isb", options(nostack)) };
}

fn flush(addr: usize) {
    unsafe {
        asm!("dsb ishst", "tlbi vae1, {}", "dsb nsh", "isb",
             in(reg) addr >> 12, options(nostack));
    }
}

/// Let instruction fetches see what was written to a frame. The caches of
/// this architecture need not be coherent in this direction.
fn synchronize_instructions(frame: usize) {
    let ctr: usize;
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    let start = phys_to_virt(frame as u64) as usize;
    if ctr & 1 << 28 == 0 {
        for line in (start..start + PAGE).step_by(4 << (ctr >> 16 & 15)) {
            unsafe { asm!("dc cvau, {}", in(reg) line, options(nostack)) };
        }
    }
    unsafe { asm!("dsb ish", options(nostack)) };
    if ctr & 1 << 29 == 0 {
        // Programs use another address, which may select another set.
        unsafe { asm!("ic ialluis", "dsb ish", options(nostack)) };
    }
    unsafe { asm!("isb", options(nostack)) };
}

pub struct Entry {
    slot: &'static AtomicUsize,
    page: usize,
}

impl Entry {
    fn get(&self) -> usize {
        self.slot.load(Ordering::Relaxed)
    }

    fn change(&mut self, clear: usize, set: usize) {
        self.slot
            .store(seal(self.get() & !clear | set), Ordering::Relaxed);
    }

    fn set(&mut self, bits: usize, value: bool) {
        self.change(bits, if value { bits } else { 0 });
    }

    fn has(&self, bits: usize) -> bool {
        self.get() & bits == bits
    }
}

/// Derive UXN from the other bits.
fn seal(entry: usize) -> usize {
    if entry & (USER | EXECUTE) == USER | EXECUTE {
        entry & !UXN
    } else {
        entry | UXN
    }
}

impl Debug for Entry {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x} -> {:#x}", self.page, self.get())
    }
}

impl EntryBehaviors for Entry {
    fn update(&mut self) {
        if self.has(VALID | USER | EXECUTE) {
            synchronize_instructions(self.get() & ADDRESS);
        }
        flush(self.page);
    }

    // Without hardware updates of these flags, every mapped page counts as
    // accessed and every writable one as dirty.
    fn accessed(&self) -> bool {
        self.present()
    }

    fn dirty(&self) -> bool {
        self.writable()
    }

    fn clear_accessed(&mut self) {}

    fn clear_dirty(&mut self) {}

    fn writable(&self) -> bool {
        !self.has(RO)
    }

    fn set_writable(&mut self, value: bool) {
        self.set(RO, !value);
    }

    fn present(&self) -> bool {
        self.has(VALID)
    }

    fn set_present(&mut self, value: bool) {
        self.set(VALID, value);
    }

    fn target(&self) -> PhysAddr {
        PhysAddr::new((self.get() & ADDRESS) as u64)
    }

    fn set_target(&mut self, target: PhysAddr) {
        let entry = self.get();
        // Two translations of one address must never be in the TLB together.
        self.slot.store(0, Ordering::Relaxed);
        flush(self.page);
        self.slot.store(
            entry & !ADDRESS | target.as_u64() as usize,
            Ordering::Relaxed,
        );
    }

    fn user(&self) -> bool {
        self.has(USER)
    }

    fn set_user(&mut self, value: bool) {
        self.set(USER, value);
    }

    fn execute(&self) -> bool {
        self.has(EXECUTE)
    }

    fn set_execute(&mut self, value: bool) {
        self.set(EXECUTE, value);
    }

    fn mmio(&self) -> u8 {
        0
    }

    fn set_mmio(&mut self, _value: u8) {}
}

pub struct KernelPageTable {
    pub(crate) resident: usize,
    file_resident: usize,
    root: usize,
    /// Backs the reference that get_entry() returns.
    entry: Option<Entry>,
}

impl KernelPageTable {
    /// Find the last-level entry of an address if its table exists.
    fn find(&self, addr: usize) -> Option<&'static AtomicUsize> {
        let mut frame = self.root;
        for level in 1..3 {
            let entry = table(frame)[index(level, addr)].load(Ordering::Relaxed);
            if entry & VALID == 0 {
                return None;
            }
            frame = entry & ADDRESS;
        }
        Some(&table(frame)[index(3, addr)])
    }

    fn map_leaf(&mut self, addr: VirtAddr, target: PhysAddr, flags: usize) -> Entry {
        let page = addr.as_u64() as usize;
        assert!(page < LIMIT, "not a user address: {page:#x}");
        let mut frame = self.root;
        for level in 1..3 {
            let slot = &table(frame)[index(level, page)];
            let entry = slot.load(Ordering::Relaxed);
            frame = if entry & VALID != 0 {
                entry & ADDRESS
            } else {
                let next = allocate();
                // The walker must not see stale contents of the new table.
                slot.store(next | TABLE, Ordering::Release);
                next
            };
        }
        let slot = &table(frame)[index(3, page)];
        let old = slot.load(Ordering::Relaxed);
        assert!(old & VALID == 0, "{page:#x} is already mapped: {old:#x}");
        let target = target.as_u64() as usize;
        slot.store(seal(target & ADDRESS | LEAF | flags), Ordering::Release);
        publish();
        self.resident += 1;
        Entry { slot, page }
    }

    fn map_user(&mut self, addr: VirtAddr, frame: PhysAddr, area: &ArenaFlags) {
        let mut flags = 0;
        if area.user_accessible {
            flags |= USER;
        }
        if !area.writable {
            flags |= RO;
        }
        if !area.non_executable {
            flags |= EXECUTE;
            synchronize_instructions(frame.as_u64() as usize);
        }
        self.map_leaf(addr, frame, flags);
    }

    fn remove_leaf(&mut self, addr: VirtAddr) -> PhysAddr {
        let page = addr.as_u64() as usize;
        let slot = self.find(page).expect("unmapping a page without a table");
        let old = slot.swap(0, Ordering::Relaxed);
        assert!(old & VALID != 0, "{page:#x} is not mapped");
        flush(page);
        self.resident -= 1;
        PhysAddr::new((old & ADDRESS) as u64)
    }
}

impl Drop for KernelPageTable {
    fn drop(&mut self) {
        // All areas are unmapped by now. Only the tables are left.
        debug_assert_ne!(current_table(), self.root as u64);
        let children = |frame| {
            table(frame)
                .iter()
                .map(|entry| entry.load(Ordering::Relaxed))
                .filter(|entry| entry & VALID != 0)
                .map(|entry| entry & ADDRESS)
        };
        for directory in children(self.root) {
            children(directory).for_each(release);
            release(directory);
        }
        release(self.root);
    }
}

impl PageTableBehaviors for KernelPageTable {
    fn resident_counts(&self) -> (usize, usize) {
        (self.resident, self.file_resident)
    }

    fn map_anon(&mut self, addr: VirtAddr, frame: PhysAddr, flags: &ArenaFlags) {
        self.map_user(addr, frame, flags);
    }

    fn map_file(&mut self, addr: VirtAddr, frame: PhysAddr, flags: &ArenaFlags) {
        self.map_user(addr, frame, flags);
        self.file_resident += 1;
    }

    fn unmap_file(&mut self, addr: VirtAddr) -> Option<PhysAddr> {
        self.file_resident -= 1;
        Some(self.remove_leaf(addr))
    }

    fn remap_kernel(&mut self) {}

    fn map(&mut self, addr: VirtAddr, target: PhysAddr) -> &mut dyn EntryBehaviors {
        let entry = self.map_leaf(addr, target, USER);
        self.entry.insert(entry)
    }

    fn unmap(&mut self, addr: VirtAddr) {
        self.remove_leaf(addr);
    }

    fn get_entry(&mut self, addr: VirtAddr) -> KResult<&mut dyn EntryBehaviors> {
        let page = addr.as_u64() as usize & !(PAGE - 1);
        if page >= LIMIT {
            return Err(Errno::EEXIST);
        }
        let slot = self.find(page).ok_or(Errno::EEXIST)?;
        Ok(self.entry.insert(Entry { slot, page }))
    }

    fn get_page_slice_mut<'a>(&mut self, addr: VirtAddr) -> KResult<&'a mut [u8]> {
        let entry = self.get_entry(addr).map_err(|_| Errno::EINVAL)?;
        if !entry.present() {
            return Err(Errno::EINVAL);
        }
        let start = phys_to_virt(entry.target().as_u64()) as *mut u8;
        // SAFETY: The frame is mapped. The caller holds the address space.
        Ok(unsafe { core::slice::from_raw_parts_mut(start, PAGE) })
    }

    unsafe fn validate(&self) {
        if current_table() != self.root() {
            set_page_table(self.root());
        }
    }

    fn root(&self) -> u64 {
        self.root as u64
    }
}

impl PageTableMoreBehaviors for KernelPageTable {
    fn empty() -> Self {
        Self {
            resident: 0,
            file_resident: 0,
            root: allocate(),
            entry: None,
        }
    }
}

pub fn set_page_table(root: u64) {
    // Both spaces use the same ASID. Go through an empty one so that the TLB
    // never holds entries of both.
    unsafe {
        asm!("dsb ishst", "msr ttbr0_el1, {}", "isb",
             "tlbi aside1, xzr", "dsb nsh",
             "msr ttbr0_el1, {}", "isb",
             in(reg) NO_USER.load(Ordering::Relaxed), in(reg) root, options(nostack));
    }
}

/// The page table root in use on this CPU.
#[inline]
pub fn current_table() -> u64 {
    let root: u64;
    unsafe { asm!("mrs {}, ttbr0_el1", out(reg) root, options(nomem, nostack)) };
    root & ADDRESS as u64
}

/// Forget all translations of the current address space on this CPU.
#[inline]
pub fn flush_user() {
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi aside1, xzr",
            "dsb nsh",
            "isb",
            options(nostack)
        );
    }
}
