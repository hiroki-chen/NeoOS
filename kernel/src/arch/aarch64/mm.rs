//! Kernel and user address spaces. TTBR1 holds a direct map: physical address
//! P appears at OFFSET + P, including the kernel image itself. Only RAM listed
//! in the device tree and requested device registers are mapped. TTBR0 holds
//! one isolated 2 MiB EL0 window.
use super::{
    irq, print,
    table::{self, Existing, Pool},
};
use crate::error::{Errno, KResult};
use alloc::vec::Vec;
use core::{arch::asm, ops::Range, ptr::addr_of_mut, slice};
use fdt::Fdt;
use spin::Mutex;
use table::{memory_type, AF, INNER, PXN, RO, USER, UXN};

pub use table::PAGE;
/// Start of the TTBR1 range with 47-bit addresses. Keep in sync with boot.S.
pub const OFFSET: usize = 0xffff_8000_0000_0000;
const USER_SIZE: usize = 2 << 20;
pub const USER_BASE: usize = 2 << 20;
pub const USER_END: usize = USER_BASE + USER_SIZE;
pub const STACK: usize = USER_END - (128 << 10);
const MAX_DTB: usize = 2 << 20;

// Indices into MAIR_EL1, which boot.S programs.
const NORMAL: usize = AF | INNER;
const DEVICE: usize = AF | memory_type(1) | PXN | UXN; // nGnRnE
const UNCACHED: usize = AF | INNER | memory_type(2) | PXN | UXN;
const DATA: usize = NORMAL | PXN | UXN;

extern "C" {
    static _start: u8;
    static __text_end: u8;
    static __rw_start: u8;
    static __image_end: u8;
    static __page_tables: u8;
    static __page_tables_end: u8;
    static mut __user_pages: [u8; USER_SIZE];
}

struct Spaces {
    pool: Pool,
    kernel: usize,
    user: usize,
}

static SPACES: Mutex<Spaces> = Mutex::new(Spaces {
    pool: Pool::new(0, 0, 0),
    kernel: 0,
    user: 0,
});

pub fn phys_to_virt(addr: usize) -> usize {
    assert!(addr < table::LIMIT);
    addr + OFFSET
}

/// Only valid for addresses in the direct map.
pub fn virt_to_phys(addr: usize) -> usize {
    addr.checked_sub(OFFSET).expect("not a kernel address")
}

fn pages(start: usize, len: usize) -> Option<Range<usize>> {
    Some(start / PAGE * PAGE..start.checked_add(len)?.checked_next_multiple_of(PAGE)?)
}

/// Validate the device tree header and return the size of the blob.
unsafe fn dtb_size(dtb: *const u32) -> Option<usize> {
    if dtb.is_null() || !(dtb as usize).is_multiple_of(8) || u32::from_be(dtb.read()) != 0xd00dfeed
    {
        return None;
    }
    let size = u32::from_be(dtb.add(1).read()) as usize;
    (40..=MAX_DTB).contains(&size).then_some(size)
}

pub unsafe fn device_tree(dtb: usize) -> &'static [u8] {
    let ptr = phys_to_virt(dtb) as *const u32;
    slice::from_raw_parts(ptr.cast(), dtb_size(ptr).expect("invalid FDT"))
}

/// Build the kernel tables at physical addresses with the MMU off. Returns
/// the first unused table, or zero. There is no console to report errors yet.
#[no_mangle]
unsafe extern "C" fn arm_early(dtb: usize) -> usize {
    build(dtb).unwrap_or(0)
}

unsafe fn build(dtb: usize) -> Option<usize> {
    let features: usize;
    asm!("mrs {}, id_aa64mmfr0_el1", out(reg) features, options(nomem, nostack));
    // TGran16 is zero on cores without 16 KiB pages, such as Cortex-A72.
    if (features >> 20) & 15 == 0 {
        return None;
    }
    let [start, text, rw, end, tables, tables_end] = [
        &raw const _start,
        &raw const __text_end,
        &raw const __rw_start,
        &raw const __image_end,
        &raw const __page_tables,
        &raw const __page_tables_end,
    ]
    .map(|p| p as usize);
    let mut pool = Pool::new(tables, tables_end, 0);
    let root = pool.allocate().ok()?;
    debug_assert_eq!(root, tables);
    for (range, attributes) in [
        (start..text, NORMAL | RO | UXN),
        (text..rw, DATA | RO),
        (rw..end, DATA),
    ] {
        let Range { start, end } = range;
        pool.map(
            root,
            start,
            start,
            end - start,
            attributes,
            Existing::Reject,
        )
        .ok()?;
    }
    let blob = pages(dtb, dtb_size(dtb as *const u32)?)?;
    pool.map(
        root,
        blob.start,
        blob.start,
        blob.len(),
        DATA | RO,
        Existing::Keep,
    )
    .ok()?;
    // These writes bypassed the caches. Drop any lines loaded speculatively.
    let ctr: usize;
    asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack));
    for line in (tables..pool.next()).step_by(4 << ((ctr >> 16) & 15)) {
        asm!("dc ivac, {}", in(reg) line, options(nostack));
    }
    asm!("dsb sy", options(nostack));
    Some(pool.next())
}

/// Take over the tables built by arm_early() and replace the identity map in
/// TTBR0 with an empty user address space.
pub unsafe fn init(next: usize) {
    let mut spaces = SPACES.lock();
    let end = virt_to_phys(&raw const __page_tables_end as usize);
    spaces.pool = Pool::new(next, end, OFFSET);
    spaces.kernel = virt_to_phys(&raw const __page_tables as usize);
    spaces.user = spaces.pool.allocate().expect("no page table memory");
    asm!("dsb ishst", "msr ttbr0_el1, {}", "isb", "tlbi vmalle1", "dsb nsh", "isb",
        in(reg) spaces.user, options(nostack));
}

/// Make new entries visible to the table walker. No TLB maintenance is needed
/// because entries never change once they are valid.
fn publish() {
    unsafe { asm!("dsb ishst", "isb", options(nostack)) }
}

fn map_kernel(
    range: Range<usize>,
    attributes: usize,
    existing: Existing,
) -> Result<(), table::Error> {
    let mut spaces = SPACES.lock();
    let root = spaces.kernel;
    // SAFETY: init() installed the root and the pool. The callers choose
    // attributes that suit the physical range.
    let result = unsafe {
        spaces.pool.map(
            root,
            range.start,
            range.start,
            range.len(),
            attributes,
            existing,
        )
    };
    publish();
    result
}

/// Map device registers and return their kernel address.
pub fn map_device(addr: usize, len: usize) -> Option<usize> {
    map_kernel(pages(addr, len)?, DEVICE, Existing::Same).ok()?;
    Some(phys_to_virt(addr))
}

/// Map a framebuffer so that writes can be merged but not cached. Refuse
/// memory that is already mapped, because mixed attributes are not coherent.
pub fn map_framebuffer(addr: usize, len: usize) -> Option<usize> {
    map_kernel(pages(addr, len)?, UNCACHED, Existing::Reject).ok()?;
    Some(phys_to_virt(addr))
}

/// Add all usable RAM to the direct map. Firmware can protect the ranges
/// marked no-map, where even a speculative read is fatal.
pub fn map_ram(tree: &Fdt) {
    let mut holes: Vec<Range<usize>> = tree
        .find_node("/reserved-memory")
        .into_iter()
        .flat_map(|node| node.children())
        .filter(|node| node.property("no-map").is_some())
        .filter_map(|node| node.reg())
        .flatten()
        .map(|r| pages(r.starting_address as usize, r.size.unwrap_or(0)).expect("bad no-map range"))
        .collect();
    holes.sort_by_key(|hole| hole.start);
    for region in tree.memory().regions() {
        let base = region.starting_address as usize;
        let size = region.size.unwrap_or(0);
        print(format_args!("RAM {base:#x} + {} MiB\n", size >> 20));
        let end = base.checked_add(size).expect("bad RAM range") / PAGE * PAGE;
        let mut start = base.next_multiple_of(PAGE);
        for hole in holes.iter().chain([&(end..end)]) {
            let stop = hole.start.min(end);
            if start < stop {
                map_kernel(start..stop, DATA, Existing::Keep).expect("cannot map RAM");
            }
            start = start.max(hole.end);
        }
    }
}

/// Access RAM that the loader filled. None if map_ram() did not map it all.
pub fn loaded(range: Range<usize>) -> Option<&'static [u8]> {
    let spaces = SPACES.lock();
    for page in pages(range.start, range.len())?.step_by(PAGE) {
        // SAFETY: init() installed the kernel tables.
        unsafe { spaces.pool.translate(spaces.kernel, page)? };
    }
    // SAFETY: The range is mapped and nothing writes to it after the loader.
    Some(unsafe { slice::from_raw_parts(phys_to_virt(range.start) as *const u8, range.len()) })
}

/// Reserve previously unused pages and return the kernel alias for loading.
/// The backing pages are initially zero, including ELF padding and .bss.
pub unsafe fn map(start: usize, len: usize, write: bool, exec: bool) -> KResult<*mut u8> {
    let end = start.checked_add(len).ok_or(Errno::ENOEXEC)?;
    if start < USER_BASE || end > USER_END || len == 0 || write && exec {
        return Err(Errno::ENOEXEC);
    }
    let mut attributes = NORMAL | USER | PXN;
    if !write {
        attributes |= RO;
    }
    if !exec {
        attributes |= UXN;
    }
    let base = addr_of_mut!(__user_pages) as usize;
    let range = pages(start, len).ok_or(Errno::ENOEXEC)?;
    let backing = virt_to_phys(base) + range.start - USER_BASE;
    let mut spaces = SPACES.lock();
    let root = spaces.user;
    spaces
        .pool
        .map(
            root,
            range.start,
            backing,
            range.len(),
            attributes,
            Existing::Reject,
        )
        .map_err(|_| Errno::ENOEXEC)?;
    publish();
    Ok((base + start - USER_BASE) as *mut u8)
}

/// Resolve a syscall buffer through its privileged alias. The user thread is
/// stopped and no mappings change while it is in the kernel.
pub fn buffer(start: usize, len: usize, write: bool) -> KResult<*mut u8> {
    let end = start.checked_add(len).ok_or(Errno::EFAULT)?;
    if start < USER_BASE || end > USER_END {
        return Err(Errno::EFAULT);
    }
    let spaces = SPACES.lock();
    for page in (start / PAGE * PAGE..end).step_by(PAGE) {
        match unsafe { spaces.pool.translate(spaces.user, page) } {
            Some((_, bits)) if bits & USER != 0 && !(write && bits & RO != 0) => (),
            _ => return Err(Errno::EFAULT),
        }
    }
    Ok((addr_of_mut!(__user_pages) as usize + start - USER_BASE) as *mut u8)
}

pub unsafe fn enter(entry: usize) -> ! {
    // Clean to the point of unification before executing freshly loaded code.
    let ctr: usize;
    asm!("mrs {}, ctr_el0", out(reg) ctr);
    let line = 4 << ((ctr >> 16) & 15);
    let base = addr_of_mut!(__user_pages) as usize;
    for addr in (base..base + USER_SIZE).step_by(line) {
        asm!("dc cvau, {}", in(reg) addr);
    }
    asm!("dsb ish", "ic iallu", "dsb ish", "isb",
        "msr sp_el0, {sp}", "msr elr_el1, {entry}", "mov x0, #{status}", "msr spsr_el1, x0",
        // No kernel pointers or uninitialized register contents in PID 1.
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
        "mov x\\n, xzr", ".endr", "eret",
        status = const 0x3c0 & !(irq::LINES << 6), sp = in(reg) USER_END, entry = in(reg) entry, options(noreturn));
}
