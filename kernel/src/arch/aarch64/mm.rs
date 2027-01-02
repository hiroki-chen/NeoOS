//! The address space of the kernel. TTBR1 holds a direct map: physical address
//! P appears at OFFSET + P, including the kernel image itself. Only RAM listed
//! in the device tree and requested device registers are mapped. TTBR0 belongs
//! to user programs, see paging.
use crate::{memory::add_frame_range, platform};
use alloc::vec::Vec;
use core::{
    arch::asm,
    ops::Range,
    slice,
    sync::atomic::{AtomicU64, Ordering},
};
use fdt::Fdt;
use spin::Mutex;
use table::{memory_type, Existing, Pool, AF, INNER, PXN, RO, UXN};

pub(crate) mod extension;
pub mod paging;
#[path = "table.rs"]
mod table;

pub use table::PAGE;
/// Start of the TTBR1 range with 47-bit addresses. Keep in sync with boot.S.
pub const OFFSET: usize = 0xffff_8000_0000_0000;
const MAX_DTB: usize = 2 << 20;

// Indices into MAIR_EL1, which boot.S programs.
const NORMAL: usize = AF | INNER;
const DEVICE: usize = AF | memory_type(1) | PXN | UXN; // nGnRnE
const UNCACHED: usize = AF | INNER | memory_type(2) | PXN | UXN;
#[cfg(feature = "apple")]
const POSTED: usize = AF | memory_type(3) | PXN | UXN; // nGnRE
const DATA: usize = NORMAL | PXN | UXN;

extern "C" {
    static _start: u8;
    static __text_end: u8;
    static __rw_start: u8;
    static __image_end: u8;
    static __page_tables: u8;
    static __page_tables_end: u8;
    static __stack_guard: u8;
}

struct Spaces {
    pool: Pool,
    kernel: usize,
}

static SPACES: Mutex<Spaces> = Mutex::new(Spaces {
    pool: Pool::new(0, 0, 0),
    kernel: 0,
});

/// The root of an address space without any mappings.
static NO_USER: AtomicU64 = AtomicU64::new(0);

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
    let [start, text, rw, guard, end, tables, tables_end] = [
        &raw const _start,
        &raw const __text_end,
        &raw const __rw_start,
        &raw const __stack_guard,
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
        (rw..guard, DATA),
        (guard + PAGE..end, DATA),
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
/// TTBR0 with an empty address space.
pub unsafe fn init(next: usize) {
    let mut spaces = SPACES.lock();
    let end = virt_to_phys(&raw const __page_tables_end as usize);
    spaces.pool = Pool::new(next, end, OFFSET);
    spaces.kernel = virt_to_phys(&raw const __page_tables as usize);
    let empty = spaces.pool.allocate().expect("no page table memory");
    NO_USER.store(empty as u64, Ordering::Relaxed);
    asm!("dsb ishst", "msr ttbr0_el1, {}", "isb", "tlbi vmalle1", "dsb nsh", "isb",
        in(reg) empty, options(nostack));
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

/// Map the registers of a PCIe device. On Apple Silicon these only accept
/// writes that do not wait for an answer, and all others only the opposite.
#[cfg(feature = "apple")]
pub fn map_pcie(addr: usize, len: usize) -> Option<usize> {
    map_kernel(pages(addr, len)?, POSTED, Existing::Same).ok()?;
    Some(phys_to_virt(addr))
}

/// Map a framebuffer so that writes can be merged but not cached. Refuse
/// memory that is already mapped, because mixed attributes are not coherent.
pub fn map_framebuffer(addr: usize, len: usize) -> Option<usize> {
    map_kernel(pages(addr, len)?, UNCACHED, Existing::Reject).ok()?;
    Some(phys_to_virt(addr))
}

/// Call f for the parts of a range that no hole covers. The holes are sorted.
fn outside(range: Range<usize>, holes: &[Range<usize>], mut f: impl FnMut(Range<usize>)) {
    let mut start = range.start;
    for hole in holes.iter().chain([&(range.end..range.end)]) {
        let end = hole.start.min(range.end);
        if start < end {
            f(start..end);
        }
        start = start.max(hole.end);
    }
}

/// Add all usable RAM to the direct map and hand out what nobody uses yet.
/// `dtb` is the physical address of the device tree.
pub fn init_ram(tree: &Fdt, dtb: usize) {
    let image = virt_to_phys(&raw const _start as usize);
    let guard = virt_to_phys(&raw const __stack_guard as usize);
    let end = virt_to_phys(&raw const __image_end as usize);
    // Firmware can protect the ranges marked no-map, where even a speculative
    // read is fatal. The others only hold something that must survive.
    let mut holes = Vec::from([guard..guard + PAGE]);
    let mut used = Vec::from([image..end, dtb..dtb + tree.total_size()]);
    used.extend(initrd(tree));
    used.extend(tree.memory_reservations().map(|r| {
        let start = r.address() as usize;
        start..start + r.size()
    }));
    let reserved = tree.find_node("/reserved-memory");
    for node in reserved.into_iter().flat_map(|node| node.children()) {
        let list = if node.property("no-map").is_some() {
            &mut holes
        } else {
            &mut used
        };
        for region in node.reg().into_iter().flatten() {
            let start = region.starting_address as usize;
            list.push(start..start + region.size.unwrap_or(0));
        }
    }
    let round = |list: &mut Vec<Range<usize>>| {
        for range in list.iter_mut() {
            *range = pages(range.start, range.len()).expect("bad reserved memory");
        }
        list.sort_by_key(|range| range.start);
    };
    round(&mut holes);
    used.extend_from_slice(&holes);
    round(&mut used);

    for region in tree.memory().regions() {
        let base = region.starting_address as usize;
        let size = region.size.unwrap_or(0);
        let end = base.checked_add(size).expect("bad RAM range") / PAGE * PAGE;
        let ram = base.next_multiple_of(PAGE)..end;
        outside(ram.clone(), &holes, |range| {
            map_kernel(range, DATA, Existing::Keep).expect("cannot map RAM");
        });
        outside(platform::usable(ram), &used, |range| {
            add_frame_range(range.start / PAGE..range.end / PAGE).expect("cannot use RAM");
        });
        kinfo!("RAM {base:#x} + {} MiB", size >> 20);
    }
}

/// The RAM disk, in physical memory. The Linux boot protocol passes the range
/// in /chosen.
pub fn initrd(tree: &Fdt) -> Option<Range<usize>> {
    let chosen = tree.find_node("/chosen")?;
    let number = |name| chosen.property(name)?.as_usize();
    let range = number("linux,initrd-start")?..number("linux,initrd-end")?;
    (!range.is_empty()).then_some(range)
}

/// Access RAM that the loader filled. None if init_ram() did not map it all.
pub fn loaded(range: Range<usize>) -> Option<&'static [u8]> {
    let spaces = SPACES.lock();
    for page in pages(range.start, range.len())?.step_by(PAGE) {
        // SAFETY: init() installed the kernel tables.
        unsafe { spaces.pool.translate(spaces.kernel, page)? };
    }
    // SAFETY: The range is mapped and nothing writes to it after the loader.
    Some(unsafe { slice::from_raw_parts(phys_to_virt(range.start) as *const u8, range.len()) })
}
