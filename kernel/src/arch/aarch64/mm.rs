//! EL1 identity map and one isolated 2 MiB EL0 address space. Apple IOMMUs
//! use 16 KiB pages, so the CPU does too. A 47-bit TTBR0 walk starts at
//! level 1. TTBR1 walks are disabled.
use super::halt;
use crate::error::{Errno, KResult};
use core::{arch::asm, ptr::addr_of_mut};

pub const PAGE: usize = 16384;
const ENTRIES: usize = PAGE / 8;
const BLOCK: usize = ENTRIES * PAGE;
const USER_SIZE: usize = 2 << 20;
pub const USER_BASE: usize = 2 << 20;
pub const USER_END: usize = USER_BASE + USER_SIZE;
pub const STACK: usize = USER_END - (128 << 10);

const VALID: usize = 1;
const TABLE: usize = 3;
const NORMAL: usize = (1 << 10) | (3 << 8); // AF, inner shareable, MAIR[0]
const USER: usize = 1 << 6;
const RO: usize = 1 << 7;
const PXN: usize = 1 << 53;
const UXN: usize = 1 << 54;

#[repr(align(16384))]
#[derive(Clone, Copy)]
struct Table([usize; ENTRIES]);

impl Table {
    const EMPTY: Self = Self([0; ENTRIES]);

    fn descriptor(&self) -> usize {
        self as *const _ as usize | TABLE
    }
}

static mut ROOT: Table = Table::EMPTY;
// Level 2 covers the devices and RAM below 64 GiB in 32 MiB blocks.
static mut LOW: Table = Table::EMPTY;
static mut IMAGE: [Table; 2] = [Table::EMPTY; 2];
static mut USER_TABLE: Table = Table::EMPTY;

extern "C" {
    static _start: u8;
    static __rw_start: u8;
    static __image_end: u8;
    static mut __user_pages: [u8; USER_SIZE];
}

/// Run once on the bootstrap core, before any heap allocation or DMA.
pub unsafe fn enable(devices: &[usize], dtb: usize) {
    let features: usize;
    asm!("mrs {}, id_aa64mmfr0_el1", out(reg) features);
    // TGran16 is zero on cores without 16 KiB pages, such as Cortex-A72.
    if (features >> 20) & 15 == 0 {
        halt()
    }
    let root = &mut *addr_of_mut!(ROOT);
    let low = &mut *addr_of_mut!(LOW);
    let image = &mut *addr_of_mut!(IMAGE);
    root.0[0] = low.descriptor();
    for &device in devices {
        // MAIR[1] is Device-nGnRnE. No user access to device registers.
        low.0[device / BLOCK] = device | (1 << 10) | (1 << 2) | PXN | UXN | VALID;
    }
    low.0[USER_BASE / BLOCK] = (*addr_of_mut!(USER_TABLE)).descriptor();

    let start = &raw const _start as usize;
    let end = &raw const __image_end as usize;
    let rw = &raw const __rw_start as usize;
    for addr in (start..end).step_by(PAGE) {
        let index = addr / BLOCK - start / BLOCK;
        low.0[addr / BLOCK] = image[index].descriptor();
        let perm = if addr < rw { RO } else { PXN };
        image[index].0[addr / PAGE % ENTRIES] = addr | NORMAL | UXN | perm | TABLE;
    }
    // QEMU places its DTB in RAM, away from the Image. It can span two blocks.
    let first = dtb / BLOCK;
    for (i, slot) in low.0[first..=first + 1].iter_mut().enumerate() {
        if *slot == 0 {
            *slot = ((first + i) * BLOCK) | NORMAL | RO | PXN | UXN | VALID;
        }
    }

    // 16 KiB pages, WBWA, inner shareable, EPD1. Without FEAT_LPA2 this
    // granule is limited to 48-bit physical addresses.
    let tcr = 17
        | (1 << 8)
        | (1 << 10)
        | (3 << 12)
        | (2 << 14)
        | (1 << 23)
        | (features & 15).min(5) << 32;
    asm!(
        "dsb sy", "msr mair_el1, {mair}", "msr tcr_el1, {tcr}",
        "msr ttbr0_el1, {base}", "isb", "tlbi vmalle1", "dsb sy", "isb",
        "mrs x9, sctlr_el1", "orr x9, x9, #1", "orr x9, x9, #4", "orr x9, x9, #0x1000",
        "msr sctlr_el1, x9", "isb",
        mair = in(reg) 0xffu64, tcr = in(reg) tcr, base = in(reg) root as *mut Table,
        out("x9") _, options(nostack)
    );
}

/// Reserve previously unused pages and return the kernel alias for loading.
/// The backing pages are initially zero, including ELF padding and .bss.
pub unsafe fn map(start: usize, len: usize, write: bool, exec: bool) -> KResult<*mut u8> {
    let end = start.checked_add(len).ok_or(Errno::ENOEXEC)?;
    if start < USER_BASE || end > USER_END || len == 0 || write && exec {
        return Err(Errno::ENOEXEC);
    }
    let pages = &mut *addr_of_mut!(USER_TABLE);
    let base = addr_of_mut!(__user_pages) as usize;
    let first = start / PAGE;
    let slots = &mut pages.0[first..end.div_ceil(PAGE)];
    if slots.iter().any(|&e| e != 0) {
        return Err(Errno::ENOEXEC);
    }
    let mut perm = NORMAL | USER | PXN | TABLE;
    if !write {
        perm |= RO;
    }
    if !exec {
        perm |= UXN;
    }
    for (i, slot) in slots.iter_mut().enumerate() {
        *slot = (base + (first + i) * PAGE - USER_BASE) | perm;
    }
    Ok((base + start - USER_BASE) as *mut u8)
}

/// Resolve a syscall buffer through its privileged alias. The user thread is
/// stopped and no mappings change while it is in the kernel.
pub fn buffer(start: usize, len: usize, write: bool) -> KResult<*mut u8> {
    let end = start.checked_add(len).ok_or(Errno::EFAULT)?;
    if start < USER_BASE || end > USER_END {
        return Err(Errno::EFAULT);
    }
    let pages = unsafe { &*core::ptr::addr_of!(USER_TABLE) };
    for &entry in &pages.0[start / PAGE..end.div_ceil(PAGE)] {
        if entry & USER == 0 || (write && entry & RO != 0) {
            return Err(Errno::EFAULT);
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
    asm!("dsb ish", "ic iallu", "tlbi vmalle1", "dsb ish", "isb",
        "msr sp_el0, {sp}", "msr elr_el1, {entry}", "mov x0, #0x3c0", "msr spsr_el1, x0",
        // No kernel pointers or uninitialized register contents in PID 1.
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
        "mov x\\n, xzr", ".endr", "eret", sp = in(reg) USER_END, entry = in(reg) entry, options(noreturn));
}
