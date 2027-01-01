//! EL1 identity map and one isolated 2 MiB EL0 address space. A 39-bit
//! TTBR0 walk starts at level 1. TTBR1 walks are disabled.
use crate::error::{Errno, KResult};
use core::{arch::asm, ptr::addr_of_mut};

pub const PAGE: usize = 4096;
const BLOCK: usize = 512 * PAGE;
pub const USER_BASE: usize = BLOCK;
pub const USER_END: usize = USER_BASE + BLOCK;
pub const STACK: usize = USER_END - 32 * PAGE;

const VALID: usize = 1;
const TABLE: usize = 3;
const NORMAL: usize = (1 << 10) | (3 << 8); // AF, inner shareable, MAIR[0]
const USER: usize = 1 << 6;
const RO: usize = 1 << 7;
const PXN: usize = 1 << 53;
const UXN: usize = 1 << 54;

#[repr(align(4096))]
#[derive(Clone, Copy)]
struct Table([usize; 512]);

impl Table {
    const EMPTY: Self = Self([0; 512]);

    fn descriptor(&self) -> usize {
        self as *const _ as usize | TABLE
    }
}

static mut ROOT: Table = Table::EMPTY;
static mut LOW: Table = Table::EMPTY;
static mut RAM: Table = Table::EMPTY;
static mut IMAGE: [Table; 16] = [Table::EMPTY; 16];
static mut USER_TABLE: Table = Table::EMPTY;

extern "C" {
    static _start: u8;
    static __rw_start: u8;
    static __image_end: u8;
    static mut __user_pages: [u8; BLOCK];
}

/// Run once on the bootstrap core, before any heap allocation or DMA.
pub unsafe fn enable(ram_base: usize, devices: &[usize], dtb: usize) {
    let root = &mut *addr_of_mut!(ROOT);
    let low = &mut *addr_of_mut!(LOW);
    let ram = &mut *addr_of_mut!(RAM);
    let image = &mut *addr_of_mut!(IMAGE);
    root.0[0] = low.descriptor();
    root.0[ram_base >> 30] = ram.descriptor();
    for &device in devices {
        // MAIR[1] is Device-nGnRnE. No user access to device registers.
        low.0[device / BLOCK] = device | (1 << 10) | (1 << 2) | PXN | UXN | VALID;
    }
    low.0[USER_BASE / BLOCK] = (*addr_of_mut!(USER_TABLE)).descriptor();

    let start = &raw const _start as usize;
    let end = &raw const __image_end as usize;
    let rw = &raw const __rw_start as usize;
    for addr in (start..end).step_by(PAGE) {
        let index = (addr - ram_base) / BLOCK;
        ram.0[index] = image[index].descriptor();
        let perm = if addr < rw { RO } else { PXN };
        image[index].0[addr / PAGE % 512] = addr | NORMAL | UXN | perm | TABLE;
    }
    // QEMU places its DTB in RAM, away from the Image. It can span two blocks.
    let offset = dtb - ram_base;
    let first = offset / BLOCK;
    for (i, slot) in ram.0[first..=offset.div_ceil(BLOCK)].iter_mut().enumerate() {
        if *slot == 0 {
            *slot = (ram_base + (first + i) * BLOCK) | NORMAL | RO | PXN | UXN | VALID;
        }
    }

    // 4 KiB pages, WBWA, inner shareable, EPD1, 40-bit physical addresses.
    let tcr: u64 = 25 | (1 << 8) | (1 << 10) | (3 << 12) | (1 << 23) | (2 << 32);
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
    let first = (start - USER_BASE) / PAGE;
    let slots = &mut pages.0[first..(end - USER_BASE).div_ceil(PAGE)];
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
        *slot = (base + (first + i) * PAGE) | perm;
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
    for &entry in &pages.0[(start - USER_BASE) / PAGE..(end - USER_BASE).div_ceil(PAGE)] {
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
    for addr in (base..base + BLOCK).step_by(line) {
        asm!("dc cvau, {}", in(reg) addr);
    }
    asm!("dsb ish", "ic iallu", "tlbi vmalle1", "dsb ish", "isb",
        "msr sp_el0, {sp}", "msr elr_el1, {entry}", "mov x0, #0x3c0", "msr spsr_el1, x0",
        // No kernel pointers or uninitialized register contents in PID 1.
        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
        "mov x\\n, xzr", ".endr", "eret", sp = in(reg) USER_END, entry = in(reg) entry, options(noreturn));
}
