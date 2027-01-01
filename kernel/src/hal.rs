//! The contract between the shared kernel and an architecture port.
//!
//! `crate::arch` is the port selected at build time. Shared code never names
//! a register, a page table format or a system call number of one machine. It
//! works with the traits below and with these items, which every port has:
//!
//! * `arch`: page size, address space limits, `VirtAddr` and `PhysAddr`
//! * `arch::cpu`: CPU numbers, the cycle counter, entropy, `FpState`
//! * `arch::interrupt`: interrupt masking, idling, the trap numbers, the
//!   scheduler clock in `timer` and signals between CPUs in `ipi`
//! * `arch::mm`: the active address space and its translations
//! * `arch::abi`: where the Linux ABI differs between machines
//! * `arch::signal`: the stack frame of a signal handler
//! * `arch::io`: the console, `arch::power`: turning the machine off
pub use crate::arch::{
    interrupt::Context,
    mm::paging::{current_table, flush_user, set_page_table, KernelPageTable},
    PhysAddr, VirtAddr,
};
use crate::{
    arch::PAGE_SIZE,
    error::KResult,
    mm::{AccessType, ArenaFlags},
};
#[cfg(feature = "apfs")]
use {crate::drivers::block::CachedPage, alloc::sync::Arc};

use core::{fmt::Debug, ops::Range};

/// Arguments of a system call, which no supported machine passes on the stack.
pub const SYSCALL_ARGS: usize = 6;

/// The registers of a stopped user thread.
pub trait UserContext: Clone + Default {
    /// Discard all registers and prepare for the first instruction of a
    /// program. The ABI requires every other register to be zero.
    fn reset(&mut self, entry: u64, stack: u64);
    /// Run until the next trap. Interrupts must be masked.
    fn start(&mut self);
    /// What stopped the thread, such as arch::interrupt::SYSCALL.
    fn trap(&self) -> usize;

    fn pc(&self) -> u64;
    fn set_pc(&mut self, pc: u64);
    fn sp(&self) -> u64;
    fn set_sp(&mut self, sp: u64);
    fn set_tls(&mut self, base: u64);

    /// The number and arguments in the order the shared dispatcher expects,
    /// which is that of x86-64. Unknown calls map to an unused number.
    fn syscall(&self) -> (u64, [u64; SYSCALL_ARGS]);
    /// The number and arguments as the program passed them, for seccomp.
    fn native_syscall(&self) -> (u64, [u64; SYSCALL_ARGS]);
    fn result(&self) -> u64;
    fn set_result(&mut self, value: u64);
    /// Step back to the system call instruction. No result was stored yet,
    /// so all arguments are still in place.
    fn restart_syscall(&mut self);

    /// The address and kind of access behind the page fault that stopped this
    /// thread. Only valid until the next fault on this CPU.
    fn fault(&self) -> (u64, AccessType);
}

/// One leaf of a page table. Changes require update().
pub trait EntryBehaviors: Debug {
    /// Make all changes take effect.
    ///
    /// IMPORTANT!
    /// This must be called after any change to ensure it become effective.
    /// Usually it will cause a TLB/MMU flush.
    fn update(&mut self);
    /// A bit set by hardware when the page is accessed
    fn accessed(&self) -> bool;
    /// A bit set by hardware when the page is written. Hardware without one
    /// reports every writable page.
    fn dirty(&self) -> bool;
    /// Will PageFault when try to write page where writable=0
    fn writable(&self) -> bool;
    /// Will PageFault when try to access page where present=0
    fn present(&self) -> bool;

    fn clear_accessed(&mut self);
    fn clear_dirty(&mut self);
    fn set_writable(&mut self, value: bool);
    fn set_present(&mut self, value: bool);

    /// The target physics address in the entry
    /// Can be used for other purpose if present=0
    fn target(&self) -> PhysAddr;
    fn set_target(&mut self, target: PhysAddr);

    fn user(&self) -> bool;
    fn set_user(&mut self, value: bool);
    fn execute(&self) -> bool;
    fn set_execute(&mut self, value: bool);
    fn mmio(&self) -> u8;
    fn set_mmio(&mut self, value: u8);
}

pub trait PageTableBehaviors {
    /// Resident pages (total and file-backed), counted per virtual mapping.
    fn resident_counts(&self) -> (usize, usize);
    /// The frame already has its final contents, here and in map_file().
    fn map_anon(&mut self, addr: VirtAddr, frame: PhysAddr, flags: &ArenaFlags);
    fn map_file(&mut self, addr: VirtAddr, frame: PhysAddr, flags: &ArenaFlags);
    /// Return only privately owned frames to the caller for deallocation.
    fn unmap_file(&mut self, addr: VirtAddr) -> Option<PhysAddr>;
    #[cfg(feature = "apfs")]
    fn cached(&self, addr: VirtAddr) -> Option<Arc<CachedPage>>;
    #[cfg(feature = "apfs")]
    fn map_cached(&mut self, addr: VirtAddr, page: Arc<CachedPage>, flags: &ArenaFlags);
    #[cfg(feature = "apfs")]
    fn privatize(&mut self, range: Range<u64>) -> KResult<()>;

    /// Remaps the kernel memory space. This ensures that the user-space applications can access
    /// kernel-space memory regions.
    fn remap_kernel(&mut self);
    /// Map a page of virual address `addr` to the frame of physics address `target`
    /// Return the page table entry of the mapped virual address
    fn map(&mut self, addr: VirtAddr, target: PhysAddr) -> &mut dyn EntryBehaviors;

    /// Unmap a page of virual address `addr`
    fn unmap(&mut self, addr: VirtAddr);

    /// Gets the page table entry of a page of virual address `addr`. Fails
    /// only if no leaf table covers it. The entry may not be present.
    fn get_entry(&mut self, addr: VirtAddr) -> KResult<&mut dyn EntryBehaviors>;

    /// Return the next leaf-table span, clipped to a user VMA.
    /// A non-present PTE still has a table. Only a missing parent
    /// proves that the rest of this span is entirely absent.
    fn next_leaf_span(&mut self, range: Range<u64>) -> Option<Range<u64>> {
        // One table of 8-byte entries fills a page.
        const SPAN: u64 = (PAGE_SIZE / 8 * PAGE_SIZE) as u64;
        let mut start = range.start;
        while start < range.end {
            let end = (start | (SPAN - 1)).saturating_add(1).min(range.end);
            if self.get_entry(VirtAddr::new(start)).is_ok() {
                return Some(start..end);
            }
            start = end;
        }
        None
    }

    /// Get a mutable reference of the content of a page of virtual address `addr`
    fn get_page_slice_mut<'a>(&mut self, addr: VirtAddr) -> KResult<&'a mut [u8]>;

    /// Switch this CPU to this page table.
    ///
    /// # Safety
    /// This function is unsafe because we must ensure that the page table is valid; otherwise,
    /// the page fault handler will capture PF but it does not know how to deal with it.
    unsafe fn validate(&self);

    /// The value that set_page_table() takes for this page table.
    fn root(&self) -> u64;
}

pub trait PageTableMoreBehaviors: Sized + PageTableBehaviors {
    /// Creates an empty page table and remap itself.
    fn new() -> Self {
        let mut pt = Self::empty();
        pt.remap_kernel();
        pt
    }

    /// Empty.
    fn empty() -> Self;

    /// Execute function `f` with this page table activated
    unsafe fn with<T>(&self, f: impl FnOnce() -> T) -> T {
        let cur = current_table();
        let new = self.root();

        kdebug!("with(): switch from {:#x} to {:#x}", cur, new);
        if cur != new {
            set_page_table(new);
        }

        let ans = f();

        kdebug!("with(): switch back.");
        if cur != new {
            set_page_table(cur);
        }
        ans
    }
}
