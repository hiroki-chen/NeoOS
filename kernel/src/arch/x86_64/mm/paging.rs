//! This module implements x86_64 page table algorithms and some utility functions.

use core::{fmt::Debug, mem::ManuallyDrop};

use alloc::boxed::Box;
use boot_header::{Header, MemoryDescriptor, MemoryType};
use x86_64::{
    instructions::tlb::flush,
    registers::control::{Cr0, Cr0Flags, Cr2, Cr3, Cr3Flags},
    structures::paging::{
        mapper::{CleanUp, PageTableFrameMapping},
        page_table::{PageTableEntry, PageTableLevel},
        FrameAllocator, FrameDeallocator, MappedPageTable, Mapper, Page, PageTable, PageTableFlags,
        PhysFrame, Size4KiB,
    },
    PhysAddr, VirtAddr,
};
#[cfg(feature = "apfs")]
use {
    crate::drivers::block::CachedPage,
    alloc::{collections::BTreeMap, sync::Arc},
};

use crate::{
    arch::{KERNEL_PM4, PAGE_SIZE, PHYSICAL_MEMORY_PM4},
    error::{Errno, KResult},
    memory::{add_frame_range, allocate_frame, deallocate_frame, phys_to_virt},
    mm::ArenaFlags,
};

struct PTFrameAllocator;

unsafe impl FrameAllocator<Size4KiB> for PTFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        match allocate_frame() {
            Ok(f) => Some(PhysFrame::containing_address(f)),
            Err(errno) => {
                kerror!(
                    "allocate_frame(): failed to allocate frame! Errno: {:?}",
                    errno
                );
                None
            }
        }
    }
}

impl FrameDeallocator<Size4KiB> for PTFrameAllocator {
    unsafe fn deallocate_frame(&mut self, frame: PhysFrame<Size4KiB>) {
        if let Err(errno) = deallocate_frame(frame.start_address().as_u64()) {
            kerror!(
                "deallocate_frame(): failed to deallocate the frame {:#x?}! Errno: {:?}",
                frame,
                errno
            );
            panic!();
        }
    }
}

pub trait EntryBehaviors: Debug {
    /// Make all changes take effect.
    ///
    /// IMPORTANT!
    /// This must be called after any change to ensure it become effective.
    /// Usually it will cause a TLB/MMU flush.
    fn update(&mut self);
    /// A bit set by hardware when the page is accessed
    fn accessed(&self) -> bool;
    /// A bit set by hardware when the page is written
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

    // For Copy-on-write
    fn writable_shared(&self) -> bool;
    fn readonly_shared(&self) -> bool;
    fn set_shared(&mut self, writable: bool);
    fn clear_shared(&mut self);

    // For Swap
    fn swapped(&self) -> bool;
    fn set_swapped(&mut self, value: bool);

    fn user(&self) -> bool;
    fn set_user(&mut self, value: bool);
    fn execute(&self) -> bool;
    fn set_execute(&mut self, value: bool);
    fn mmio(&self) -> u8;
    fn set_mmio(&mut self, value: u8);

    fn flags(&mut self) -> &mut PageTableFlags;
    fn phys_addr(&self) -> PhysAddr;
}

pub trait PageTableBehaviors {
    /// Resident pages (total and file-backed), counted per virtual mapping.
    fn resident_counts(&self) -> (usize, usize);
    fn map_anon(&mut self, addr: VirtAddr, frame: PhysAddr, flags: &ArenaFlags);
    fn map_file(&mut self, addr: VirtAddr, frame: PhysAddr, flags: &ArenaFlags);
    /// Return only privately owned frames to the caller for deallocation.
    fn unmap_file(&mut self, addr: VirtAddr) -> Option<PhysAddr>;
    #[cfg(feature = "apfs")]
    fn cached(&self, addr: VirtAddr) -> Option<Arc<CachedPage>>;
    #[cfg(feature = "apfs")]
    fn map_cached(&mut self, addr: VirtAddr, page: Arc<CachedPage>, flags: &ArenaFlags);
    #[cfg(feature = "apfs")]
    fn privatize(&mut self, range: core::ops::Range<u64>) -> KResult<()>;

    /// Remaps the kernel memory space. This ensures that the user-space applications can access
    /// kernel-space memory regions.
    fn remap_kernel(&mut self);
    /// Map a page of virual address `addr` to the frame of physics address `target`
    /// Return the page table entry of the mapped virual address
    fn map(&mut self, addr: VirtAddr, target: PhysAddr) -> &mut dyn EntryBehaviors;

    /// Unmap a page of virual address `addr`
    fn unmap(&mut self, addr: VirtAddr);

    /// Gets the page table entry of a page of virual address `addr` and performs a closure `f` on it.
    /// If its page do not exist, return `None`
    fn get_entry_with(
        &mut self,
        addr: VirtAddr,
        f: Box<dyn Fn(&mut PageTableEntry)>,
    ) -> KResult<&mut dyn EntryBehaviors>;

    fn get_entry(&mut self, addr: VirtAddr) -> KResult<&mut dyn EntryBehaviors> {
        self.get_entry_with(addr, Box::new(|_| {}))
    }

    /// Return the next 4 KiB leaf-table span, clipped to a user VMA.
    /// A non-present PTE still has a table. Only a missing parent
    /// proves that the rest of this 2 MiB span is entirely absent.
    fn next_leaf_span(&mut self, range: core::ops::Range<u64>) -> Option<core::ops::Range<u64>> {
        const SPAN: u64 = 512 * PAGE_SIZE as u64;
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

    /// Validates this page table by overwriting CR3.
    ///
    /// # Safety
    /// This function is unsafe because we must ensure that the page table is valid; otherwise,
    /// the page fault handler will capture PF but it does not know how to deal with it.
    unsafe fn validate(&self);

    /// Gets the starting virtual address of this page table.
    fn cr3(&self) -> u64;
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
        let cur = get_page_table() as *const _ as u64;
        let new = self.cr3();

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

/// Implements `PageTableFrameMapping`.
pub struct PageTableMapper;

unsafe impl PageTableFrameMapping for PageTableMapper {
    fn frame_to_pointer(&self, frame: PhysFrame) -> *mut PageTable {
        frame_to_page_table(frame)
    }
}

/// A wrapper for page table entry that contains its page and (current page table's) physical frame.
/// Built atop x86_64 page entry.
pub struct PageEntryWrapper(&'static mut PageTableEntry, Page, PhysFrame);

impl Debug for PageEntryWrapper {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Page Table Entry")
            .field(
                "index",
                &u64::from(self.1.page_table_index(PageTableLevel::Four)),
            )
            .field("vaddr: ", &self.1.start_address().as_u64())
            .field("paddr: ", &self.0.addr().as_u64())
            .field("flags: ", &self.0.flags())
            .finish()
    }
}

impl EntryBehaviors for PageEntryWrapper {
    /// Since `flags()` function only returns the copy of the flag but not a mutable reference, we need to
    /// manually convert it into mutable reference so that we can manipulate the property of the page entry.
    fn flags(&mut self) -> &mut PageTableFlags {
        unsafe { &mut *(self.0 as *mut _ as *mut PageTableFlags) }
    }

    fn phys_addr(&self) -> PhysAddr {
        self.0.addr()
    }

    fn update(&mut self) {
        let addr = self.1.start_address();
        flush(addr);
    }

    fn accessed(&self) -> bool {
        self.0.flags().contains(PageTableFlags::ACCESSED)
    }

    fn dirty(&self) -> bool {
        self.0.flags().contains(PageTableFlags::DIRTY)
    }

    fn user(&self) -> bool {
        self.0.flags().contains(PageTableFlags::USER_ACCESSIBLE)
    }

    fn present(&self) -> bool {
        self.0.flags().contains(PageTableFlags::PRESENT)
    }

    fn writable(&self) -> bool {
        self.0.flags().contains(PageTableFlags::WRITABLE)
    }

    fn execute(&self) -> bool {
        !self.0.flags().contains(PageTableFlags::NO_EXECUTE)
    }

    fn swapped(&self) -> bool {
        self.0.flags().contains(PageTableFlags::BIT_11)
    }

    fn writable_shared(&self) -> bool {
        self.0.flags().contains(PageTableFlags::BIT_10)
    }

    fn readonly_shared(&self) -> bool {
        self.0.flags().contains(PageTableFlags::BIT_9)
    }

    fn mmio(&self) -> u8 {
        0
    }

    fn target(&self) -> PhysAddr {
        self.0.addr()
    }

    fn set_execute(&mut self, value: bool) {
        self.flags().set(PageTableFlags::NO_EXECUTE, !value)
    }

    fn set_mmio(&mut self, value: u8) {}

    fn set_present(&mut self, value: bool) {
        self.flags().set(PageTableFlags::PRESENT, value)
    }

    fn set_user(&mut self, value: bool) {
        self.flags().set(PageTableFlags::USER_ACCESSIBLE, value)
    }
    fn set_writable(&mut self, value: bool) {
        self.flags().set(PageTableFlags::WRITABLE, value)
    }

    fn set_shared(&mut self, writable: bool) {
        self.flags().set(PageTableFlags::BIT_10, writable);
        self.flags().set(PageTableFlags::BIT_9, !writable);
    }

    fn set_swapped(&mut self, value: bool) {
        self.flags().set(PageTableFlags::BIT_11, value);
    }

    fn clear_accessed(&mut self) {
        self.flags().remove(PageTableFlags::ACCESSED);
    }

    fn clear_dirty(&mut self) {
        self.flags().remove(PageTableFlags::DIRTY);
    }

    fn clear_shared(&mut self) {
        self.0
            .flags()
            .remove(PageTableFlags::BIT_9 | PageTableFlags::BIT_10);
    }

    fn set_target(&mut self, target: PhysAddr) {
        let flags = self.0.flags();
        self.0.set_addr(target, flags);
    }
}

/// A wrapper struct that contains the reference to the kernel page table and its frame.
pub struct KernelPageTable {
    pub(crate) resident: usize,
    file_resident: usize,
    #[cfg(feature = "apfs")]
    cached: BTreeMap<u64, Arc<CachedPage>>,
    /// The page table itself.
    pub page_table: MappedPageTable<'static, PageTableMapper>,
    pub page_table_frame: PhysFrame,
    /// The last accessed page table entry.
    pub page_table_entry: Option<PageEntryWrapper>,
}

impl KernelPageTable {
    fn map_leaf(&mut self, addr: VirtAddr, target: PhysAddr, flags: PageTableFlags) {
        // A read-only leaf may share its upper tables with writable siblings.
        let parents =
            PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE;
        unsafe {
            self.page_table
                .map_to_with_table_flags(
                    Page::<Size4KiB>::containing_address(addr),
                    PhysFrame::<Size4KiB>::containing_address(target),
                    flags,
                    parents,
                    &mut PTFrameAllocator,
                )
                .unwrap_or_else(|err| panic!("cannot map from {addr:#x} to {target:#x}: {err:?}"))
                // map_to only installs absent leaves. x86 does not cache
                // non-present translations. Removal and permission changes
                // invalidate their old translations separately.
                .ignore();
        }
        self.resident += 1;
    }

    fn remove_leaf(&mut self, addr: VirtAddr) -> PhysAddr {
        let (frame, flush) = self
            .page_table
            .unmap(Page::<Size4KiB>::containing_address(addr))
            .unwrap();
        flush.flush();
        self.resident -= 1;
        frame.start_address()
    }

    fn leaf_flags(area: &ArenaFlags) -> PageTableFlags {
        let mut flags = PageTableFlags::PRESENT;
        flags.set(PageTableFlags::USER_ACCESSIBLE, area.user_accessible);
        flags.set(PageTableFlags::NO_EXECUTE, area.non_executable);
        flags.set(PageTableFlags::WRITABLE, area.writable);
        flags
    }

    /// Get the active page table for the kernel.
    pub fn active() -> ManuallyDrop<Self> {
        let page_table_addr = Cr3::read().0;

        unsafe { Self::new(page_table_addr) }
    }

    /// Load from some address.
    ///
    /// # Safety
    /// This function is unsafe because the page table address `addr` must be valid.
    pub unsafe fn new(page_table_frame: PhysFrame) -> ManuallyDrop<Self> {
        let page_table = unsafe { &mut *frame_to_page_table(page_table_frame) };

        ManuallyDrop::new(Self {
            resident: 0,
            file_resident: 0,
            #[cfg(feature = "apfs")]
            cached: BTreeMap::new(),
            page_table: MappedPageTable::new(page_table, PageTableMapper {}),
            page_table_frame,
            page_table_entry: None,
        })
    }

    /// Dumps the kernel page table.
    ///
    /// We cannot implement `Debug` or `Display` trait for this struct because they require
    /// immutable reference to `self` but `level_4_table()` requires mutable ones.
    ///
    /// This print function requires the compilatio time environment variable `LOG_LEVEL` to be
    /// set to `DEBUG` or `TRACE`.
    pub fn print(&mut self) {
        kdebug!("================= Kernel Page Table =================");
        for (index, entry) in self.page_table.level_4_table().iter().enumerate() {
            if entry.flags().contains(PageTableFlags::PRESENT) {
                kdebug!(
                    "Entry #{:0>4x} | Address: {:0>16x}, flags: {:<?}",
                    index,
                    entry.addr().as_u64(),
                    entry.flags()
                );
            }
        }

        kdebug!("================= Kernel Page Table =================");
    }
}

impl Drop for KernelPageTable {
    fn drop(&mut self) {
        kdebug!(
            "drop(): dropping page table at {:#x?}",
            self.page_table_frame
        );
        // The user arenas are unmapped and their lower-half page tables
        // belong to this address space. The upper kernel entries are shared.
        debug_assert_ne!(Cr3::read().0, self.page_table_frame);
        self.page_table_entry = None;
        let user = Page::range_inclusive(page!(0), page!(0x0000_7fff_ffff_ffff_u64));
        unsafe {
            self.page_table
                .clean_up_addr_range(user, &mut PTFrameAllocator)
        };
        deallocate_frame(self.page_table_frame.start_address().as_u64()).unwrap();
    }
}

impl PageTableBehaviors for KernelPageTable {
    fn resident_counts(&self) -> (usize, usize) {
        (self.resident, self.file_resident)
    }

    fn map_anon(&mut self, addr: VirtAddr, frame: PhysAddr, flags: &ArenaFlags) {
        self.map_leaf(addr, frame, Self::leaf_flags(flags));
    }

    fn map_file(&mut self, addr: VirtAddr, frame: PhysAddr, flags: &ArenaFlags) {
        self.map_leaf(addr, frame, Self::leaf_flags(flags));
        self.file_resident += 1;
    }

    fn unmap_file(&mut self, addr: VirtAddr) -> Option<PhysAddr> {
        let frame = self.remove_leaf(addr);
        self.file_resident -= 1;
        // Drop the pin only after the translation has been flushed. The
        // pin itself determines ownership, independent of PTE flags.
        #[cfg(feature = "apfs")]
        if let Some(page) = self.cached.remove(&addr.as_u64()) {
            debug_assert_eq!(page.frame(), frame);
            return None;
        }
        Some(frame)
    }

    #[cfg(feature = "apfs")]
    fn cached(&self, addr: VirtAddr) -> Option<Arc<CachedPage>> {
        self.cached.get(&addr.as_u64()).cloned()
    }

    #[cfg(feature = "apfs")]
    fn map_cached(&mut self, addr: VirtAddr, page: Arc<CachedPage>, flags: &ArenaFlags) {
        assert!(!flags.writable);
        self.map_file(addr, page.frame(), flags);
        self.cached.insert(addr.as_u64(), page);
    }

    /// Materialize a private copy before mprotect grants write access.
    /// The old frame stays pinned through the translation flush. Keep
    /// permissions unchanged until all the requested copies succeed.
    #[cfg(feature = "apfs")]
    fn privatize(&mut self, range: core::ops::Range<u64>) -> KResult<()> {
        while let Some((&addr, page)) = self.cached.range(range.clone()).next() {
            let frame = allocate_frame()?;
            // The allocator returned a fresh, unaliased frame.
            unsafe {
                (phys_to_virt(frame.as_u64()) as *mut u8)
                    .copy_from_nonoverlapping(page.as_ptr(), PAGE_SIZE);
            }
            let entry = self.get_entry(VirtAddr::new(addr)).expect("pinned page");
            entry.set_target(frame);
            entry.update();
            self.cached.remove(&addr);
        }
        Ok(())
    }

    fn remap_kernel(&mut self) {
        kdebug!("remap_kernel(): remapping the kernel...");

        let page_table = get_page_table();

        let kernel_sapce_addr = phys_to_virt(&page_table[KERNEL_PM4 as usize] as *const _ as u64);
        let physical_space_addr =
            phys_to_virt(&page_table[PHYSICAL_MEMORY_PM4 as usize] as *const _ as u64);
        let kernel_space = unsafe { &*(kernel_sapce_addr as *const PageTableEntry) };
        let physical_space = unsafe { &*(physical_space_addr as *const PageTableEntry) };
        let new_table = unsafe { &mut *frame_to_page_table(self.page_table_frame) };
        new_table[KERNEL_PM4 as usize].set_addr(
            kernel_space.addr(),
            kernel_space.flags() | PageTableFlags::GLOBAL,
        );
        new_table[PHYSICAL_MEMORY_PM4 as usize].set_addr(
            physical_space.addr(),
            physical_space.flags() | PageTableFlags::GLOBAL,
        );

        kdebug!("remap_kernel(): finished.");
    }

    fn map(&mut self, addr: VirtAddr, target: PhysAddr) -> &mut dyn EntryBehaviors {
        let flags =
            PageTableFlags::WRITABLE | PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        self.map_leaf(addr, target, flags);
        match self.get_entry(addr) {
            Ok(e) => e,
            Err(errno) => panic!("map(): failed to get mapped entry. Errno: {:?}", errno),
        }
    }

    fn unmap(&mut self, addr: VirtAddr) {
        self.remove_leaf(addr);
    }

    fn get_entry_with(
        &mut self,
        addr: VirtAddr,
        f: Box<dyn Fn(&mut PageTableEntry)>,
    ) -> KResult<&mut dyn EntryBehaviors> {
        ktrace!(
            "get_entry(): getting entry for {:#x} with current page table located at {:#x}",
            addr.as_u64(),
            self.page_table_frame.start_address().as_u64()
        );

        let mut page_table = frame_to_page_table(self.page_table_frame);
        for page_table_level in 0..4 {
            // Get the index for level at `page_table_level`.
            let index = index_at_level(page_table_level, addr.as_u64());
            let entry = unsafe { &mut (&mut *page_table)[index as usize] };

            // Do something with the entry.
            f(entry);

            // If this is not page table entry (PTE), continue walking.
            if page_table_level == 3 {
                let page = page!(addr.as_u64());
                self.page_table_entry = Some(PageEntryWrapper(entry, page, self.page_table_frame));
                return Ok(self.page_table_entry.as_mut().unwrap());
            }

            if !entry.flags().contains(PageTableFlags::PRESENT) {
                return Err(Errno::EEXIST);
            }

            ktrace!("get_entry(): visiting {:#x?}", entry);

            // Retrive page table at the current level.
            page_table = frame_to_page_table(entry.frame().unwrap());
        }

        Err(Errno::EEXIST)
    }

    fn get_page_slice_mut<'a>(&mut self, addr: VirtAddr) -> KResult<&'a mut [u8]> {
        #[cfg(feature = "apfs")]
        if self
            .cached
            .contains_key(&addr.align_down(PAGE_SIZE as u64).as_u64())
        {
            return Err(Errno::EACCES);
        }
        if let Ok(frame) = self.page_table.translate_page(page!(addr.as_u64())) {
            let virt_addr = phys_to_virt(frame.start_address().as_u64());
            let slice = unsafe { core::slice::from_raw_parts_mut(virt_addr as *mut u8, PAGE_SIZE) };

            Ok(slice)
        } else {
            kerror!("get_page_slice_mut(): invalid operation at {:#x}", addr);
            Err(Errno::EINVAL)
        }
    }

    unsafe fn validate(&self) {
        // Performs page table switching!
        let old_page_table = Cr3::read().0.start_address().as_u64();
        let new_page_table = self.page_table_frame.start_address().as_u64();

        if old_page_table == new_page_table {
            return;
        }

        kdebug!(
            "validate(): page table from {:#x} to {:#x}",
            old_page_table,
            new_page_table
        );
        set_page_table(new_page_table);
    }

    fn cr3(&self) -> u64 {
        self.page_table_frame.start_address().as_u64()
    }
}

impl PageTableMoreBehaviors for KernelPageTable {
    fn empty() -> Self {
        let phys_addr = allocate_frame().expect("empty(): failed to allocate frame");
        let page_table_frame = frame!(phys_addr.as_u64());
        let table = unsafe { &mut *frame_to_page_table(page_table_frame) };

        // Clear it.
        table.zero();
        unsafe {
            Self {
                resident: 0,
                file_resident: 0,
                #[cfg(feature = "apfs")]
                cached: BTreeMap::new(),
                page_table: MappedPageTable::new(table, PageTableMapper {}),
                page_table_frame,
                page_table_entry: None,
            }
        }
    }
}

pub fn frame_to_page_table(frame: PhysFrame) -> *mut PageTable {
    let addr = phys_to_virt(frame.start_address().as_u64());

    addr as *mut PageTable
}

/// This function will take the page table constructed by the bootloader and reconstruct
/// mapping from virtual adrdress into physical address. Then, it completely invalidates
/// previous page tables. After this function is exeucted, we can divide the kernel virtual
/// memory space into several segments listed in the module document above.
pub fn init_kernel_page_table() -> KResult<()> {
    let mut page_table = KernelPageTable::active();

    page_table.print();

    Ok(())
}

/// Gets the kernel page table in raw format.
pub fn get_page_table() -> &'static mut PageTable {
    let frame = Cr3::read().0;
    let ptr = frame.start_address().as_u64() as *mut PageTable;
    unsafe { &mut *ptr }
}

/// Inserts all UEFI mapped memory regions into the bitmap-based frame allocator.
/// It is important for the use of the memory management.
pub fn init_mm(header: &'static Header) -> KResult<()> {
    // Reinterpret the memory region.
    let mmap = unsafe {
        core::slice::from_raw_parts(
            phys_to_virt(header.mmap) as *const MemoryDescriptor,
            header.mmap_len as usize,
        )
    };

    for descriptor in mmap {
        kdebug!("init_mm(): {:x?}", descriptor);
    }
    let ranges = mmap
        .iter()
        .filter(|d| d.ty == MemoryType::CONVENTIONAL)
        .map(|d| {
            let start = d.phys_start as usize / PAGE_SIZE;
            start..start + d.page_count as usize
        });
    let end = ranges.clone().map(|r| r.end).max().ok_or(Errno::ENOMEM)?;
    let largest = ranges
        .clone()
        .max_by_key(|r| r.len())
        .ok_or(Errno::ENOMEM)?;
    // Conventional ranges are disjoint and still owned by the BSP.
    let index = unsafe {
        crate::memory::init_frame_index(crate::arch::PHYSICAL_MEMORY_START as usize, end, largest)
    }?;
    for mut range in ranges {
        if range.end == index.end {
            range.end = index.start;
        }
        add_frame_range(range)?;
    }

    Ok(())
}

/// When page faule occurs, the CPU will write the target virtual address into `cr2`.
/// This function is a wrapper for fetching that value.
pub fn get_pf_addr() -> u64 {
    Cr2::read_raw()
}

/// Executes a high-order function `f` with write protection disabled. Useful when you want to modify the kernel's
/// page table. This function will re-enable write protection after `f` finishes.
///
/// # Safety
///
/// This function is unsafe because modifying the page table in use can cause problems if one does not know what she/he
/// is doing now. The permissions are **important**. Unless needed (e.g., debugging), do not disable protection.
///
/// # Examples
///
/// ```rust
/// kernel::arch::mm::paging::disable_protection(|| {
///     let mut pt = kernel::arch::mm::paging::KernelPageTable::active();
///     let entry = pt.get_entry(virt!(0x10000));
///     entry.set_user(true);
///     entry.update();
/// });
/// ```
pub unsafe fn disable_protection<F>(f: F)
where
    F: FnOnce(),
{
    Cr0::update(|flag| flag.remove(Cr0Flags::WRITE_PROTECT));
    f();
    Cr0::update(|flag| flag.insert(Cr0Flags::WRITE_PROTECT));
}

/// Set the page table by overwriting the `cr3` value.
///
/// # Safety
/// There is no guarantee that we always obtain a valid page table after this function call.
/// It is kernel's responsibility to ensure that `page_table_addr` is always valid. Otherwise,
/// the kernel will crash.
pub fn set_page_table(page_table_addr: u64) {
    unsafe {
        Cr3::write(frame!(page_table_addr), Cr3Flags::empty());
    }
}

/// Extract the page entry index for `level`.
#[inline(always)]
pub fn index_at_level(level: usize, addr: u64) -> u64 {
    (addr >> (12 + (3 - level) * 9)) & 0o777
}

/// Allows a kernel page to be accessible to the user.
///
/// # Safety
///
/// This function is marked unsafe because self-modifying page table and allowing the user to access the kernel page will
/// cause some unexpected consequences.
///
/// However, for debugging, we assume modifying the page table is acceptable, but it should be avoided, anyway, and a sane
/// workaround should be to copy the function to the user space and construct a proper page table.
///
/// # Examples
///
/// ```rust
/// #[no_mangle]
/// pub fn foo() -> bool {
///     true
/// }
///
/// let some_addr = foo as u64;
/// unsafe {
///     allow_user(some_addr);
/// }
/// ```
pub unsafe fn allow_user(addr: u64) {
    unsafe {
        disable_protection(|| {
            let mut pt = KernelPageTable::active();
            let entry = pt
                .get_entry_with(
                    virt!(addr),
                    Box::new(|entry| {
                        let flags = entry.flags();
                        entry.set_flags(flags | PageTableFlags::USER_ACCESSIBLE);
                    }),
                )
                .unwrap();
        });
    }
}
