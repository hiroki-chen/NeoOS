//! This module manages the kernel memory as well as the user space memory.
//!
//! Below is the memory layout of the Linux kernel.
//!
//! ```text
//! =============================================================================================
//! Start addr    |   Offset   |     End addr     |  Size   | VM area description
//! =============================================================================================
//!                   |            |                  |         |
//!  0000000000000000 |    0       | 00007fffffffffff |  128 TB | user-space virtual memory
//! __________________|____________|__________________|_________|________________________________
//!                   |            |                  |         |
//!  0000800000000000 | +128    TB | ffff7fffffffffff | ~16M TB | huge, almost 64 bits wide hole of non-canonical
//!                   |            |                  |         | virtual memory addresses up to the -128 TB
//!                   |            |                  |         | starting offset of kernel mappings.
//! __________________|____________|__________________|_________|________________________________
//!                                                             |
//!                                                             | Kernel-space virtual memory,
//!                                                             | shared between *all* processes:
//! ____________________________________________________________|________________________________
//!                   |            |                  |         |
//!  ffff800000000000 | -128    TB | ffff87ffffffffff |    8 TB | ... guard hole, also reserved for hypervisor
//!  ffff880000000000 | -120    TB | ffff887fffffffff |  0.5 TB | LDT remap for PTI
//!  ffff888000000000 | -119.5  TB | ffffc87fffffffff |   64 TB | direct mapping of all physical memory (page_offset_base)
//!  ffffc88000000000 |  -55.5  TB | ffffc8ffffffffff |  0.5 TB | ... unused hole
//!  ffffc90000000000 |  -55    TB | ffffe8ffffffffff |   32 TB | vmalloc/ioremap space (vmalloc_base)
//!  ffffe90000000000 |  -23    TB | ffffe9ffffffffff |    1 TB | ... unused hole
//!  ffffea0000000000 |  -22    TB | ffffeaffffffffff |    1 TB | virtual memory map (vmemmap_base)
//!  ffffeb0000000000 |  -21    TB | ffffebffffffffff |    1 TB | ... unused hole
//!  ffffec0000000000 |  -20    TB | fffffbffffffffff |   16 TB | KASAN shadow memory
//! ==================|============|==================|=========|================================
//! ```

use core::{ffi::c_void, fmt::Debug, ops::Range, sync::atomic::Ordering};
use num_traits::AsPrimitive;

use crate::{
    arch::{
        mm::paging::{KernelPageTable, PageTableBehaviors},
        KERNEL_BASE, KERNEL_HEAP_SIZE, PAGE_MASK, PAGE_SIZE, PHYSICAL_MEMORY_START, USER_MEM_TOP,
    },
    error::{Errno, KResult},
    heap::PHYSICAL,
};
use alloc::{
    alloc::{alloc, dealloc, Layout},
    boxed::Box,
    vec::Vec,
};

use x86_64::{PhysAddr, VirtAddr};

pub const USER_STACK_SIZE: usize = 0x0040_0000;
pub const USER_STACK_START: usize = USER_MEM_TOP as usize - USER_STACK_SIZE;
pub const ELF_DEFAULT_ENTRY: u64 = 0x400000;

mod frames;
mod physical;

use physical::FRAMES;
pub(crate) use physical::{borrow_run, init_frame_index, return_run};

/// Called at boot for each disjoint conventional-memory range in the UEFI map.
pub(crate) fn add_frame_range(range: Range<usize>) -> KResult<()> {
    if range.is_empty() {
        return Ok(());
    }
    FRAMES.insert(range)
}

/// Total and free memory in bytes, including frames cached by each CPU.
pub(crate) fn physical_memory_bytes() -> (usize, usize) {
    let (total, free) = FRAMES.counts();
    (total * PAGE_SIZE, free * PAGE_SIZE)
}

/// Expose the interface into user space.
#[inline(never)]
#[link_section = ".text.copy_user"]
unsafe extern "C" fn __copy_from_user<T>(dst: *mut T, src: *const T) -> usize {
    dst.copy_from_nonoverlapping(src, 1);
    0
}

/// Expose the interface into user space.
#[inline(never)]
#[link_section = ".text.copy_user"]
unsafe extern "C" fn __copy_to_user<T>(dst: *mut T, src: *const T) -> usize {
    dst.copy_from_nonoverlapping(src, 1);
    0
}

/// Allows user application to track memory allocation.
#[linkage = "weak"]
#[no_mangle]
pub extern "C" fn mmap_hook() {}

#[linkage = "weak"]
#[no_mangle]
pub extern "C" fn brk_hook() {}

/// The kernel frame allocator.
#[derive(Debug, Clone)]
pub struct KernelFrameAllocator;

pub trait FrameAlloc: Debug + Clone + Send + Sync + 'static {
    /// Allocates a physical frame and returns it virtual address.
    fn alloc(&self) -> KResult<PhysAddr>;
    /// Allocates a contiguous physical memory and returns the start virtual address.
    fn alloc_contiguous(&self, size: usize, align_log2: usize) -> KResult<PhysAddr>;
    /// Decalloate the given physical address.
    fn dealloc(&self, addr: u64) -> KResult<()>;
}

impl FrameAlloc for KernelFrameAllocator {
    fn alloc(&self) -> KResult<PhysAddr> {
        let frame = FRAMES.alloc().or_else(|_| {
            // Empty heap slabs and runs can replenish the frame pool.
            crate::heap::trim();
            FRAMES.alloc()
        })?;
        Ok(PhysAddr::new((frame * PAGE_SIZE) as u64))
    }

    fn alloc_contiguous(&self, size: usize, align_log2: usize) -> KResult<PhysAddr> {
        let frame = FRAMES.alloc_contiguous(size, align_log2).or_else(|_| {
            crate::heap::trim();
            FRAMES.alloc_contiguous(size, align_log2)
        })?;
        Ok(PhysAddr::new((frame * PAGE_SIZE) as u64))
    }

    fn dealloc(&self, addr: u64) -> KResult<()> {
        let frame = addr as usize / PAGE_SIZE;
        if frame >= PHYSICAL.get().slabs.pages {
            return Err(Errno::EINVAL);
        }
        FRAMES.dealloc(frame)
    }
}

#[inline(always)]
pub const fn phys_to_virt(phys: u64) -> u64 {
    phys + PHYSICAL_MEMORY_START
}

#[inline(always)]
pub const fn virt_to_phys(virt: u64) -> u64 {
    virt - PHYSICAL_MEMORY_START
}

pub const fn offset_from_kernel_base(virt: u64) -> u64 {
    virt - KERNEL_BASE
}

/// # Safety
/// Called once by the BSP before any allocation or interrupt.
pub unsafe fn init_heap() -> usize {
    #[repr(align(4096))]
    struct Storage([u8; KERNEL_HEAP_SIZE]);
    static mut HEAP: Storage = Storage([0; KERNEL_HEAP_SIZE]);
    let start = (&raw mut HEAP).expose_provenance();
    // The BSP transfers the backing storage before interrupts and APs.
    unsafe { crate::heap::init(start, KERNEL_HEAP_SIZE) };
    start
}

/// Allocate the kernel stack from the heap.
/// The kernel stack is used by the kernel to store a variety of data, including the current
/// state of the process, the parameters of a function call, and the return address when a
/// function is called. This allows the kernel to manage the execution of processes and to
/// switch between them efficiently.
///
/// Note that this kernel stack is allocated for *each process*.
///
/// There is another `kernel_stack` which is used for the kernel itself and initialized upon
/// boot. See `boot.cfg` under `esp/efi/boot/boot.cfg`.
pub struct KernelStack(usize);
pub const STACK_SIZE: usize = 0x8000;
impl KernelStack {
    pub fn new() -> Self {
        let kernel_bottom =
            unsafe { alloc(Layout::from_size_align(STACK_SIZE, STACK_SIZE).unwrap()) } as usize;

        Self(kernel_bottom)
    }

    /// Returns the current stack top.
    pub fn top(&self) -> usize {
        self.0 + STACK_SIZE
    }
}

/// Automatically reclaim the stack into the heap.
impl Drop for KernelStack {
    fn drop(&mut self) {
        unsafe {
            dealloc(
                self.0 as *mut u8,
                Layout::from_size_align(STACK_SIZE, STACK_SIZE).unwrap(),
            );
        }
    }
}

/// Checks whether the given address is within the kernel stack.
#[inline(always)]
pub fn check_within_stack(bp: u64) -> bool {
    (0xFFFF_FFFF_F000_0000..=0xFFFF_FFFF_F000_0000 + 512 * PAGE_SIZE as u64).contains(&bp)
}

/// Checks whether the given memory region is within the kernel memory space.
#[inline(always)]
pub fn check_within_kernel(addr: u64, size: usize) -> bool {
    addr >= !(USER_MEM_TOP - 1) && addr.checked_add(size as u64).is_some()
}

/// Require a non-null range wholly within the lower canonical half.
#[inline(always)]
pub fn check_within_user(addr: u64, size: usize) -> bool {
    addr != 0 && addr < USER_MEM_TOP && size as u64 <= USER_MEM_TOP - addr
}

/// Copies a buffer from the user space into kernel space. This is useful for kernel modules / drivers.
///
/// # Safety
///
/// This function is unsafe because it requires that the kernel reads a valid data from a given pointer. Even though
/// this function checks the pointer address is within the thread's virtual memory, there is no guarantee that the
/// data read from the user thread is always valid at all.
pub unsafe fn copy_from_user<T>(src: *const T) -> KResult<T> {
    // Check the memory address first.
    let addr = src as u64;
    if !check_within_user(addr, core::mem::size_of::<T>()) {
        return Err(Errno::ERANGE);
    }

    // Copy from user.
    let mut kern_repr = core::mem::MaybeUninit::<T>::zeroed();
    let ret = __copy_from_user::<T>(kern_repr.as_mut_ptr(), src);
    match ret {
        0 => Ok(kern_repr.assume_init()),
        _ => Err(Errno::EFAULT),
    }
}

/// Copies a buffer to the user space into kernel space. This is useful for kernel modules / drivers.
///
/// # Safety
///
/// Similar to [`copy_from_user`], this function is unsafe because we require that the user thread does not always read
/// valid data from the kernel even though the input pointers are valid.
pub unsafe fn copy_to_user<T>(src: *const T, dst: *mut T) -> KResult<()> {
    // Check the memory address first.
    let kern_addr = src as u64;
    let user_addr = dst as u64;
    let size = core::mem::size_of::<T>();
    if !check_within_kernel(kern_addr, size) || !check_within_user(user_addr, size) {
        return Err(Errno::ERANGE);
    }

    // Copy into user.
    let ret = __copy_to_user::<T>(dst, src);
    match ret {
        0 => Ok(()),
        _ => Err(Errno::EFAULT),
    }
}

/// Checks whether the lower 3 bits are zero.
#[inline]
pub fn is_page_aligned<T>(num: T) -> bool
where
    T: AsPrimitive<usize>,
{
    num.as_() & !PAGE_MASK == 0
}

/// Ignores the lower bits of 0xfff.
#[inline]
pub fn page_mask<T>(num: T) -> T
where
    T: AsPrimitive<usize>,
    usize: AsPrimitive<T>,
{
    (num.as_() & !PAGE_MASK).as_()
}

/// Extract the page frame number.
#[inline]
pub fn page_frame_number<T>(addr: T) -> T
where
    T: AsPrimitive<usize>,
    usize: AsPrimitive<T>,
{
    (addr.as_() & PAGE_MASK).as_()
}

/// Asks the [`KernelFrameAllocator`] to allocate exactly one physical frame for storing the data.
///
/// The caller may need to map the physical frame to a valid virtual address.
pub fn allocate_frame() -> KResult<PhysAddr> {
    KernelFrameAllocator.alloc()
}

/// Asks the [`KernelFrameAllocator`] to allocate exactly a continuous area of physical frames for storing the data.
/// Also, the caller can choose an appropriate value of `align_log2` that indicates the alignment of the physical frame.
///
/// The caller may need to map the physical frame to a valid virtual address.
pub fn allocate_frame_contiguous(size: usize, align_log2: usize) -> KResult<PhysAddr> {
    KernelFrameAllocator.alloc_contiguous(size, align_log2)
}

/// Drops a physical frame and adds it to the bitmap. An invalid input is allowed.
pub fn deallocate_frame(addr: u64) -> KResult<()> {
    KernelFrameAllocator.dealloc(addr)
}

/// kmalloc: Allocate heap from kernel memory. This function ensures that we always return
/// a contiguous *physical* memory region.
///
/// # Safety
///
/// This function is unsafe because the allocator must ensure that the memory is dropped.
///
/// # Examples
///
/// ```rust
/// let ptr = kmalloc(0x1000).expect("kmalloc(): memory allocation failed!");
/// unsafe {
///     core::ptr::write_bytes(ptr, 1u8, 0x1000);
/// }
/// ```
pub unsafe fn kmalloc(size: usize) -> KResult<*mut u8> {
    if size >= 0x0001_0000 {
        Err(Errno::ENOMEM)
    } else {
        // Allocate and leak it.
        let mut mem = Vec::with_capacity(size);
        mem.fill(0u8);
        let mem = Vec::leak(mem);

        Ok(mem.as_mut_ptr())
    }
}

pub unsafe fn kfree(ptr: *mut u8) {
    unimplemented!()
}

/// Unlike [`virt_to_phys`], this function converts non-linear mapping into a physical address by page table walking.
///
/// If you have an address that does not belong to the physical mapping area (e.g., you want to determine the
/// physical address of an instruction in the kernel space), you must ask this function for the physical address.
///
/// Note however, that this function can only called if you have set a valid page table.
///
/// # Examples
///
/// ```rust
/// let inst_addr = some_function as u64;
/// let phys_addr = get_physical_address(inst_addr);
///
/// println!("addr: {:#x}", phys_addr);
/// ```
pub fn get_physical_address(virt: u64) -> u64 {
    KernelPageTable::active()
        .get_entry_with(VirtAddr::new(virt), Box::new(|_| {}))
        .unwrap()
        .phys_addr()
        .as_u64()
}

/// Copy a value from a packed structure at a byte offset.
///
/// # Safety
/// The entire value must lie in readable memory and be valid for `T`.
/// Use volatile operations for device registers.
pub unsafe fn read_at<T: Copy>(ptr: *const c_void, offset: usize) -> T {
    ptr.byte_add(offset).cast::<T>().read_unaligned()
}

/// A C/C++ like `memset` function with the constraint that this operation is memory-ordered according to `ordering`.
///
/// For ordering, only three orderings are sane:
/// * [`Ordering::Relaxed`]
/// * [`Ordering::Release`]
/// * [`Ordering::SeqCst`]
///
/// Why do we need this function instead of using [`core::ptr::write_bytes`]? This is because the memset-like function
/// [`core::ptr::write_bytes`] provided by the core library does not give us the guarantee that the memory is ordered.
/// Although unordered memory read/write does not affect the result of single-threaded programs. There would be, however,
/// synchronization problems with multiple cores.
///
/// Unsupported store orderings fall back to relaxed stores.
///
/// # Safety
///
/// This function is unsafe because we have no guarantee that `ptr` points to a valid memory region; it is the caller's
/// responsibility to check this address is valid.
///
/// # Examples
///
/// ```rust
/// let ptr = 0xdeadbeef;
///
/// ap_start(); // From this timepoint, other cores are awake.
///
/// unsafe {
///     kernel::memory::atomic_memset::<ApHeader>(ptr as *const _, 0u8, core::sync::atomic::Ordering::SeqCst);
/// }
/// ```
pub unsafe fn atomic_memset<T>(ptr: *const c_void, val: u8, ordering: Ordering)
where
    T: 'static + Sized,
{
    let ordering = match ordering {
        Ordering::Release | Ordering::SeqCst => ordering,
        _ => Ordering::Relaxed,
    };
    for idx in 0..core::mem::size_of::<T>() {
        core::sync::atomic::AtomicU8::from_ptr((ptr as *mut u8).add(idx)).store(val, ordering);
    }
}

/// Fast conversion from numerics to VirtAddr.
#[macro_export]
#[cfg(target_pointer_width = "64")]
macro_rules! virt {
    ($e:expr) => {
        x86_64::VirtAddr::new(($e) as u64)
    };
    () => {
        x86_64::VirtAddr::new(0u64)
    };
}

/// Fast conversion from numerics to PhysAddr.
#[macro_export]
#[cfg(target_pointer_width = "64")]
macro_rules! phys {
    ($e:expr) => {
        x86_64::PhysAddr::new(($e) as u64)
    };
    () => {
        x86_64::PhysAddr::new(0)
    };
}

/// Fast conversion from numerics to Frames.
#[macro_export]
#[cfg(target_pointer_width = "64")]
macro_rules! frame {
    ($e:expr) => {
        x86_64::structures::paging::frame::PhysFrame::
            <x86_64::structures::paging::page::Size4KiB>::containing_address(phys!($e))
    };
    () => {
        x86_64::structures::paging::frame::PhysFrame::
            <x86_64::structures::paging::page::Size4KiB>::containing_address(phys!())
    }
}

/// Fast conversion from numerics to pages.
#[macro_export]
#[cfg(target_pointer_width = "64")]
macro_rules! page {
    ($e:expr) => {
        x86_64::structures::paging::page::Page::
            <x86_64::structures::paging::page::Size4KiB>::containing_address(virt!($e))
    };
    () => {
        x86_64::structures::paging::page::Page::
            <x86_64::structures::paging::page::Size4KiB>::containing_address(virt!())
    }
}
