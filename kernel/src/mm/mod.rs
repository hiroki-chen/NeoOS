//! This module implements *highl-level* paging mechanism that is platform-agnostic.
//!
//! The idea is to divide both the virtual and physical memory space into small, fixed-size blocks.
//! The blocks of the virtual memory space are called pages, and the blocks of the physical address
//! space are called frames. Each page can be individually mapped to a frame, which makes it possible
//! to split larger memory regions across non-continuous physical frames.

pub mod callback;
pub(crate) mod writeback;

use alloc::{
    boxed::Box,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use bitflags::bitflags;
use core::{future::Future, ops::Range, pin::Pin};
use x86_64::structures::paging::{Page, Size4KiB};

use crate::{
    arch::{
        cpu::cpu_id,
        mm::paging::{set_page_table, EntryBehaviors, PageTableBehaviors, PageTableMoreBehaviors},
        PAGE_SIZE,
    },
    error::{Errno, KResult},
    memory::{page_frame_number, KernelFrameAllocator},
    process::thread::{Thread, CURRENT_THREAD_PER_CPU},
    sync::mutex::SpinLockNoInterrupt as Mutex,
    sys::Prot,
    utils::ptr::Ptr,
};

use callback::ArenaCallback;

use self::callback::DummyArenaCallback;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ArenaFlags {
    pub writable: bool,
    pub user_accessible: bool,
    pub non_executable: bool,
    pub mmio: u8,
}

impl ToString for ArenaFlags {
    fn to_string(&self) -> String {
        let mut ans = String::from("");
        if self.user_accessible {
            ans.push('r');
        } else {
            ans.push('-');
        }
        if self.writable {
            ans.push('w');
        } else {
            ans.push('-');
        }

        if !self.non_executable {
            ans.push('x');
        } else {
            ans.push('-');
        }

        ans
    }
}

impl From<Prot> for ArenaFlags {
    fn from(value: Prot) -> Self {
        Self {
            writable: value.contains(Prot::PROT_WRITE),
            // x86-64 needs the user bit for any access, including write-only
            // requests. PROT_NONE leaves it clear.
            user_accessible: value.intersects(Prot::PROT_READ | Prot::PROT_WRITE | Prot::PROT_EXEC),
            non_executable: !value.contains(Prot::PROT_EXEC),
            mmio: 0,
        }
    }
}

/// A wrapper struct for a future that requires a specific page table (CR3 value) to run. This enables page table switching
/// between the kernel and the user space.
///
/// Resolve the thread's current CR3 on each poll. A vfork child's first
/// successful exec replaces the address space it borrowed from its parent.
pub struct FutureWithPageTable {
    future: Mutex<Pin<Box<dyn Future<Output = ()> + Send + 'static>>>,
    thread: Arc<Thread>,
}

impl FutureWithPageTable {
    pub fn new(
        future: Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
        thread: Arc<Thread>,
    ) -> Self {
        Self {
            future: Mutex::new(future),
            thread,
        }
    }
}

impl Future for FutureWithPageTable {
    type Output = ();

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        let cpu = cpu_id();
        let previous = x86_64::registers::control::Cr3::read()
            .0
            .start_address()
            .as_u64();
        let cr3 = self.thread.vm().lock().page_table().cr3();
        let old = unsafe { CURRENT_THREAD_PER_CPU[cpu].replace(self.thread.clone()) };
        set_page_table(cr3);
        let mut task = self.future.lock();
        self.thread.parent.lock().cpu.resume(cpu);
        let result = task.as_mut().poll(cx);
        self.thread.parent.lock().cpu.pause();
        // Release the active image before requeueing a detached vfork
        // child on another CPU, or dropping the last owner of an exited VM.
        set_page_table(previous);
        unsafe { CURRENT_THREAD_PER_CPU[cpu] = old };
        result
    }
}

bitflags! {
  pub struct MmapFlags: u16 {
      /// Changes are shared.
      const SHARED = 1 << 0;
      /// Changes are private.
      const PRIVATE = 1 << 1;
      /// Place the mapping at the exact address
      const FIXED = 1 << 4;
      /// The mapping is not backed by any file. (non-POSIX)
      const ANONYMOUS = 1 << 5;
  }
}

bitflags! {
    pub struct MmapPerm: u64 {
        const NONE = 0b0001;
        const READ = 0b0010;
        const WRITE = 0b0100;
        const EXECUTE = 0b01000;
    }
}

bitflags! {
    #[derive(Default)]
    pub struct AccessType: u64 {
        const PRESENT = 0b0001;
        const WRITE = 0b0010;
        const USER = 0b0100;
        const RESERVED_WRITE = 0b1000;
        const INSTRUCTION = 0b10000;
    }
}

impl From<MmapPerm> for ArenaFlags {
    fn from(val: MmapPerm) -> ArenaFlags {
        let mut arena_flags = ArenaFlags::default();

        if val.contains(MmapPerm::EXECUTE) {
            arena_flags.non_executable = false;
        }

        arena_flags
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ArenaType {
    /// This is the heap.
    Heap,
    /// This is the stack.
    Stack,
    /// This is loaded from the ELF.
    Elf,
    /// Dynamic library.
    Dylib,
    /// This is reserved.
    Reserved,
}

/// Counts in native pages, excluding the reserved gap below the executable.
#[derive(Default)]
pub struct MemoryUsage {
    pub size: u64,
    pub resident: u64,
    pub file_resident: u64,
    pub stack: u64,
    pub data: u64,
    pub text: u64,
}

/// A continuous memory region.
#[derive(Clone, Debug)]
pub struct Arena {
    /// The virtual memory region managed by this arena.
    pub range: Range<u64>,
    /// Memory flags.
    pub flags: ArenaFlags,
    /// The memory write / read callback. This backend implements all the page table interfaces.
    pub callback: Box<dyn ArenaCallback>,
    /// The type of this region.
    pub ty: ArenaType,
    /// The name.
    pub name: String,
}

impl Arena {
    /// Returns true if a given address is within this area.
    #[inline]
    pub fn contains_addr(&self, addr: u64) -> bool {
        self.range.contains(&addr)
    }

    /// Returns true if a given range is within this arena.
    #[inline]
    pub fn subset_of(&self, other: Range<u64>) -> bool {
        let self_start = page!(self.range.start).start_address();
        let self_end = page!(self.range.end).start_address();
        let other_start = page!(other.start).start_address();
        let other_end = page!(other.end).start_address();

        self_start <= other_start && self_end >= other_end
    }

    /// Maps itself into `page_table`.
    pub fn map(&self, page_table: &mut dyn PageTableBehaviors) -> KResult<()> {
        if self.callback.sparse() {
            return Ok(());
        }
        for page in Page::<Size4KiB>::range_inclusive(
            page!(self.range.start),
            page!(self.range.end.saturating_sub(1)),
        ) {
            // Invoke callback and let it do something for us.
            self.callback
                .map(page_table, page.start_address(), &self.flags);
        }

        Ok(())
    }

    /// Unmaps itself.
    pub fn unmap(&self, page_table: &mut dyn PageTableBehaviors) -> KResult<()> {
        if self.ty == ArenaType::Reserved {
            return Ok(());
        }
        if let Some(shared) = self.callback.shared_anon() {
            shared.unmap(page_table, self.range.clone());
            return Ok(());
        }
        // if !is_page_aligned(self.range.start) {
        //     kerror!("map(): arena not aligned to 4 KB.");
        //     return Err(Errno::EINVAL);
        // }
        // if !is_page_aligned(self.range.end.checked_sub(self.range.start).unwrap_or(1)) {
        //     kerror!("map(): corrupted arena size");
        //     return Err(Errno::EINVAL);
        // }

        for page in Page::<Size4KiB>::range_inclusive(
            page!(self.range.start),
            page!(self.range.end.saturating_sub(1)),
        ) {
            self.callback.unmap(page_table, page.start_address());
        }

        Ok(())
    }

    /// Returns true if this arena overlaps with [start, end].
    pub fn overlap_with(&self, range: &Range<u64>) -> bool {
        let self_start = page!(self.range.start).start_address().as_u64();
        let self_end = page!(self.range.end).start_address().as_u64();
        let other_start = page!(range.start).start_address().as_u64();
        let other_end = page!(range.end).start_address().as_u64();

        !(self_end <= other_start || self_start >= other_end)
    }
}

/// The memory manager as `struct_mm` in Linux kernel source code.
/// This is only used to manage the memory of *high-level* processes.
pub struct MemoryManager<P>
where
    P: PageTableBehaviors + PageTableMoreBehaviors,
{
    /// The free chunk list in Linux.
    arena: Vec<Arena>,
    page_table: P,
    /// The heap ending point.
    heap_end: Option<u64>,
}

impl<P: PageTableMoreBehaviors> Drop for MemoryManager<P> {
    fn drop(&mut self) {
        // Each CPU keeps its current Thread alive until after switching CR3
        // in FutureWithPageTable::poll. Release the last owner's arenas
        // through their callbacks before dropping the page table itself.
        self.clear();
    }
}

impl<P> MemoryManager<P>
where
    P: PageTableBehaviors + PageTableMoreBehaviors,
{
    pub fn new(empty_page_table: bool) -> Self {
        Self {
            arena: Vec::new(),
            page_table: if empty_page_table {
                P::empty()
            } else {
                P::new()
            },
            heap_end: None,
        }
    }

    pub fn usage(&mut self) -> MemoryUsage {
        let mut usage = MemoryUsage::default();
        for arena in self.arena.iter().filter(|a| a.ty != ArenaType::Reserved) {
            let start = page_frame_number(arena.range.start);
            let end = arena.range.end.next_multiple_of(PAGE_SIZE as u64);
            let pages = (end - start) / PAGE_SIZE as u64;
            usage.size += pages;
            if arena.ty == ArenaType::Stack {
                usage.stack += pages;
            } else if !arena.flags.non_executable {
                usage.text += pages;
            } else if arena.flags.writable {
                usage.data += pages;
            }
            let file_backed = arena.callback.file_backed();
            // Inspect present bits without touching demand-paged user data.
            for addr in (start..end).step_by(PAGE_SIZE) {
                if self
                    .page_table
                    .get_entry(x86_64::VirtAddr::new(addr))
                    .is_ok_and(|e| e.present())
                {
                    usage.resident += 1;
                    usage.file_resident += u64::from(file_backed);
                }
            }
        }
        usage
    }

    pub fn get_maps(&self) -> KResult<String> {
        use core::fmt::Write;
        let mut content = String::new();
        for arena in self.arena.iter().filter(|a| a.ty != ArenaType::Reserved) {
            let start = page_frame_number(arena.range.start);
            let end = arena.range.end.next_multiple_of(PAGE_SIZE as u64);
            let (offset, dev, ino) = arena.callback.mapping(start);
            let sharing = if arena.callback.shared_file().is_some()
                || arena.callback.shared_anon().is_some()
            {
                's'
            } else {
                'p'
            };
            writeln!(
                content,
                "{start:08x}-{end:08x} {}{sharing} {offset:08x} {:02x}:{:02x} {ino} {}",
                arena.flags.to_string(),
                (dev >> 8) & 0xfff,
                dev & 0xff,
                arena.name.replace('\n', "\\012")
            )
            .map_err(|_| Errno::EIO)?;
        }
        Ok(content)
    }

    /// The address 0x0 - entry_point should be reserved and not touched.
    /// To prevent this region from reading/writing, we insert a dummy arena into that address and change permission
    /// to non-read + non-write + non-execute. Any attempt to access this region would cause error.
    pub fn set_reserved(&mut self) {
        let end = self.arena.first().unwrap().range.start;
        let reserved = Arena {
            range: 0..end,
            flags: ArenaFlags {
                writable: false,
                user_accessible: false,
                non_executable: true,
                mmio: 0x0,
            },
            callback: Box::new(DummyArenaCallback::<KernelFrameAllocator>::new()),
            ty: ArenaType::Reserved,
            name: "".into(),
        };

        self.arena.insert(0, reserved);
    }

    #[inline]
    /// Sets the limitation on the memory usage (dynamic).
    pub fn set_limit(&mut self, limit: u64) {
        self.heap_end.replace(limit);
    }

    #[inline]
    pub fn get_limit(&self) -> u64 {
        match self.heap_end {
            Some(limit) => limit,
            // FIXME: Need to set below stack bottom.
            None => u64::MAX,
        }
    }

    #[inline]
    /// Checks the remaining free memory this process can use.
    pub fn get_free_vm(&self) -> u64 {
        match self.heap_end {
            None => u64::MAX,
            Some(mem) => mem - self.cur_heap_end(),
        }
    }

    #[inline]
    /// Sets the heap ending point to `end` after a process is successfully loaded into the memory.
    pub fn set_heap_end(&mut self, end: u64) {
        self.heap_end.replace(end);
    }

    pub fn cur_heap_end(&self) -> u64 {
        // The interpreter lives directly below the stack. Start mappings
        // after the main executable, never after the interpreter.
        let base = self.heap_end.unwrap_or(0);
        self.arena
            .iter()
            .rev()
            .find(|arena| arena.ty == ArenaType::Heap)
            .map_or(base, |arena| base.max(arena.range.end))
    }

    /// Split on page boundaries without remapping the pages. File callbacks
    /// retain the original base and offset for lazy faults on any fragment.
    fn split_at(&mut self, addr: u64) {
        if let Some(i) = self
            .arena
            .iter()
            .position(|a| a.range.start < addr && addr < a.range.end)
        {
            let mut tail = self.arena[i].clone();
            tail.range.start = addr;
            self.arena[i].range.end = addr;
            self.arena.insert(i + 1, tail);
        }
    }

    /// The dynamic linker protects just the RELRO pages after relocation.
    /// Changing the entire data segment would also freeze writable globals
    /// in children that rebuild their page tables at fork.
    pub fn protect(&mut self, range: Range<u64>, flags: ArenaFlags) -> KResult<()> {
        if range.is_empty() {
            return Ok(());
        }
        let mut cursor = range.start;
        for a in &self.arena {
            if a.range.contains(&cursor) && a.ty != ArenaType::Reserved {
                if flags.writable
                    && a.callback
                        .shared_file()
                        .is_some_and(|file| file.mode == callback::FileMapMode::SharedReadOnly)
                {
                    return Err(Errno::EACCES);
                }
                cursor = a.range.end.min(range.end);
                if cursor == range.end {
                    break;
                }
            }
        }
        if cursor != range.end {
            return Err(Errno::ENOMEM);
        }
        self.split_at(range.start);
        self.split_at(range.end);
        for a in &mut self.arena {
            if !range.contains(&a.range.start) {
                continue;
            }
            let sparse = a.callback.sparse();
            for addr in a.range.clone().step_by(PAGE_SIZE) {
                let entry = match self.page_table.get_entry(page!(addr).start_address()) {
                    // Future faults will pick up the new arena flags.
                    Ok(e) if sparse && !e.present() => continue,
                    Err(_) if sparse => continue,
                    Err(err) => return Err(err),
                    Ok(e) => e,
                };
                entry.set_writable(flags.writable);
                entry.set_execute(!flags.non_executable);
                entry.set_user(flags.user_accessible);
                entry.update();
            }
            a.flags = flags.clone();
        }
        Ok(())
    }

    /// Removes the memory region from the process manager (used to, e.g., map another address), if the address is valid;
    /// otherwise, we return [`Errno::EINVAL`].
    pub fn remove_addr(&mut self, addr: u64, len: usize) -> KResult<()> {
        let range = addr..addr + len as u64;

        let mut i = 0usize;
        while i < self.arena.len() {
            if self.arena[i].overlap_with(&range) {
                // This range is completely a sub-interval of the requested one.
                if self.arena[i].range.start >= range.start && self.arena[i].range.end <= range.end
                {
                    let cur_arena = self.arena.remove(i);
                    cur_arena.unmap(&mut self.page_table)?;

                    // Adjust the iterator.
                    i = i.wrapping_sub(1);
                } else if self.arena[i].range.start < range.end
                    && self.arena[i].range.start >= range.start
                {
                    // Overlap:
                    // [          ]          <- requested (range)
                    //    [         ]        <- cur_arena
                    // Removed:
                    //    [      ]           <- cur_arena.range.start, range.end
                    // Remaining:
                    //           [  ]        <- range.end, cur_arena.range.end
                    // Remove the intersecting part, and insert the remaining area back to the managed memory region.
                    let cur_arena = self.arena.remove(i);
                    let should_remove = Arena {
                        range: cur_arena.range.start..range.end,
                        flags: cur_arena.flags.clone(),
                        callback: cur_arena.callback.clone_as_box(),
                        ty: cur_arena.ty,
                        name: cur_arena.name.clone(),
                    };
                    should_remove.unmap(&mut self.page_table)?;
                    let remaining = Arena {
                        range: range.end..cur_arena.range.end,
                        flags: cur_arena.flags.clone(),
                        callback: cur_arena.callback.clone_as_box(),
                        ty: cur_arena.ty,
                        name: cur_arena.name.clone(),
                    };
                    self.arena.insert(i, remaining);
                } else if self.arena[i].range.end <= range.end
                    && self.arena[i].range.end > range.start
                {
                    // Overlap:
                    // [          ]          <- cur_arena
                    //    [         ]        <- requested (range)
                    // Removed:
                    //    [      ]           <- range.start, cur_arena.end
                    // Remaining:
                    // [  ]        <- cur_arena.start, range.start
                    // Remove the intersecting part, and insert the remaining area back to the managed memory region.
                    let cur_arena = self.arena.remove(i);
                    let should_remove = Arena {
                        range: range.start..cur_arena.range.end,
                        flags: cur_arena.flags.clone(),
                        callback: cur_arena.callback.clone_as_box(),
                        ty: cur_arena.ty,
                        name: cur_arena.name.clone(),
                    };
                    should_remove.unmap(&mut self.page_table)?;
                    let remaining = Arena {
                        range: cur_arena.range.start..range.start,
                        flags: cur_arena.flags.clone(),
                        callback: cur_arena.callback.clone_as_box(),
                        ty: cur_arena.ty,
                        name: cur_arena.name.clone(),
                    };
                    self.arena.insert(i, remaining);
                } else {
                    // Superset.
                    // [               ]          <- cur_arena
                    //    [        ]              <- requested (range)
                    // Removed:
                    //    [        ]              <- range.start, range.end
                    // Remaining:
                    // [  ]         [  ]          <- [cur_arena.start, range.start] + [range.end, cur_arena.end]
                    let cur_arena = self.arena.remove(i);
                    let should_remove = Arena {
                        range: range.start..range.end,
                        flags: cur_arena.flags.clone(),
                        callback: cur_arena.callback.clone_as_box(),
                        ty: cur_arena.ty,
                        name: cur_arena.name.clone(),
                    };
                    should_remove.unmap(&mut self.page_table)?;
                    let remaining_lhs = Arena {
                        range: cur_arena.range.start..range.start,
                        flags: cur_arena.flags.clone(),
                        callback: cur_arena.callback.clone_as_box(),
                        ty: cur_arena.ty,
                        name: cur_arena.name.clone(),
                    };
                    let remaining_rhs = Arena {
                        range: range.end..cur_arena.range.end,
                        flags: cur_arena.flags.clone(),
                        callback: cur_arena.callback.clone_as_box(),
                        ty: cur_arena.ty,
                        name: cur_arena.name.clone(),
                    };
                    self.arena.insert(i, remaining_lhs);
                    self.arena.insert(i + 1, remaining_rhs);
                    i += 1;
                }
            }

            i = i.wrapping_add(1);
        }

        Ok(())
    }

    /// Validate the whole slice before constructing a Rust reference. Arenas
    /// are sorted. Advance only across contiguous accessible pages so that
    /// overlapping page boundaries cannot compensate for a hole elsewhere.
    fn check_user_slice<T>(&self, addr: u64, count: usize, write: bool) -> KResult<()> {
        let bytes = count
            .checked_mul(core::mem::size_of::<T>())
            .ok_or(Errno::EFAULT)?;
        if !crate::memory::check_within_user(addr, bytes)
            || !addr.is_multiple_of(core::mem::align_of::<T>() as u64)
        {
            return Err(Errno::EFAULT);
        }
        let end = addr + bytes as u64;
        let mut cursor = addr;
        for arena in &self.arena {
            if page_frame_number(arena.range.start) > cursor {
                break;
            }
            if !arena.flags.user_accessible
                || (write && !arena.flags.writable)
                || arena.ty == ArenaType::Reserved
            {
                continue;
            }
            let limit = arena.range.end.next_multiple_of(PAGE_SIZE as u64);
            cursor = cursor.max(limit);
            if cursor >= end {
                return Ok(());
            }
        }
        Err(Errno::EFAULT)
    }

    pub fn get_slice<T: 'static>(&self, addr: u64, count: usize) -> KResult<&'static [T]> {
        if count == 0 {
            return Ok(&[]);
        }
        self.check_user_slice::<T>(addr, count, false)?;
        Ok(unsafe { core::slice::from_raw_parts(addr as _, count) })
    }

    pub fn get_mut_slice<T: 'static>(&self, addr: u64, count: usize) -> KResult<&'static mut [T]> {
        if count == 0 {
            return Ok(&mut []);
        }
        self.check_user_slice::<T>(addr, count, true)?;
        Ok(unsafe { core::slice::from_raw_parts_mut(addr as _, count) })
    }

    /// Checks whether a read request is valid for a given pointer.
    pub fn get_ptr<T>(&self, addr: u64) -> KResult<Ptr<T>>
    where
        T: Sized + 'static,
    {
        self.get_slice::<T>(addr as _, 1)
            .map(|arr| Ptr::new(arr.as_ptr() as u64))
    }

    /// Checks whether a write request is valid for a given pointer.
    pub fn get_mut_ptr<T>(&self, addr: u64) -> KResult<Ptr<T>>
    where
        T: Sized + 'static,
    {
        self.get_mut_slice::<T>(addr as _, 1)
            .map(|arr| Ptr::new(arr.as_ptr() as u64))
    }

    /// Executes function `f` with `page_table`.
    pub unsafe fn with(&self, f: impl FnOnce()) {
        self.page_table.with(f)
    }

    pub fn do_handle_page_fault(&mut self, addr: u64, access_type: AccessType) -> bool {
        match self.arena.iter().find(|arena| arena.contains_addr(addr)) {
            Some(arena) => {
                // Dispatch.
                arena.callback.do_handle_page_fault(
                    &mut self.page_table,
                    addr,
                    access_type,
                    &arena.flags,
                )
            }
            None => {
                kerror!("cannot find arena for this address @ {:#x}.", addr);
                false
            }
        }
    }

    pub fn clear(&mut self) {
        for arena in self.arena.iter_mut() {
            kdebug!("clear(): dropping arena {:#x?}", arena.range);
            arena.unmap(&mut self.page_table).unwrap();
        }

        self.arena.clear();
    }

    pub fn clone(&mut self) -> Self {
        let mut new_page_table = P::new();
        let MemoryManager {
            ref mut page_table,
            ref arena,
            ..
        } = self;

        for item in self.arena.iter() {
            if item.ty == ArenaType::Reserved {
                continue;
            }
            kdebug!("cloning area {item:#x?}");

            // Shared anonymous PTEs can be rebuilt lazily in the child.
            if let Some(shared) = item.callback.shared_anon() {
                shared.fork(item.range.clone());
                continue;
            }
            let page_start = page!(item.range.start);
            let page_end = page!(item.range.end.saturating_sub(1));

            for page in Page::range_inclusive(page_start, page_end) {
                item.callback.clone_and_map(
                    &mut new_page_table,
                    page_table,
                    page.start_address(),
                    &item.flags,
                )
            }
        }

        Self {
            arena: self.arena.clone(),
            page_table: new_page_table,
            heap_end: self.heap_end.clone(),
        }
    }

    /// Returns true if the [addr, addr + size) is not occupied.
    pub fn is_free(&self, addr: u64, size: usize) -> bool {
        !self
            .arena
            .iter()
            .any(|item| item.overlap_with(&(addr..addr + size as u64)))
    }

    /// Returns true if `self.arena` has some memory regions overlapping with `other`.
    pub fn check_overlap(&self, other: &Arena) -> bool {
        self.arena
            .iter()
            .any(|item| item.overlap_with(&other.range))
    }

    /// Extends this memory space.
    pub fn add(&mut self, other: Arena) {
        kdebug!("add(): adding {:#x?} to vm...", other);

        let start_addr = page_frame_number(other.range.start);
        let end_addr = page_frame_number(other.range.end + PAGE_SIZE as u64);

        // Performs sanity check: we must ensure that `other` is valid.
        // Also note that the range is exclusive on the right side.
        if start_addr > end_addr {
            panic!(
              "add(): cannot add this arena into the vm because the memory region is invalid. Address: {:#x} >= {:#x}!",
              start_addr,
              end_addr);
        }
        if self.check_overlap(&other) {
            panic!("add(): cannot allocate memory regions that overlap with each other! other is {other:#x?}. self.arenas = {:#x?}", self.arena);
        }

        self.add_ordered(other);
    }

    /// Adds to `self.arena` and sort the vector based on their starting addresses (ascending).
    fn add_ordered(&mut self, other: Arena) {
        other.map(&mut self.page_table).unwrap();

        // Find the correct index and insert.
        let index = match self
            .arena
            .binary_search_by(|item| item.range.clone().cmp(other.range.clone()))
        {
            Ok(index) => index,
            Err(index) => index,
        };

        // Insert into the arena.
        self.arena.insert(index, other);
    }

    /// Returns the page table.
    pub fn page_table(&mut self) -> &mut P {
        &mut self.page_table
    }

    /// Returns the iterator.
    pub fn iter(&self) -> impl Iterator<Item = &Arena> {
        self.arena.iter()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Arena> {
        self.arena.iter_mut()
    }

    /// Validates the page table.
    pub fn validate(&self) {
        unsafe {
            self.page_table.validate();
        }
    }
}

pub fn check_permission(access_type: &AccessType, entry: &dyn EntryBehaviors) -> bool {
    (!access_type.contains(AccessType::INSTRUCTION) || entry.execute())
        && (!access_type.contains(AccessType::WRITE) || entry.writable())
        && (!access_type.contains(AccessType::PRESENT) || entry.present())
        && (!access_type.contains(AccessType::USER) || entry.user())
}
