//! This module implements *highl-level* paging mechanism that is platform-agnostic.
//!
//! The idea is to divide both the virtual and physical memory space into small, fixed-size blocks.
//! The blocks of the virtual memory space are called pages, and the blocks of the physical address
//! space are called frames. Each page can be individually mapped to a frame, which makes it possible
//! to split larger memory regions across non-continuous physical frames.

mod areas;
pub mod callback;
pub(crate) mod writeback;

use alloc::{
    borrow::Cow,
    boxed::Box,
    string::{String, ToString},
    sync::Arc,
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
    memory::page_frame_number,
    process::thread::{Thread, CURRENT_THREAD_PER_CPU},
    sync::mutex::SpinLockNoInterrupt as Mutex,
    sys::Prot,
    utils::ptr::Ptr,
};

use areas::Areas;
use callback::{Backing, DummyArenaCallback};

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
    pub backing: Backing,
    /// The type of this region.
    pub ty: ArenaType,
    /// The name.
    pub name: Cow<'static, str>,
}

impl Arena {
    fn can_join(&self, right: &Self) -> bool {
        self.range.end == right.range.start
            && self.ty == right.ty
            && self.flags == right.flags
            && self.name == right.name
            && self.backing.can_join(&right.backing, self.range.end)
    }

    fn append(&mut self, right: &Self) {
        self.backing.append(&right.backing);
        self.range.end = right.range.end;
    }

    /// Maps itself into `page_table`.
    pub fn map(&self, page_table: &mut dyn PageTableBehaviors) -> KResult<()> {
        if self.backing.callback().sparse() {
            return Ok(());
        }
        for page in Page::<Size4KiB>::range_inclusive(
            page!(self.range.start),
            page!(self.range.end.saturating_sub(1)),
        ) {
            // Invoke callback and let it do something for us.
            self.backing
                .callback()
                .map(page_table, page.start_address(), &self.flags);
        }

        Ok(())
    }

    fn unmap_range(&self, page_table: &mut dyn PageTableBehaviors, range: Range<u64>) {
        if self.ty == ArenaType::Reserved {
            return;
        }
        if let Some(shared) = self.backing.callback().shared_anon() {
            shared.unmap(page_table, range);
            return;
        }
        for addr in range.step_by(PAGE_SIZE) {
            self.backing
                .callback()
                .unmap(page_table, x86_64::VirtAddr::new(addr));
        }
    }
}

/// The memory manager as `struct_mm` in Linux kernel source code.
/// This is only used to manage the memory of *high-level* processes.
pub struct MemoryManager<P>
where
    P: PageTableBehaviors + PageTableMoreBehaviors,
{
    arena: Areas,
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
            arena: Areas::default(),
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
            let file_backed = arena.backing.callback().file_backed();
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
            let (offset, dev, ino) = arena.backing.callback().mapping(start);
            let sharing = if arena.backing.callback().shared_file().is_some()
                || arena.backing.callback().shared_anon().is_some()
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
        let end = self.arena.iter().next().unwrap().range.start;
        if end == 0 {
            return;
        }
        let reserved = Arena {
            range: 0..end,
            flags: ArenaFlags {
                writable: false,
                user_accessible: false,
                non_executable: true,
                mmio: 0x0,
            },
            backing: Backing::Reserved(DummyArenaCallback::new()),
            ty: ArenaType::Reserved,
            name: "".into(),
        };

        self.arena.insert(reserved, |_| {});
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

    /// Validate the entire request before changing any permissions. The
    /// dynamic linker may protect just the RELRO pages of a larger segment.
    pub fn protect(&mut self, range: Range<u64>, flags: ArenaFlags) -> KResult<()> {
        if range.is_empty() {
            return Ok(());
        }
        let mut cursor = range.start;
        let mut changed = false;
        for area in self.arena.overlapping(range.clone()) {
            if area.range.start > cursor || area.ty == ArenaType::Reserved {
                return Err(Errno::ENOMEM);
            }
            if flags.writable
                && area
                    .backing
                    .callback()
                    .shared_file()
                    .is_some_and(|file| file.mode == callback::FileMapMode::SharedReadOnly)
            {
                return Err(Errno::EACCES);
            }
            changed |= area.flags != flags;
            cursor = area.range.end;
        }
        if cursor < range.end {
            return Err(Errno::ENOMEM);
        }
        if !changed {
            return Ok(());
        }

        for area in self.arena.overlapping(range.clone()) {
            if area.flags == flags {
                continue;
            }
            let sparse = area.backing.callback().sparse();
            let start = area.range.start.max(range.start);
            let end = area.range.end.min(range.end);
            for addr in (start..end).step_by(PAGE_SIZE) {
                let entry = match self.page_table.get_entry(x86_64::VirtAddr::new(addr)) {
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
        }
        self.arena.protect(range, flags);
        Ok(())
    }

    pub fn remove_addr(&mut self, addr: u64, len: usize) -> KResult<()> {
        let end = addr.checked_add(len as u64).ok_or(Errno::EINVAL)?;
        self.arena.remove(addr..end, |area, span| {
            area.unmap_range(&mut self.page_table, span)
        });
        Ok(())
    }

    /// Keep the VMAs and their permissions intact. A private anonymous
    /// page will fault back in as zeroes, even after a fork or mprotect.
    pub fn advise(&mut self, range: Range<u64>, advice: i32) -> KResult<()> {
        const MADV_DONTNEED: i32 = 4;
        const MADV_FREE: i32 = 8;
        let discard = match advice {
            MADV_DONTNEED | MADV_FREE => true,
            // Access patterns, huge pages, core dumps and cold-page hints.
            0..=3 | 14..=17 | 20 => false,
            _ => return Err(Errno::EINVAL),
        };
        let mut cursor = range.start;
        let mut hole = false;
        for area in self.arena.overlapping(range.clone()) {
            if area.ty == ArenaType::Reserved {
                continue;
            }
            let start = area.range.start.max(range.start);
            let end = area.range.end.min(range.end);
            hole |= cursor != start;
            cursor = end;
            if !discard {
                continue;
            }
            let callback = area.backing.callback();
            let shared = callback.shared_anon().is_some();
            // MADV_FREE permits immediate reclamation of private anonymous pages.
            if advice == MADV_FREE && (shared || callback.file_backed()) {
                return Err(Errno::EINVAL);
            }
            for addr in (start..end).step_by(PAGE_SIZE) {
                let page = x86_64::VirtAddr::new(addr);
                let table = &mut self.page_table;
                match &area.backing {
                    Backing::Anonymous(_) if shared => {
                        // Only drop this PTE. The shared object still owns
                        // the frame and the mapping's reference to it.
                        if table.get_entry(page).is_ok_and(|e| e.present()) {
                            table.unmap(page);
                        }
                    }
                    Backing::Anonymous(_) => callback.unmap(table, page),
                    Backing::File(file) => file.discard_page(table, page)?,
                    // The initial stack argument pages are eagerly mapped.
                    Backing::System(_) => table.get_page_slice_mut(page)?.fill(0),
                    Backing::Reserved(_) => unreachable!(),
                }
            }
        }
        // Linux still processes the mapped portions on either side of a hole.
        if hole || cursor != range.end {
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }

    /// Validate a contiguous sequence of accessible pages, starting at addr.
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
        for arena in self.arena.overlapping(addr..end) {
            if arena.range.start > cursor
                || !arena.flags.user_accessible
                || (write && !arena.flags.writable)
                || arena.ty == ArenaType::Reserved
            {
                break;
            }
            cursor = arena.range.end;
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
        match self.arena.find(addr) {
            Some(arena) => {
                // Dispatch.
                arena.backing.callback().do_handle_page_fault(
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
        for arena in self.arena.iter() {
            kdebug!("clear(): dropping arena {:#x?}", arena.range);
            arena.unmap_range(&mut self.page_table, arena.range.clone());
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
            if let Some(shared) = item.backing.callback().shared_anon() {
                shared.fork(item.range.clone());
                continue;
            }
            let page_start = page!(item.range.start);
            let page_end = page!(item.range.end.saturating_sub(1));

            for page in Page::range_inclusive(page_start, page_end) {
                item.backing.callback().clone_and_map(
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

    /// Returns true if [addr, addr + size) is not occupied.
    pub fn is_free(&self, addr: u64, size: usize) -> bool {
        addr.checked_add(size as u64)
            .is_some_and(|end| self.arena.is_free(addr..end))
    }

    /// Extend this address space, mapping the new pages before any joins.
    pub fn add(&mut self, area: Arena) {
        if area.range.is_empty() {
            return;
        }
        assert!(area.range.start.is_multiple_of(PAGE_SIZE as u64));
        assert!(area.range.end.is_multiple_of(PAGE_SIZE as u64));
        self.arena
            .insert(area, |a| a.map(&mut self.page_table).unwrap());
    }

    /// Returns the page table.
    pub fn page_table(&mut self) -> &mut P {
        &mut self.page_table
    }

    /// Returns the iterator.
    pub fn iter(&self) -> impl Iterator<Item = &Arena> {
        self.arena.iter()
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
