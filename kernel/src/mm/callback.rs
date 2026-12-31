//! Implements the underlying operations by `Arena`.

use core::{fmt::Debug, marker::PhantomData, ops::Range};

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc};
use rcore_fs::vfs::INode;
use x86_64::{PhysAddr, VirtAddr};

use crate::{
    arch::{mm::paging::PageTableBehaviors, PAGE_SIZE},
    error::{fserror_to_kerror, KResult},
    memory::{page_frame_number, FrameAlloc, KernelFrameAllocator},
    sync::mutex::SpinLockNoInterrupt as Mutex,
};

use super::{check_permission, AccessType, ArenaFlags};

/// Most anonymous mappings only need the optional shared page owner.
/// Store it inline so splitting a private mapping needs no callback allocation.
/// Keep the larger file metadata out of the VMA tree nodes.
#[derive(Clone, Debug)]
pub enum Backing {
    Anonymous(UserArenaCallback<KernelFrameAllocator>),
    File(Box<FileArenaCallback>),
    System(SystemArenaCallback<KernelFrameAllocator>),
    Reserved(DummyArenaCallback<KernelFrameAllocator>),
}

impl Backing {
    pub(super) fn can_join(&self, right: &Self, at: u64) -> bool {
        match (self, right) {
            (Self::Anonymous(a), Self::Anonymous(b)) => match (&a.shared, &b.shared) {
                (None, None) => true,
                // Independent mappings each own their own frames and fork counts.
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            },
            (Self::File(a), Self::File(b)) => {
                if a.mode != b.mode || !Arc::ptr_eq(&a.file, &b.file) {
                    return false;
                }
                let offset = a.offset(at);
                // A zero-filled ELF tail cannot be followed by more file
                // bytes in the same VMA. Fragments of one tail may rejoin.
                offset == b.offset(at)
                    && (a.file_end == b.file_end || offset <= a.file_end.min(b.file_end))
            }
            (Self::System(_), Self::System(_)) => true,
            _ => false,
        }
    }

    pub(super) fn append(&mut self, right: &Self) {
        if let (Self::File(a), Self::File(b)) = (self, right) {
            // Preserve the left origin for lazy faults and extend the read limit.
            a.file_end = b.file_end;
        }
    }

    pub(super) fn callback(&self) -> &dyn ArenaCallback {
        match self {
            Self::Anonymous(a) => a,
            Self::File(f) => f.as_ref(),
            Self::System(s) => s,
            Self::Reserved(r) => r,
        }
    }
}

pub trait ArenaCallback: Debug + Send + Sync + 'static {
    fn clone_and_map(
        &self,
        dst: &mut dyn PageTableBehaviors,
        src: &mut dyn PageTableBehaviors,
        addr: VirtAddr,
        flags: &ArenaFlags,
    );

    fn map(&self, page_table: &mut dyn PageTableBehaviors, addr: VirtAddr, flags: &ArenaFlags);

    fn unmap(&self, page_table: &mut dyn PageTableBehaviors, addr: VirtAddr);

    /// Sparse anonymous ranges need no PTE until their first access.
    fn sparse(&self) -> bool {
        false
    }

    fn do_handle_page_fault(
        &self,
        page_table: &mut dyn PageTableBehaviors,
        addr: u64,
        access_type: AccessType,
        _flags: &ArenaFlags,
    ) -> bool;

    fn file_backed(&self) -> bool {
        false
    }

    /// File offset, device and inode for /proc/<pid>/maps.
    fn mapping(&self, _start: u64) -> (u64, usize, usize) {
        (0, 0, 0)
    }

    fn shared_file(&self) -> Option<&FileArenaCallback> {
        None
    }

    fn shared_anon(&self) -> Option<&SharedAnon> {
        None
    }
}

/// Retain the original open permissions across close, fork and mprotect.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FileMapMode {
    Private,
    SharedReadOnly,
    SharedWritable,
}

#[derive(Clone)]
pub struct FileArenaCallback {
    pub file: Arc<dyn INode>,
    pub mode: FileMapMode,
    pub mem_start: u64,
    pub file_start: u64,
    pub file_end: u64,
    pub frame_allocator: KernelFrameAllocator,
}

/// The callback for virtual memory mappings like `mmap` would do.
#[derive(Clone, Debug)]
pub struct UserArenaCallback<A> {
    frame_allocator: A,
    shared: Option<Arc<SharedAnon>>,
}

/// One object per MAP_SHARED | MAP_ANONYMOUS mapping. Fork preserves the
/// virtual addresses, including when mprotect splits one mapping into pieces.
pub struct SharedAnon {
    pages: Mutex<SharedPages>,
}

impl Debug for SharedAnon {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedAnon")
    }
}

struct SharedPages {
    frames: BTreeMap<u64, PhysAddr>,
    // Each count applies until the next boundary. Count mappings even when
    // they have no PTE yet: the first process to fault may also exit first.
    owners: BTreeMap<u64, usize>,
}

impl SharedPages {
    // Split at both endpoints, adjust the covered runs, then merge equal
    // neighbors. Unfaulted space costs no per-page storage, even after fork.
    fn adjust(&mut self, range: Range<u64>, delta: isize) {
        for edge in [range.start, range.end] {
            let count = *self.owners.range(..=edge).next_back().unwrap().1;
            self.owners.insert(edge, count);
        }
        for (_, count) in self.owners.range_mut(range.clone()) {
            *count = count.checked_add_signed(delta).unwrap();
        }
        for edge in [range.start, range.end] {
            if self
                .owners
                .range(..edge)
                .next_back()
                .is_some_and(|(_, n)| *n == self.owners[&edge])
            {
                self.owners.remove(&edge);
            }
        }
    }
}

impl SharedAnon {
    pub(super) fn fork(&self, range: Range<u64>) {
        self.pages.lock().adjust(range, 1);
    }

    pub(super) fn unmap(&self, table: &mut dyn PageTableBehaviors, range: Range<u64>) {
        let mut pages = self.pages.lock();
        pages.adjust(range.clone(), -1);
        let SharedPages { frames, owners } = &mut *pages;
        for (_, frame) in frames.extract_if(range, |&addr, _| {
            let page = VirtAddr::new(addr);
            if table.get_entry(page).is_ok_and(|e| e.present()) {
                table.unmap(page);
            }
            *owners.range(..=addr).next_back().unwrap().1 == 0
        }) {
            KernelFrameAllocator.dealloc(frame.as_u64()).unwrap();
        }
    }
}

/// The callback for normal memory allocators.
#[derive(Clone, Debug)]
pub struct SystemArenaCallback<A>
where
    A: FrameAlloc,
{
    frame_allocator: A,
}

/// A dummy callback that does nothing.
#[derive(Clone, Debug)]
pub struct DummyArenaCallback<A>
where
    A: FrameAlloc,
{
    _marker: PhantomData<A>,
}

impl<A> SystemArenaCallback<A>
where
    A: FrameAlloc,
{
    pub fn new(frame_allocator: A) -> Self {
        Self { frame_allocator }
    }
}

impl<A> DummyArenaCallback<A>
where
    A: FrameAlloc,
{
    pub fn new() -> Self {
        Self {
            _marker: PhantomData,
        }
    }
}

impl<A> UserArenaCallback<A>
where
    A: FrameAlloc,
{
    pub fn new(frame_allocator: A) -> Self {
        Self {
            frame_allocator,
            shared: None,
        }
    }
}

impl UserArenaCallback<KernelFrameAllocator> {
    pub fn shared(range: Range<u64>) -> Self {
        Self {
            frame_allocator: KernelFrameAllocator,
            shared: Some(Arc::new(SharedAnon {
                pages: Mutex::new(SharedPages {
                    frames: BTreeMap::new(),
                    owners: BTreeMap::from([(range.start, 1), (range.end, 0)]),
                }),
            })),
        }
    }
}

impl FileArenaCallback {
    /// Refill from the original file on the next fault. Dirty shared
    /// pages remain resident until writeback has preserved their contents.
    pub(super) fn discard_page(
        &self,
        table: &mut dyn PageTableBehaviors,
        addr: VirtAddr,
    ) -> KResult<()> {
        let entry = table.get_entry(addr)?;
        if !entry.present() || (self.mode != FileMapMode::Private && entry.dirty()) {
            return Ok(());
        }
        let frame = entry.target();
        entry.set_present(false);
        entry.set_target(phys!(0));
        entry.clear_dirty();
        entry.update();
        self.frame_allocator.dealloc(frame.as_u64())
    }

    pub fn offset(&self, addr: u64) -> u64 {
        page_frame_number(self.file_start)
            + (page_frame_number(addr) - page_frame_number(self.mem_start))
    }

    /// After a new entry is created, we need to copy the file to that entry.
    pub fn fill_data(
        &self,
        page_table: &mut dyn PageTableBehaviors,
        addr: VirtAddr,
    ) -> KResult<usize> {
        // Destination virtual memory region.
        let dst = page_table.get_page_slice_mut(addr)?;
        let file_offset = self.offset(addr.as_u64());
        let len = self
            .file_end
            .saturating_sub(file_offset)
            .min(PAGE_SIZE as u64) as usize;
        let read_size = self
            .file
            .read_at(file_offset as usize, &mut dst[..len])
            .map_err(fserror_to_kerror)?;
        if read_size != PAGE_SIZE {
            dst[read_size..].fill(0);
        }

        Ok(read_size)
    }
}

impl ArenaCallback for FileArenaCallback {
    fn file_backed(&self) -> bool {
        true
    }

    fn shared_file(&self) -> Option<&FileArenaCallback> {
        (self.mode != FileMapMode::Private).then_some(self)
    }

    fn mapping(&self, start: u64) -> (u64, usize, usize) {
        let (dev, ino) = self
            .file
            .metadata()
            .map(|m| (m.dev, m.inode))
            .unwrap_or_default();
        (self.offset(start), dev, ino)
    }

    fn clone_and_map(
        &self,
        dst: &mut dyn PageTableBehaviors,
        src: &mut dyn PageTableBehaviors,
        addr: VirtAddr,
        flags: &ArenaFlags,
    ) {
        let src_entry = src
            .get_entry(addr)
            .unwrap_or_else(|err| panic!("failed to access page at {addr:#x}: {err:?}"));
        // Check if the source entry is ok.
        // A private image can contain relocations even on read-only pages:
        // the loader writes them before applying RELRO with mprotect.
        if src_entry.present() {
            let src_buf = src
                .get_page_slice_mut(addr)
                .unwrap_or_else(|err| panic!("failed to access page at {addr:#x}: {err:?}"));
            let frame = self
                .frame_allocator
                .alloc()
                .expect("failed to allocate new frame");
            // Maps `addr` to `frame`
            let dst_entry = dst.map(addr, frame);
            // Apply the memory attribute from the source manager.
            dst_entry.set_writable(flags.writable);
            dst_entry.set_execute(!flags.non_executable);
            dst_entry.set_user(flags.user_accessible);
            dst_entry.update();

            // Then copy the data into frame.
            dst.get_page_slice_mut(addr)
                .unwrap_or_else(|err| panic!("failed to access page at {addr:#x}: {err:?}"))
                .copy_from_slice(src_buf);
            // FIXME: Notify other cores (?): slow and some bug
            // tlb_broadcast(None, Some(addr));
        } else {
            // Untouched pages can still be faulted in from the file.
            self.map(dst, addr, flags);
        }
    }

    fn map(&self, page_table: &mut dyn PageTableBehaviors, addr: VirtAddr, flags: &ArenaFlags) {
        let entry = page_table.map(addr, phys!(0));
        // Delayed mapping.
        entry.set_present(false);
        entry.set_execute(!flags.non_executable);
        entry.set_writable(flags.writable);
        entry.set_user(flags.user_accessible);
        entry.set_mmio(flags.mmio);
        entry.update();
    }

    fn unmap(&self, page_table: &mut dyn PageTableBehaviors, addr: VirtAddr) {
        match page_table.get_entry(addr) {
            Ok(entry) => {
                if entry.present() {
                    self.frame_allocator
                        .dealloc(entry.target().as_u64())
                        .unwrap();
                }
                entry.set_present(true);
                page_table.unmap(addr);
            }
            Err(errno) => {
                kerror!(
                    "FileArenaCallback::unmap(): unable to find page table entry @ {:#x}",
                    addr.as_u64()
                );
                return;
            }
        };
    }

    fn do_handle_page_fault(
        &self,
        page_table: &mut dyn PageTableBehaviors,
        addr: u64,
        access_type: AccessType,
        _flags: &ArenaFlags,
    ) -> bool {
        let entry = match page_table.get_entry(VirtAddr::new(addr)) {
            Ok(e) => e,
            Err(errno) => return false,
        };

        if entry.present() {
            match check_permission(&access_type, entry) {
                true => return true,
                false => {
                    kerror!(
                        "entry exists but access type violation was found. Access type: {:#x?}; entry: {:#x?}; fault address is {:#x}",
                        access_type,
                        entry,
                        addr,
                    );
                    return false;
                }
            }
        }

        // Allocate a new physical frame for this page table entry.
        let frame = match self.frame_allocator.alloc() {
            Ok(f) => f,
            Err(errno) => {
                kerror!(
                    "failed to allocate frame for page table entry. Error: {:?}",
                    errno
                );
                return false;
            }
        };

        // Map to this entry.
        entry.set_target(frame);
        entry.set_present(true);
        entry.update();

        match self.fill_data(page_table, VirtAddr::new(addr)) {
            Ok(_) => true,
            Err(errno) => {
                kerror!("failed to fill data.");
                false
            }
        }
    }
}

impl Debug for FileArenaCallback {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Memory start: {:#x}; File start: {:#x}; File end: {:#x}",
            self.mem_start, self.file_start, self.file_end
        )
    }
}

impl<A> ArenaCallback for SystemArenaCallback<A>
where
    A: FrameAlloc,
{
    fn clone_and_map(
        &self,
        dst: &mut dyn PageTableBehaviors,
        src: &mut dyn PageTableBehaviors,
        addr: VirtAddr,
        flags: &ArenaFlags,
    ) {
        let entry = src
            .get_entry(addr)
            .expect("clone_and_map(): failed to get entry");
        if entry.present() {
            // eager map and copy data
            let data = src.get_page_slice_mut(addr).unwrap();
            let target = self
                .frame_allocator
                .alloc()
                .expect("clone_and_map(): failed to alloc frame");
            let entry = dst.map(addr, target);

            entry.set_execute(!flags.non_executable);
            entry.set_writable(flags.writable);
            entry.set_user(flags.user_accessible);
            entry.set_mmio(flags.mmio);
            entry.update();

            dst.get_page_slice_mut(addr).unwrap().copy_from_slice(data);
        } else {
            // delay map
            self.map(dst, addr, flags);
        }
    }

    fn do_handle_page_fault(
        &self,
        page_table: &mut dyn PageTableBehaviors,
        addr: u64,
        access_type: AccessType,
        _flags: &ArenaFlags,
    ) -> bool {
        let entry = match page_table.get_entry(VirtAddr::new(addr)) {
            Ok(e) => e,
            Err(errno) => return false,
        };

        if entry.present() {
            match check_permission(&access_type, entry) {
                true => return true,
                false => {
                    kerror!(
                        "entry exists but access type violation was found. Access type: {:#x?}, fault address is {:#x}",
                        access_type,
                        addr,
                    );
                    return false;
                }
            }
        }

        // Allocate a new physical frame for this page table entry.
        let frame = match self.frame_allocator.alloc() {
            Ok(f) => f,
            Err(errno) => {
                kerror!(
                    "failed to allocate frame for page table entry. Error: {:?}",
                    errno
                );
                return false;
            }
        };

        // Map to this entry.
        entry.set_target(frame);
        entry.set_present(true);
        entry.update();

        let data = page_table.get_page_slice_mut(VirtAddr::new(addr)).unwrap();
        for d in data {
            *d = 0;
        }

        true
    }

    fn map(&self, page_table: &mut dyn PageTableBehaviors, addr: VirtAddr, flags: &ArenaFlags) {
        let frame = self
            .frame_allocator
            .alloc()
            .expect("map(): no physical memory available!");
        let entry = page_table.map(addr, frame);
        entry.set_present(true);
        entry.set_execute(!flags.non_executable);
        entry.set_writable(flags.writable);
        entry.set_user(flags.user_accessible);
        entry.set_mmio(flags.mmio);
        entry.update();
        page_table.get_page_slice_mut(addr).unwrap().fill(0);
    }

    fn unmap(&self, page_table: &mut dyn PageTableBehaviors, addr: VirtAddr) {
        let entry = page_table
            .get_entry(addr)
            .expect("unmap(): failed to get entry; maybe unmapped?");
        self.frame_allocator
            .dealloc(entry.target().as_u64())
            .unwrap();
        page_table.unmap(addr);
    }
}

impl<A> ArenaCallback for DummyArenaCallback<A>
where
    A: FrameAlloc,
{
    fn clone_and_map(
        &self,
        dst: &mut dyn PageTableBehaviors,
        src: &mut dyn PageTableBehaviors,
        addr: VirtAddr,
        flags: &ArenaFlags,
    ) {
        // This function should not panic.
    }

    fn do_handle_page_fault(
        &self,
        page_table: &mut dyn PageTableBehaviors,
        addr: u64,
        access_type: AccessType,
        _flags: &ArenaFlags,
    ) -> bool {
        kerror!("trying to use dummy callback @ {addr:#x}");
        false
    }

    fn map(&self, page_table: &mut dyn PageTableBehaviors, addr: VirtAddr, flags: &ArenaFlags) {
        panic!("trying to use dummy callback @ {addr:#x}");
    }

    fn unmap(&self, page_table: &mut dyn PageTableBehaviors, addr: VirtAddr) {
        // Ignored.
    }
}

impl<A> ArenaCallback for UserArenaCallback<A>
where
    A: FrameAlloc,
{
    fn shared_anon(&self) -> Option<&SharedAnon> {
        self.shared.as_deref()
    }

    fn sparse(&self) -> bool {
        true
    }

    fn clone_and_map(
        &self,
        dst: &mut dyn PageTableBehaviors,
        src: &mut dyn PageTableBehaviors,
        addr: VirtAddr,
        flags: &ArenaFlags,
    ) {
        if !src.get_entry(addr).is_ok_and(|e| e.present()) {
            return;
        }
        let frame = self
            .frame_allocator
            .alloc()
            .expect("failed to allocate new frame");
        let entry = dst.map(addr, frame);
        entry.set_writable(flags.writable);
        entry.set_execute(!flags.non_executable);
        entry.set_user(flags.user_accessible);
        entry.update();
        dst.get_page_slice_mut(addr)
            .unwrap()
            .copy_from_slice(src.get_page_slice_mut(addr).unwrap());
    }

    fn map(&self, _page_table: &mut dyn PageTableBehaviors, _addr: VirtAddr, _flags: &ArenaFlags) {
        // The arena itself describes untouched zero pages.
    }

    fn unmap(&self, page_table: &mut dyn PageTableBehaviors, addr: VirtAddr) {
        if let Ok(entry) = page_table.get_entry(addr) {
            if entry.present() {
                let frame = entry.target();
                page_table.unmap(addr);
                self.frame_allocator.dealloc(frame.as_u64()).unwrap();
            }
        }
    }

    fn do_handle_page_fault(
        &self,
        page_table: &mut dyn PageTableBehaviors,
        addr: u64,
        access_type: AccessType,
        flags: &ArenaFlags,
    ) -> bool {
        let page = VirtAddr::new(page_frame_number(addr));
        if let Ok(entry) = page_table.get_entry(page) {
            if entry.present() {
                return check_permission(&access_type, entry);
            }
        }
        if (access_type.contains(AccessType::USER) && !flags.user_accessible)
            || (access_type.contains(AccessType::WRITE) && !flags.writable)
            || (access_type.contains(AccessType::INSTRUCTION) && flags.non_executable)
        {
            return false;
        }
        // Serialize first faults in different address spaces through zeroing.
        // Every later fault maps the same initialized frame with local flags.
        let mut shared = self.shared.as_ref().map(|s| s.pages.lock());
        let existing = shared
            .as_ref()
            .and_then(|s| s.frames.get(&page.as_u64()).copied());
        let frame = if let Some(frame) = existing {
            frame
        } else if let Ok(frame) = self.frame_allocator.alloc() {
            frame
        } else {
            return false;
        };
        let entry = page_table.map(page, frame);
        entry.set_writable(flags.writable);
        entry.set_execute(!flags.non_executable);
        entry.set_user(flags.user_accessible);
        entry.update();
        if existing.is_none() {
            page_table.get_page_slice_mut(page).unwrap().fill(0);
            if let Some(s) = shared.as_mut() {
                s.frames.insert(page.as_u64(), frame);
            }
        }
        true
    }
}
