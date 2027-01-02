//! Implements the underlying operations by `Arena`.

use core::{fmt::Debug, marker::PhantomData, ops::Range};

use crate::vfs::Inode;
use alloc::{boxed::Box, collections::BTreeMap, sync::Arc};
use x86_64::{PhysAddr, VirtAddr};

use crate::{
    arch::{mm::paging::PageTableBehaviors, PAGE_SIZE},
    error::KResult,
    memory::{page_frame_number, FrameAlloc, KernelFrameAllocator},
    sync::mutex::SpinLockNoInterrupt as Mutex,
};

use super::{shared::SharedFile, ArenaFlags};

/// Store anonymous metadata inline so splits need no callback allocation.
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
                if (a.mode, a.noexec) != (b.mode, b.noexec) || !Arc::ptr_eq(&a.file, &b.file) {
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

    pub(super) fn append(&mut self, left_area: &Range<u64>, right: &Self, right_area: &Range<u64>) {
        match (self, right) {
            (Self::Anonymous(a), Self::Anonymous(b)) => {
                a.untouched =
                    super::areas::join_untouched(&a.untouched, left_area, &b.untouched, right_area);
            }
            // Preserve the left origin for lazy faults and extend the read limit.
            (Self::File(a), Self::File(b)) => a.file_end = b.file_end,
            _ => {}
        }
    }

    /// The caller has already clipped the request to this VMA.
    pub(super) fn untouched_private(&self, range: &Range<u64>) -> bool {
        matches!(self, Self::Anonymous(a) if a.shared.is_none()
            && a.untouched.start <= range.start && range.end <= a.untouched.end)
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

    /// Sparse mappings need no PTE until their first access.
    fn sparse(&self) -> bool {
        false
    }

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
    pub file: Arc<dyn Inode>,
    pub mode: FileMapMode,
    /// The file is on a mount that forbids executing it.
    pub noexec: bool,
    /// The frames of a shared mapping. Without it each page table owns its
    /// frames, as in a private mapping.
    pub shared: Option<Arc<SharedFile>>,
    pub mem_start: u64,
    pub file_start: u64,
    pub file_end: u64,
    pub frame_allocator: KernelFrameAllocator,
}

/// The callback for virtual memory mappings like `mmap` would do.
#[derive(Clone, Debug)]
pub struct UserArenaCallback<A> {
    frame_allocator: A,
    pub(super) shared: Option<Arc<SharedAnon>>,
    // Valid only inside the containing VMA. Empty means unknown.
    pub(super) untouched: Range<u64>,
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
    pub(super) fn frame(&self, addr: u64) -> Option<PhysAddr> {
        self.pages.lock().frames.get(&addr).copied()
    }

    pub(super) fn install(&self, addr: u64, new: impl FnOnce() -> PhysAddr) -> PhysAddr {
        *self.pages.lock().frames.entry(addr).or_insert_with(new)
    }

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
    pub fn new(frame_allocator: A, untouched: Range<u64>) -> Self {
        Self {
            frame_allocator,
            shared: None,
            untouched,
        }
    }
}

impl UserArenaCallback<KernelFrameAllocator> {
    pub fn shared(range: Range<u64>) -> Self {
        Self {
            frame_allocator: KernelFrameAllocator,
            untouched: 0..0,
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
    pub(super) fn discard_page(&self, table: &mut dyn PageTableBehaviors, addr: VirtAddr) {
        if table.get_entry(addr).is_ok_and(|entry| {
            entry.present() && (self.mode == FileMapMode::Private || !entry.dirty())
        }) {
            self.unmap(table, addr);
        }
    }

    #[cfg(feature = "apfs")]
    pub(super) fn cached_page(
        &self,
        addr: VirtAddr,
    ) -> Option<Arc<crate::drivers::block::CachedPage>> {
        let offset = self.offset(addr.as_u64());
        // ELF segments may end within a disk page. The remaining bytes
        // must be zero even when more data follows in the ELF file.
        if self.file_end.saturating_sub(offset) < PAGE_SIZE as u64 {
            return None;
        }
        // The cache holds blocks of the disk and not of the file.
        if super::shared::modified(&*self.file) {
            return None;
        }
        crate::fs::mount::underlying(&*self.file)
            .downcast_ref::<crate::fs::apfs::AppleFileSystemInode>()?
            .cached_page(offset as usize)
    }

    pub fn offset(&self, addr: u64) -> u64 {
        page_frame_number(self.file_start)
            + (page_frame_number(addr) - page_frame_number(self.mem_start))
    }

    /// The caller zeroed the frame, including any partial ELF tail.
    pub(super) fn fill_data(&self, addr: VirtAddr, dst: &mut [u8]) -> KResult<usize> {
        let file_offset = self.offset(addr.as_u64());
        let len = self
            .file_end
            .saturating_sub(file_offset)
            .min(PAGE_SIZE as u64) as usize;
        super::shared::read(&*self.file, file_offset as usize, &mut dst[..len], |dst| {
            self.file.read_at(file_offset as usize, dst)
        })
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
        // The child finds the same frame on its first access.
        if self.shared.is_some() || !src.get_entry(addr).is_ok_and(|e| e.present()) {
            return;
        }
        #[cfg(feature = "apfs")]
        if let Some(page) = src.cached(addr) {
            dst.map_cached(addr, page, flags);
            return;
        }
        // Even read-only pages may contain private loader relocations.
        let frame = self.frame_allocator.alloc().expect("fork file page");
        dst.map_file(addr, frame, flags);
        dst.get_page_slice_mut(addr)
            .unwrap()
            .copy_from_slice(src.get_page_slice_mut(addr).unwrap());
    }

    fn sparse(&self) -> bool {
        true
    }

    fn map(&self, _: &mut dyn PageTableBehaviors, _: VirtAddr, _: &ArenaFlags) {
        // The VMA holds the offset and permissions until first access.
    }

    fn unmap(&self, table: &mut dyn PageTableBehaviors, addr: VirtAddr) {
        let Ok(entry) = table.get_entry(addr) else {
            return;
        };
        if !entry.present() {
            return;
        }
        let Some(frame) = table.unmap_file(addr) else {
            return;
        };
        match &self.shared {
            Some(file) => file.release(self.offset(addr.as_u64()) as usize / PAGE_SIZE),
            None => self.frame_allocator.dealloc(frame.as_u64()).unwrap(),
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
}
