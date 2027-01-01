//! Demand paging. A user fault keeps its CPU in the execution group's
//! active set until the PTE is published. A kernel fault already owns
//! the kernel turn. In both cases a destructive VMA change must wait.
use super::{
    callback::{Backing, FileArenaCallback, SharedAnon},
    check_permission,
    shared::Pinned,
    AccessType, ArenaFlags, PageTableBehaviors,
};
use crate::{
    arch::PAGE_SIZE,
    memory::{allocate_frame, deallocate_frame, page_frame_number, phys_to_virt},
    process::thread::AddressSpace,
};
use alloc::sync::Arc;
use x86_64::{PhysAddr, VirtAddr};

/// A frame without a live translation. Fork snapshots hold it by Arc.
/// A failed read or a racing fault releases the unpublished frame.
pub(super) struct Frame(pub(super) PhysAddr);

impl Frame {
    pub(super) fn zeroed() -> Option<Self> {
        let frame = Self(allocate_frame().ok()?);
        // No PTE refers to this frame until ownership is transferred.
        unsafe { (phys_to_virt(frame.0.as_u64()) as *mut u8).write_bytes(0, PAGE_SIZE) };
        Some(frame)
    }

    fn publish(self) -> PhysAddr {
        let addr = self.0;
        core::mem::forget(self);
        addr
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        deallocate_frame(self.0.as_u64()).unwrap();
    }
}

enum Source {
    Anonymous(Option<Arc<SharedAnon>>),
    Inherited(Arc<Frame>),
    File(FileArenaCallback),
}

enum Prepared<'a> {
    Private(Frame),
    Pinned(Pinned<'a>),
    Shared(PhysAddr),
    #[cfg(feature = "apfs")]
    Cached(Arc<crate::drivers::block::CachedPage>),
}

impl Source {
    fn prepare(&self, page: VirtAddr, flags: &ArenaFlags) -> Option<Prepared<'_>> {
        match self {
            Self::Inherited(src) => {
                let dst = Frame(allocate_frame().ok()?);
                // No process maps the immutable snapshot. This fault owns
                // the destination until it publishes the initialized page.
                unsafe {
                    (phys_to_virt(dst.0.as_u64()) as *mut u8).copy_from_nonoverlapping(
                        phys_to_virt(src.0.as_u64()) as *const u8,
                        PAGE_SIZE,
                    );
                }
                Some(Prepared::Private(dst))
            }
            Self::Anonymous(None) => Some(Prepared::Private(Frame::zeroed()?)),
            Self::Anonymous(Some(shared)) => {
                // The current mapping remains an owner even if another
                // process concurrently drops its side of a fork.
                let addr = page.as_u64();
                if let Some(frame) = shared.frame(addr) {
                    return Some(Prepared::Shared(frame));
                }
                let frame = Frame::zeroed()?;
                Some(Prepared::Shared(shared.install(addr, || frame.publish())))
            }
            Self::File(file) => {
                if let Some(shared) = &file.shared {
                    let index = file.offset(page.as_u64()) as usize / PAGE_SIZE;
                    return shared.page(index).map(Prepared::Pinned);
                }
                #[cfg(feature = "apfs")]
                if !flags.writable {
                    if let Some(bytes) = file.cached_page(page) {
                        return Some(Prepared::Cached(bytes));
                    }
                }
                let frame = Frame::zeroed()?;
                // Exclusive, initialized memory, still invisible to users.
                let dst = unsafe {
                    core::slice::from_raw_parts_mut(
                        phys_to_virt(frame.0.as_u64()) as *mut u8,
                        PAGE_SIZE,
                    )
                };
                file.fill_data(page, dst).ok()?;
                Some(Prepared::Private(frame))
            }
        }
    }
}

/// Valid only while continuously in the active set (or holding the
/// kernel turn). No removal or permission change can overlap a cached range.
pub(crate) struct FaultRun<'a> {
    space: &'a AddressSpace,
    private: core::ops::Range<u64>,
    flags: ArenaFlags,
}

impl<'a> FaultRun<'a> {
    pub(crate) fn new(space: &'a AddressSpace) -> Self {
        Self {
            space,
            private: 0..0,
            flags: ArenaFlags::default(),
        }
    }

    pub(crate) fn resolve(&mut self, addr: u64, access: AccessType) -> Option<usize> {
        // We only fill missing pages. Never retry a protection violation.
        if access.intersects(AccessType::PRESENT | AccessType::RESERVED_WRITE) {
            return None;
        }
        let page = VirtAddr::new(page_frame_number(addr));
        let (source, flags) = if self.private.contains(&addr) {
            // Sequential anonymous faults need only the publication lock.
            if !permits(&self.flags, &access) {
                return None;
            }
            (Source::Anonymous(None), self.flags.clone())
        } else {
            let mut guard = self.space.lock();
            let vm = &mut *guard;
            let area = vm.arena.find_mut(addr)?;
            let flags = area.flags.clone();
            if !permits(&flags, &access) {
                return None;
            }
            let source = match &mut area.backing {
                Backing::Anonymous(a) if a.shared.is_none() => {
                    // This run may cache the whole area. Forget the hint
                    // before dropping the VM lock, even if allocation fails.
                    a.untouched = 0..0;
                    if vm.inherited.is_empty() {
                        // Only fork can add snapshots, and it must first end
                        // this run. Never cache across an inherited page.
                        self.private = area.range.clone();
                        self.flags = flags.clone();
                        Source::Anonymous(None)
                    } else if let Some(frame) = vm.inherited.get(&page.as_u64()) {
                        // No weak references exist. While the VM lock pins
                        // the sole owner, no other CPU can acquire a handle.
                        if Arc::strong_count(frame) == 1 {
                            let owner = vm.inherited.remove(&page.as_u64()).unwrap();
                            let frame = Arc::into_inner(owner).expect("exclusive fork snapshot");
                            vm.page_table().map_anon(page, frame.publish(), &flags);
                            return Some(vm.page_table().resident + vm.inherited.len());
                        }
                        Source::Inherited(frame.clone())
                    } else {
                        Source::Anonymous(None)
                    }
                }
                Backing::Anonymous(a) => Source::Anonymous(a.shared.clone()),
                Backing::File(f) => Source::File((**f).clone()),
                Backing::System(_) | Backing::Reserved(_) => return None,
            };
            (source, flags)
        };
        // Never hold the address-space lock during allocation, zeroing or I/O.
        let prepared = source.prepare(page, &flags);
        let mut vm = self.space.lock();
        let pending = vm.inherited.len();
        let table = vm.page_table();
        if let Ok(entry) = table.get_entry(page) {
            if entry.present() {
                return check_permission(&access, entry).then_some(table.resident + pending);
            }
        }
        let prepared = prepared?;
        if matches!(source, Source::Inherited(_)) {
            vm.inherited.remove(&page.as_u64());
        }
        let table = vm.page_table();
        match prepared {
            Prepared::Private(frame) if matches!(source, Source::File(_)) => {
                table.map_file(page, frame.publish(), &flags)
            }
            Prepared::Private(frame) => table.map_anon(page, frame.publish(), &flags),
            Prepared::Shared(frame) => table.map_anon(page, frame, &flags),
            Prepared::Pinned(pin) => table.map_file(page, pin.publish(), &flags),
            #[cfg(feature = "apfs")]
            Prepared::Cached(bytes) => table.map_cached(page, bytes, &flags),
        }
        Some(table.resident + vm.inherited.len())
    }
}

fn permits(flags: &ArenaFlags, access: &AccessType) -> bool {
    flags.user_accessible
        && (!access.contains(AccessType::WRITE) || flags.writable)
        && (!access.contains(AccessType::INSTRUCTION) || !flags.non_executable)
}
