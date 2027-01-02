//! Host backing storage. Keep allocation and release on the kernel run index.
use crate::{
    irq_alloc::{IrqSafeAllocator, Supply},
    runs::{Runs, PAGE},
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    ptr,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

pub struct Arena {
    pub base: usize,
    layout: Layout,
    storage: Box<[usize]>,
}

impl Arena {
    pub fn new(bytes: usize) -> Self {
        let layout = Layout::from_size_align(bytes, bytes).unwrap();
        // The arena owns this allocation until all borrowers have gone.
        let base = unsafe { System.alloc(layout) }.expose_provenance();
        assert_ne!(base, 0);
        let storage = vec![0; Runs::words(bytes / PAGE)].into_boxed_slice();
        Self {
            base,
            layout,
            storage,
        }
    }

    pub fn runs(&mut self) -> Runs<'_> {
        let pages = self.layout.size() / PAGE;
        self.storage.fill(0);
        let runs = Runs::new(self.base, pages, &mut self.storage);
        runs.insert(0..pages);
        runs
    }

    pub fn heap<const N: usize>(
        &mut self,
        limit: usize,
        cpu: fn() -> Option<usize>,
    ) -> IrqSafeAllocator<Backing<'_>, N> {
        let backing = Backing {
            runs: self.runs(),
            limit,
            blocks: AtomicUsize::new(0),
        };
        IrqSafeAllocator::new(backing, cpu)
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        // The index borrows the arena. All users have finished.
        unsafe { System.dealloc(ptr::with_exposed_provenance_mut(self.base), self.layout) };
    }
}

pub struct Backing<'a> {
    pub runs: Runs<'a>,
    limit: usize,
    blocks: AtomicUsize,
}

impl Backing<'_> {
    pub fn blocks(&self) -> usize {
        self.blocks.load(Relaxed)
    }
}

// The index covers exactly the aligned storage owned by the host arena.
unsafe impl Supply for Backing<'_> {
    fn regions(&self) -> [&crate::runs::Slabs<'_>; 2] {
        static EMPTY: Runs<'static> = Runs::EMPTY;
        [&self.runs.slabs, &EMPTY.slabs]
    }
}

fn order(layout: Layout) -> usize {
    (layout
        .size()
        .max(layout.align())
        .max(PAGE)
        .next_power_of_two()
        / PAGE)
        .ilog2() as usize
}

// One successful claim per returned block. The counter only measures
// outstanding loans and imposes a tighter limit for shortage tests.
unsafe impl GlobalAlloc for Backing<'_> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if self.blocks.fetch_add(1, Relaxed) < self.limit {
            if let Some(frame) = self.runs.take(order(layout)) {
                return ptr::with_exposed_provenance_mut(self.runs.slabs.base + frame * PAGE);
            }
        }
        self.blocks.fetch_sub(1, Relaxed);
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        assert_ne!(self.blocks.fetch_sub(1, Relaxed), 0);
        let page = (ptr.addr() - self.runs.slabs.base) / PAGE;
        assert!(!self.runs.is_free(page));
        self.runs.put(page, order(layout));
    }
}
