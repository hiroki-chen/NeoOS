use super::mutex::FlagsGuard;
use core::{
    alloc::{GlobalAlloc, Layout},
    ptr::{self, NonNull},
};
use spin::Mutex;

// The backing heap searches a whole free list when coalescing buddies.
// Freeing thousands of scattered APFS records individually made sync
// quadratic. Group small allocations by size in aligned 8 KiB slabs.
const SMALL_ORDER: usize = 10;
const MAX_ORDER: usize = 13;
const SLAB_SIZE: usize = 1 << MAX_ORDER;
const SLAB_LAYOUT: Layout = match Layout::from_size_align(SLAB_SIZE, SLAB_SIZE) {
    Ok(layout) => layout,
    Err(_) => panic!("invalid slab layout"),
};

// The header lives at the low end of a slab. Allocate from the high end
// downwards, reusing returned slots before touching any fresh ones.
struct Slab {
    prev: *mut Slab,
    next: *mut Slab,
    free: *mut u8,
    live: usize,
}

// Only partially occupied slabs are on this doubly linked list. Every
// header and every free slot belongs to exactly one size-class lock.
struct Partial {
    head: *mut Slab,
}

// The allocator owns the backing blocks, and all list access is serialized.
unsafe impl Send for Partial {}

impl Partial {
    const fn new() -> Self {
        Self {
            head: ptr::null_mut(),
        }
    }

    unsafe fn insert(&mut self, slab: *mut Slab) {
        (*slab).prev = ptr::null_mut();
        (*slab).next = self.head;
        if !self.head.is_null() {
            (*self.head).prev = slab;
        }
        self.head = slab;
    }

    unsafe fn remove(&mut self, slab: *mut Slab) {
        let Slab { prev, next, .. } = *slab;
        if prev.is_null() {
            self.head = next;
        } else {
            (*prev).next = next;
        }
        if !next.is_null() {
            (*next).prev = prev;
        }
    }

    // The caller supplies an initialized, non-full head. All slots have
    // room and alignment for a pointer, including the smallest class.
    unsafe fn take(&mut self, size: usize) -> *mut u8 {
        let slab = self.head;
        let slot = (*slab).free;
        (*slab).live += 1;
        let result = if slot.is_null() {
            slab.cast::<u8>().add(SLAB_SIZE - (*slab).live * size)
        } else {
            (*slab).free = slot.cast::<*mut u8>().read();
            slot
        };
        if (*slab).live == (SLAB_SIZE - size_of::<Slab>()) / size {
            self.remove(slab);
        }
        result
    }

    // Return an empty backing block only after unlinking it. The caller
    // must drop the class lock before returning the block to the heap.
    unsafe fn release(&mut self, slot: *mut u8, size: usize) -> Option<NonNull<u8>> {
        let slab = slot.map_addr(|addr| addr & !(SLAB_SIZE - 1)).cast::<Slab>();
        if (*slab).live == (SLAB_SIZE - size_of::<Slab>()) / size {
            self.insert(slab);
        }
        (*slab).live -= 1;
        if (*slab).live == 0 {
            self.remove(slab);
            return NonNull::new(slab.cast());
        }
        slot.cast::<*mut u8>().write((*slab).free);
        (*slab).free = slot;
        None
    }
}

// Bound the cache of empty slabs and standalone blocks. Under memory
// pressure reclaim() can drain these without touching any active slab.
// Closing a file can release thousands of scattered 4 KiB buffers at
// once. Let the next burst reuse them instead of searching the buddy
// lists for every page. This retains at most 16 MiB, allocated on demand.
const PAGE_ORDER: usize = 12;
const PAGE_DEPTH: usize = 4096;
struct Bin<const DEPTH: usize = 64> {
    slots: [usize; DEPTH],
    count: usize,
}

impl<const DEPTH: usize> Bin<DEPTH> {
    const fn new() -> Self {
        Self {
            slots: [0; DEPTH],
            count: 0,
        }
    }

    fn pop(&mut self) -> Option<NonNull<u8>> {
        self.count = self.count.checked_sub(1)?;
        NonNull::new(ptr::with_exposed_provenance_mut(self.slots[self.count]))
    }

    fn push(&mut self, ptr: *mut u8) -> bool {
        if self.count == DEPTH {
            return false;
        }
        self.slots[self.count] = ptr.expose_provenance();
        self.count += 1;
        true
    }

    fn drain(&mut self, order: usize, free: &mut impl FnMut(NonNull<u8>, Layout)) {
        let size = 1 << order;
        let layout = Layout::from_size_align(size, size).unwrap();
        // Return adjacent buddies together. The heap lock is already held,
        // so the sort must be in place and must not allocate.
        self.slots[..self.count].sort_unstable();
        while let Some(ptr) = self.pop() {
            free(ptr, layout);
        }
    }
}

/// Mask local interrupts before taking either allocator lock so that an
/// interrupt cannot wait for an allocation it interrupted.
pub struct IrqSafeAllocator<A> {
    pub(crate) heap: A,
    partial: [Mutex<Partial>; SMALL_ORDER + 1],
    bins: [Mutex<Bin>; MAX_ORDER + 1],
    pages: Mutex<Bin<PAGE_DEPTH>>,
}

impl<A> IrqSafeAllocator<A> {
    pub const fn new(heap: A) -> Self {
        Self {
            heap,
            partial: [const { Mutex::new(Partial::new()) }; SMALL_ORDER + 1],
            bins: [const { Mutex::new(Bin::new()) }; MAX_ORDER + 1],
            pages: Mutex::new(Bin::new()),
        }
    }

    /// The rescue path owns the buddy lock. Normal operations always drop
    /// the bin lock first, so draining cannot invert the order.
    pub(crate) fn reclaim(&self, mut free: impl FnMut(NonNull<u8>, Layout)) {
        self.pages.lock().drain(PAGE_ORDER, &mut free);
        for (order, bin) in self.bins.iter().enumerate() {
            bin.lock().drain(order, &mut free);
        }
    }
}

// Use the exact same layout at both ends of the backing allocator, even
// when successive callers request different sizes and alignments.
fn class(layout: Layout) -> Option<(usize, Layout)> {
    let n = layout.size().max(layout.align()).max(size_of::<usize>());
    if n > 1 << MAX_ORDER {
        return None;
    }
    let size = n.next_power_of_two();
    Some((
        size.trailing_zeros() as usize,
        Layout::from_size_align(size, size).ok()?,
    ))
}

impl<A: GlobalAlloc> IrqSafeAllocator<A> {
    unsafe fn get_block(&self, order: usize, block: Layout) -> *mut u8 {
        let cached = if order == PAGE_ORDER {
            self.pages.lock().pop()
        } else {
            self.bins[order].lock().pop()
        };
        if let Some(ptr) = cached {
            return ptr.as_ptr();
        }
        unsafe { self.heap.alloc(block) }
    }

    unsafe fn put_block(&self, ptr: *mut u8, order: usize, block: Layout) {
        let cached = if order == PAGE_ORDER {
            self.pages.lock().push(ptr)
        } else {
            self.bins[order].lock().push(ptr)
        };
        if !cached {
            unsafe { self.heap.dealloc(ptr, block) }
        }
    }
}

unsafe impl<A: GlobalAlloc> GlobalAlloc for IrqSafeAllocator<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _irq = FlagsGuard::no_irq_region();
        let Some((order, block)) = class(layout) else {
            return unsafe { self.heap.alloc(layout) };
        };
        if order > SMALL_ORDER {
            return self.get_block(order, block);
        }
        let mut list = self.partial[order].lock();
        if list.head.is_null() {
            drop(list);
            let slab = self.get_block(MAX_ORDER, SLAB_LAYOUT).cast::<Slab>();
            if slab.is_null() {
                return ptr::null_mut();
            }
            slab.write(Slab {
                prev: ptr::null_mut(),
                next: ptr::null_mut(),
                free: ptr::null_mut(),
                live: 0,
            });
            list = self.partial[order].lock();
            list.insert(slab);
        }
        list.take(block.size())
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _irq = FlagsGuard::no_irq_region();
        let Some((order, block)) = class(layout) else {
            return unsafe { self.heap.dealloc(ptr, layout) };
        };
        if order > SMALL_ORDER {
            return self.put_block(ptr, order, block);
        }
        let empty = self.partial[order].lock().release(ptr, block.size());
        if let Some(slab) = empty {
            self.put_block(slab.as_ptr(), MAX_ORDER, SLAB_LAYOUT);
        }
    }
}
