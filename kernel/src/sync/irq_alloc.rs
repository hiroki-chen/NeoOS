use super::mutex::FlagsGuard;
use crate::arch::cpu::{local_cpu, MAX_CPU_NUM};
use core::{
    alloc::{GlobalAlloc, Layout},
    mem,
    ptr::{self, NonNull},
};
use spin::Mutex;

// The backing heap searches a whole free list when coalescing buddies.
// Freeing thousands of scattered APFS records individually made sync
// quadratic. Group small allocations by size in aligned 8 KiB slabs.
const MIN_ORDER: usize = size_of::<usize>().trailing_zeros() as usize;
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

    /// Move up to `count` blocks into the chain.
    unsafe fn take(&mut self, chain: &mut Chain, count: usize) {
        while chain.len < count {
            let Some(ptr) = self.pop() else { break };
            chain.push(ptr);
        }
    }

    /// Cache blocks until the bin is full and leave the rest in the chain.
    unsafe fn put(&mut self, chain: &mut Chain) {
        while self.count < DEPTH {
            let Some(ptr) = chain.pop() else { break };
            self.slots[self.count] = ptr.as_ptr().expose_provenance();
            self.count += 1;
        }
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

/// Free blocks of one size class, linked through their first word.
struct Chain {
    head: *mut u8,
    len: usize,
}

// A chain exclusively owns its blocks.
unsafe impl Send for Chain {}

impl Chain {
    const EMPTY: Self = Self {
        head: ptr::null_mut(),
        len: 0,
    };

    unsafe fn push(&mut self, ptr: NonNull<u8>) {
        ptr.cast::<*mut u8>().write(self.head);
        self.head = ptr.as_ptr();
        self.len += 1;
    }

    unsafe fn pop(&mut self) -> Option<NonNull<u8>> {
        let ptr = NonNull::new(self.head)?;
        self.head = ptr.cast::<*mut u8>().read();
        self.len -= 1;
        Some(ptr)
    }
}

/// Two chains of up to depth() blocks. Exchanging only whole chains with
/// the shared lists leaves at least a chain's worth of calls between two
/// exchanges, even if the caller alternates around a boundary.
struct Magazine {
    loaded: Chain,
    spare: Chain,
}

impl Magazine {
    const EMPTY: Self = Self {
        loaded: Chain::EMPTY,
        spare: Chain::EMPTY,
    };

    unsafe fn pop(&mut self) -> Option<NonNull<u8>> {
        if self.loaded.len == 0 {
            mem::swap(&mut self.loaded, &mut self.spare);
        }
        self.loaded.pop()
    }

    /// Returns the older chain, possibly empty, once the newer one is full.
    unsafe fn push(&mut self, ptr: NonNull<u8>, depth: usize) -> Chain {
        let mut old = Chain::EMPTY;
        if self.loaded.len == depth {
            let full = mem::replace(&mut self.loaded, Chain::EMPTY);
            old = mem::replace(&mut self.spare, full);
        }
        self.loaded.push(ptr);
        old
    }
}

// Limit a chain to 32 blocks and 32 KiB.
const fn depth(order: usize) -> usize {
    if order <= SMALL_ORDER {
        32
    } else {
        1 << (15 - order)
    }
}

/// Only its own CPU allocates from or frees to a set of magazines. The
/// lock admits reclaim() on another CPU and is otherwise uncontended.
#[repr(align(64))]
struct Local(Mutex<[Magazine; MAX_ORDER - MIN_ORDER + 1]>);

/// Mask local interrupts before taking any allocator lock so that an
/// interrupt cannot wait for an allocation it interrupted.
///
/// The rescue path calls reclaim() with the backing heap locked, and it
/// then takes every other lock here. Never hold one of them while calling
/// the backing heap, including to refill or flush a magazine.
pub struct IrqSafeAllocator<A> {
    pub(crate) heap: A,
    partial: [Mutex<Partial>; SMALL_ORDER + 1],
    bins: [Mutex<Bin>; MAX_ORDER + 1],
    pages: Mutex<Bin<PAGE_DEPTH>>,
    locals: [Local; MAX_CPU_NUM],
}

impl<A> IrqSafeAllocator<A> {
    pub const fn new(heap: A) -> Self {
        Self {
            heap,
            partial: [const { Mutex::new(Partial::new()) }; SMALL_ORDER + 1],
            bins: [const { Mutex::new(Bin::new()) }; MAX_ORDER + 1],
            pages: Mutex::new(Bin::new()),
            locals: [const {
                Local(Mutex::new(
                    [const { Magazine::EMPTY }; MAX_ORDER - MIN_ORDER + 1],
                ))
            }; MAX_CPU_NUM],
        }
    }

    /// Return all cached blocks, including those of other CPUs. Blocks in
    /// magazines can be the last ones keeping a slab alive, so start there.
    pub(crate) fn reclaim(&self, mut free: impl FnMut(NonNull<u8>, Layout)) {
        for local in &self.locals {
            for order in MIN_ORDER..=MAX_ORDER {
                let Magazine { loaded, spare } =
                    mem::replace(&mut local.0.lock()[order - MIN_ORDER], Magazine::EMPTY);
                for mut chain in [loaded, spare] {
                    let mut size = 1 << order;
                    if order <= SMALL_ORDER {
                        chain = unsafe { self.release_slots(order, chain) };
                        size = SLAB_SIZE;
                    }
                    let layout = Layout::from_size_align(size, size).unwrap();
                    while let Some(ptr) = unsafe { chain.pop() } {
                        free(ptr, layout);
                    }
                }
            }
        }
        self.pages.lock().drain(PAGE_ORDER, &mut free);
        for (order, bin) in self.bins.iter().enumerate() {
            bin.lock().drain(order, &mut free);
        }
    }

    /// Return slots to their slabs. The result holds the slabs this empties.
    unsafe fn release_slots(&self, order: usize, mut slots: Chain) -> Chain {
        let mut empty = Chain::EMPTY;
        if slots.len != 0 {
            let mut list = self.partial[order].lock();
            while let Some(slot) = slots.pop() {
                if let Some(slab) = list.release(slot.as_ptr(), 1 << order) {
                    empty.push(slab);
                }
            }
        }
        empty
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
    /// Take up to `count` blocks from the shared lists. The result is only
    /// empty if the backing heap has no memory left either.
    unsafe fn take(&self, order: usize, block: Layout, count: usize) -> Chain {
        let mut chain = Chain::EMPTY;
        if order > SMALL_ORDER {
            if order == PAGE_ORDER {
                self.pages.lock().take(&mut chain, count);
            } else {
                self.bins[order].lock().take(&mut chain, count);
            }
            if chain.len == 0 {
                if let Some(ptr) = NonNull::new(self.heap.alloc(block)) {
                    chain.push(ptr);
                }
            }
            return chain;
        }
        let mut list = self.partial[order].lock();
        if list.head.is_null() {
            drop(list);
            let slab = self.take(MAX_ORDER, SLAB_LAYOUT, 1).pop();
            list = self.partial[order].lock();
            // Without a slab, the list can still have gained slots that
            // the rescue path took from other CPUs.
            if let Some(slab) = slab {
                let slab = slab.as_ptr().cast::<Slab>();
                slab.write(Slab {
                    prev: ptr::null_mut(),
                    next: ptr::null_mut(),
                    free: ptr::null_mut(),
                    live: 0,
                });
                list.insert(slab);
            }
        }
        while chain.len < count && !list.head.is_null() {
            chain.push(NonNull::new_unchecked(list.take(block.size())));
        }
        chain
    }

    unsafe fn put(&self, order: usize, block: Layout, mut chain: Chain) {
        if order <= SMALL_ORDER {
            let slabs = self.release_slots(order, chain);
            if slabs.len != 0 {
                self.put(MAX_ORDER, SLAB_LAYOUT, slabs);
            }
            return;
        }
        if order == PAGE_ORDER {
            self.pages.lock().put(&mut chain);
        } else {
            self.bins[order].lock().put(&mut chain);
        }
        while let Some(ptr) = chain.pop() {
            self.heap.dealloc(ptr.as_ptr(), block);
        }
    }

    /// None until every CPU can read its own index cheaply.
    fn local(&self) -> Option<&Local> {
        self.locals.get(local_cpu()?)
    }
}

unsafe impl<A: GlobalAlloc> GlobalAlloc for IrqSafeAllocator<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _irq = FlagsGuard::no_irq_region();
        let Some((order, block)) = class(layout) else {
            return unsafe { self.heap.alloc(layout) };
        };
        let local = self.local();
        if let Some(local) = local {
            if let Some(ptr) = unsafe { local.0.lock()[order - MIN_ORDER].pop() } {
                return ptr.as_ptr();
            }
        }
        let count = if local.is_some() { depth(order) } else { 1 };
        let mut chain = unsafe { self.take(order, block, count) };
        let ptr = unsafe { chain.pop() };
        if let Some(local) = local.filter(|_| chain.len != 0) {
            // With interrupts masked, nothing can have refilled it since.
            let magazine = &mut local.0.lock()[order - MIN_ORDER];
            debug_assert_eq!(magazine.loaded.len, 0);
            magazine.loaded = chain;
        }
        ptr.map_or(ptr::null_mut(), NonNull::as_ptr)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _irq = FlagsGuard::no_irq_region();
        let Some((order, block)) = class(layout) else {
            return unsafe { self.heap.dealloc(ptr, layout) };
        };
        let ptr = unsafe { NonNull::new_unchecked(ptr) };
        let chain = if let Some(local) = self.local() {
            unsafe { local.0.lock()[order - MIN_ORDER].push(ptr, depth(order)) }
        } else {
            let mut chain = Chain::EMPTY;
            unsafe { chain.push(ptr) };
            chain
        };
        if chain.len != 0 {
            unsafe { self.put(order, block, chain) };
        }
    }
}
