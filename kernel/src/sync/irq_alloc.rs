//! Reentrant heap. CPU numbers and stack positions are hints, so an
//! interrupt or a migration between any two operations is harmless.
use crate::runs::{Slabs, PAGE};
use core::{
    alloc::{GlobalAlloc, Layout},
    ptr::{self, NonNull},
    sync::atomic::{
        AtomicUsize,
        Ordering::{AcqRel, Acquire, Relaxed, Release},
    },
};

const MIN: usize = 3;
const SMALL: usize = 11;
const LAST: usize = 16;
const SLAB: usize = 2 * PAGE;
const BATCH: usize = 8;
const GROUPS: usize = 16;
const BATCHES: usize = 4096 / BATCH / GROUPS;

/// # Safety
/// Supply disjoint, naturally aligned power-of-two blocks. The same
/// permanent index must cover each block until the heap is destroyed.
pub unsafe trait Supply: GlobalAlloc {
    fn regions(&self) -> [&Slabs<'_>; 2];
}

fn order(layout: Layout) -> usize {
    layout
        .size()
        .max(layout.align())
        .max(8)
        .next_power_of_two()
        .trailing_zeros() as usize
}

fn block(order: usize) -> Layout {
    // The caller has excluded orders above the largest representable layout.
    Layout::from_size_align(1 << order, 1 << order).unwrap()
}

// The end can lag a concurrent drain or nested operation. Only the slot
// transfers ownership. Wrap once to recover stranded entries
// and holes. Relaxed hints never grant access to a block.
struct Cache<const N: usize> {
    end: AtomicUsize,
    slots: [AtomicUsize; N],
}

impl<const N: usize> Cache<N> {
    const EMPTY: Self = Self {
        end: AtomicUsize::new(0),
        slots: [const { AtomicUsize::new(0) }; N],
    };

    #[inline]
    fn push(&self, addr: usize, limit: usize) -> bool {
        let start = self.end.load(Relaxed);
        #[cfg(all(test, not(target_os = "none")))]
        cache_tests::pause(self, 1);
        for pos in (start..limit).chain(0..start) {
            let slot = &self.slots[pos];
            if slot.load(Relaxed) != 0 {
                continue;
            }
            #[cfg(all(test, not(target_os = "none")))]
            cache_tests::pause(self, 2);
            if slot.compare_exchange(0, addr, Release, Relaxed).is_ok() {
                #[cfg(all(test, not(target_os = "none")))]
                cache_tests::pause(self, 3);
                self.end.store(pos + 1, Relaxed);
                return true;
            }
        }
        false
    }

    #[inline]
    fn pop(&self) -> Option<usize> {
        let start = self.end.load(Relaxed);
        #[cfg(all(test, not(target_os = "none")))]
        cache_tests::pause(self, 4);
        for pos in (0..start).rev().chain((start..N).rev()) {
            let slot = &self.slots[pos];
            if slot.load(Relaxed) == 0 {
                continue;
            }
            #[cfg(all(test, not(target_os = "none")))]
            cache_tests::pause(self, 5);
            let addr = slot.swap(0, Acquire);
            if addr != 0 {
                #[cfg(all(test, not(target_os = "none")))]
                cache_tests::pause(self, 6);
                self.end.store(pos, Relaxed);
                return Some(addr);
            }
        }
        None
    }

    fn drain(&self, mut release: impl FnMut(usize)) {
        self.end.store(0, Relaxed);
        for slot in &self.slots {
            if slot.load(Relaxed) != 0 {
                let addr = slot.swap(0, Acquire);
                if addr != 0 {
                    release(addr);
                }
            }
        }
    }
}

#[repr(align(64))]
struct Local([Cache<32>; LAST - MIN + 1]);

#[repr(align(64))]
struct Pages(Cache<BATCHES>);

fn depth(order: usize) -> usize {
    (65536usize >> order).clamp(2, 32)
}

// The low bit denotes the next untouched slot. Returned nodes contain
// the previous head. Only the holder of the partial bit can read a link.
struct Slab {
    head: AtomicUsize,
    live: AtomicUsize,
}

pub struct IrqSafeAllocator<A, const CPUS: usize> {
    pub(crate) heap: A,
    cpu: fn() -> Option<usize>,
    local: [Local; CPUS],
    pages: [Pages; GROUPS],
    slabs: Cache<64>,
}

impl<A: Supply + Sync, const CPUS: usize> IrqSafeAllocator<A, CPUS> {
    pub const fn new(heap: A, cpu: fn() -> Option<usize>) -> Self {
        Self {
            heap,
            cpu,
            local: [const { Local([const { Cache::EMPTY }; LAST - MIN + 1]) }; CPUS],
            pages: [const { Pages(Cache::EMPTY) }; GROUPS],
            slabs: Cache::EMPTY,
        }
    }

    #[inline]
    fn local(&self, order: usize) -> &Cache<32> {
        let cpu = (self.cpu)().filter(|&n| n < CPUS).unwrap_or(0);
        &self.local[cpu].0[order - MIN]
    }

    fn region(&self, addr: usize) -> &Slabs<'_> {
        let [boot, frames] = self.heap.regions();
        if boot.contains(addr) {
            boot
        } else {
            frames
        }
    }

    // The last release can race a consumer, or even another use of this
    // address. Claim the current token before inspecting the header again.
    fn unpin(&self, base: usize, class: usize) {
        let region = self.region(base);
        loop {
            // The caller holds a live reference up to the RMW. Release
            // its writes and acquire earlier drops before recycling.
            let slab = unsafe { &*ptr::with_exposed_provenance::<Slab>(base) };
            if slab.live.fetch_sub(1, AcqRel) != 1 {
                break;
            }
            #[cfg(all(test, not(target_os = "none")))]
            crate::heap_tests::interrupt(self, "retire");
            if !region.claim_partial(class, base) {
                break;
            }
            // This token pins the current incarnation. Acquire all returns
            // before handing an empty slab back, including other publishers.
            let slab = unsafe { &*ptr::with_exposed_provenance::<Slab>(base) };
            if slab.live.fetch_add(1, Acquire) == 0 {
                self.return_run(base, 13);
                break;
            }
            region.publish_partial(class, base);
        }
    }

    fn release_slot(&self, addr: usize, order: usize) {
        let base = addr & !(SLAB - 1);
        let class = order - MIN;
        // The returned slot pins its slab through publication. Never read
        // the old head's link. ABA on a producer only changes its successor.
        let slab = unsafe { &*ptr::with_exposed_provenance::<Slab>(base) };
        let mut head = slab.head.load(Relaxed);
        loop {
            // This slot is private until its successful release CAS.
            unsafe { ptr::with_exposed_provenance_mut::<usize>(addr).write(head) };
            #[cfg(all(test, not(target_os = "none")))]
            crate::heap_tests::interrupt(self, "push");

            match slab
                .head
                .compare_exchange_weak(head, addr, Release, Relaxed)
            {
                Ok(_) => break,
                Err(now) => head = now,
            }
        }
        if head == 0 {
            self.region(base).publish_partial(class, base);
        }
        self.unpin(base, class);
    }

    fn refill(&self, order: usize, local: &Cache<32>) -> Option<usize> {
        let class = order - MIN;
        let size = 1 << order;
        let base = self
            .heap
            .regions()
            .into_iter()
            .find_map(|r| r.take_partial(class));
        let base = if let Some(base) = base {
            // The bitmap token grants exclusive consumption. Keep a pin
            // even after removing the last link and passing on the token.
            let slab = unsafe { &*ptr::with_exposed_provenance::<Slab>(base) };
            // The token already synchronizes with publication.
            slab.live.fetch_add(1, Relaxed);
            base
        } else {
            let base = self.slabs.pop().or_else(|| self.request(13))?;
            // A fresh 8 KiB block has room for the header and at least
            // three slots. Start with a private token and a pin.
            unsafe {
                ptr::with_exposed_provenance_mut::<Slab>(base).write(Slab {
                    head: AtomicUsize::new((base + SLAB - size) | 1),
                    live: AtomicUsize::new(1),
                });
            }
            base
        };

        // No other consumer can remove a node until the successful CAS
        // to zero or republication. Producers only prepend private slots.
        let slab = unsafe { &*ptr::with_exposed_provenance::<Slab>(base) };
        let mut head = slab.head.load(Acquire);
        let mut slots = [0; 16];
        let count = loop {
            let mut next = head;
            let mut count = 0;
            while next != 0 && count < slots.len() {
                let addr = next & !1;
                slots[count] = addr;
                count += 1;
                next = if next & 1 == 0 {
                    // Acquire of the head covers the chain of release RMWs.
                    unsafe { ptr::with_exposed_provenance::<usize>(addr).read() }
                } else if addr - base >= size + size_of::<Slab>() {
                    (addr - size) | 1
                } else {
                    0
                };
            }
            #[cfg(all(test, not(target_os = "none")))]
            crate::heap_tests::interrupt(self, "consume");
            // Publish the new chain and acquire any intervening pushes
            // before retrying their links.
            match slab.head.compare_exchange_weak(head, next, AcqRel, Acquire) {
                Ok(_) => {
                    // Convert the private pin to the first slot. The other
                    // slots are still private until their release to a cache.
                    if count > 1 {
                        slab.live.fetch_add(count - 1, Relaxed);
                    }
                    if next != 0 {
                        self.region(base).publish_partial(class, base);
                    }
                    break count;
                }
                Err(now) => head = now,
            }
        };
        for &addr in &slots[1..count] {
            if !local.push(addr, depth(order)) {
                self.release_slot(addr, order);
            }
        }
        Some(slots[0])
    }

    fn request(&self, order: usize) -> Option<usize> {
        // The supply accepts naturally aligned nonzero layouts.
        NonNull::new(unsafe { self.heap.alloc(block(order)) })
            .map(|p| p.as_ptr().expose_provenance())
    }

    fn return_run(&self, addr: usize, order: usize) {
        if order == 13 && self.slabs.push(addr, 64) {
            return;
        }
        // The run is privately owned and has its original supply layout.
        unsafe {
            self.heap
                .dealloc(ptr::with_exposed_provenance_mut(addr), block(order))
        };
    }

    // Keep unrelated bursts on different cache lines. A single CPU can
    // still fill or reuse the whole shared reserve.
    fn groups(&self) -> impl Iterator<Item = &Cache<BATCHES>> {
        let first = (self.cpu)().unwrap_or(0) % GROUPS;
        (0..GROUPS).map(move |i| &self.pages[(first + i) % GROUPS].0)
    }

    fn return_page(&self, local: &Cache<32>, addr: usize) {
        // The first page carries the other seven addresses. Only a complete
        // batch crosses the depot and nobody reads it before acquiring it.
        let links = ptr::with_exposed_provenance_mut::<usize>(addr);
        let mut n = 0;
        while n < BATCH - 1 {
            let Some(page) = local.pop() else { break };
            // Seven words fit in the exclusively owned page.
            unsafe { links.add(n).write(page) };
            n += 1;
        }
        if n == BATCH - 1 && self.groups().any(|group| group.push(addr, BATCHES)) {
            return;
        }
        for i in 0..n {
            // Publication failed, so the initialized prefix remains ours.
            self.return_run(unsafe { links.add(i).read() }, 12);
        }
        self.return_run(addr, 12);
    }

    fn unpack(addr: usize, mut release: impl FnMut(usize)) {
        for i in 0..BATCH - 1 {
            // The caller acquired a complete batch and retains its head.
            release(unsafe { ptr::with_exposed_provenance::<usize>(addr).add(i).read() });
        }
    }

    fn slow(&self, order: usize) -> Option<usize> {
        if order <= SMALL {
            return self.refill(order, self.local(order));
        }
        if order == 12 {
            if let Some(addr) = self.groups().find_map(Cache::pop) {
                let local = self.local(order);
                Self::unpack(addr, |page| {
                    if !local.push(page, depth(order)) {
                        self.return_run(page, order);
                    }
                });
                return Some(addr);
            }
        } else if order == 13 {
            if let Some(addr) = self.slabs.pop() {
                return Some(addr);
            }
        }
        self.request(order)
    }

    pub fn reclaim(&self, mut free: impl FnMut(NonNull<u8>, Layout)) {
        let mut run = |addr, order| {
            // Zero is the empty sentinel, never an allocated block.
            free(
                NonNull::new(ptr::with_exposed_provenance_mut(addr)).unwrap(),
                block(order),
            );
        };
        for local in &self.local {
            for order in MIN..=LAST {
                local.0[order - MIN].drain(|addr| {
                    if order <= SMALL {
                        self.release_slot(addr, order);
                    } else {
                        run(addr, order);
                    }
                });
            }
        }
        for group in &self.pages {
            group.0.drain(|addr| {
                Self::unpack(addr, |page| run(page, 12));
                run(addr, 12);
            });
        }
        self.slabs.drain(|addr| run(addr, 13));
    }

    pub fn trim(&self) {
        self.reclaim(|p, layout| {
            // Draining transfers whole supply allocations with their layouts.
            unsafe { self.heap.dealloc(p.as_ptr(), layout) }
        });
    }
}

// Each returned block has a unique slot or run token. The layout selects
// the same class on both paths, including over-aligned small requests.
unsafe impl<A: Supply + Sync, const CPUS: usize> GlobalAlloc for IrqSafeAllocator<A, CPUS> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let order = order(layout);
        if order > 12 + crate::runs::MAX_ORDER {
            return ptr::null_mut();
        }
        let addr = if order <= LAST {
            self.local(order).pop()
        } else {
            None
        };
        #[cfg(all(test, not(target_os = "none")))]
        crate::heap_tests::interrupt(self, "cache");
        ptr::with_exposed_provenance_mut(
            addr.or_else(|| self.slow(order))
                .or_else(|| {
                    self.trim();
                    self.slow(order)
                })
                .unwrap_or(0),
        )
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        let order = order(layout);
        let addr = p.expose_provenance();
        if order <= LAST {
            let local = self.local(order);
            if local.push(addr, depth(order)) {
                return;
            }
            if order == 12 {
                return self.return_page(local, addr);
            }
            if order <= SMALL {
                return self.release_slot(addr, order);
            }
        }
        self.return_run(addr, order);
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let Ok(new) = Layout::from_size_align(size, layout.align()) else {
            return ptr::null_mut();
        };
        if order(layout) == order(new) {
            return p;
        }
        // The original remains live on failure. A successful allocation is
        // disjoint, and only the common prefix belongs to both layouts.
        unsafe {
            let dst = self.alloc(new);
            if !dst.is_null() {
                p.copy_to_nonoverlapping(dst, size.min(layout.size()));
                self.dealloc(p, layout);
            }
            dst
        }
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod cache_tests {
    use super::Cache;
    use std::cell::Cell;

    std::thread_local! {
        static AT: Cell<(usize,bool)> = const {Cell::new((0,false))};
        static TAKEN: Cell<usize> = const {Cell::new(0)};
    }

    pub(super) fn pause<const N: usize>(cache: &Cache<N>, step: usize) {
        let (at, push) = AT.get();
        if at == step {
            AT.set((0, false));
            if push {
                assert!(cache.push(4, N));
            } else {
                TAKEN.set(cache.pop().unwrap());
            }
        }
    }

    #[test]
    fn restore_full_depth_after_nested_push_or_pop() {
        for step in 1..=6 {
            for push in [false, true] {
                let cache = Cache::<32>::EMPTY;
                assert!(cache.push(1, 32) && cache.push(2, 32));
                let mut seen = vec![];
                AT.set((step, push));
                if step <= 3 {
                    assert!(cache.push(3, 32));
                } else {
                    seen.push(cache.pop().unwrap());
                }
                assert_eq!(AT.get().0, 0);
                if !push {
                    seen.push(TAKEN.get());
                }
                while let Some(p) = cache.pop() {
                    seen.push(p);
                }
                seen.sort_unstable();
                let mut expected = vec![1, 2];
                if step <= 3 {
                    expected.push(3)
                }
                if push {
                    expected.push(4)
                }
                assert_eq!(seen, expected);
                for _ in 0..1000 {
                    for p in 1..=32 {
                        assert!(cache.push(p, 32));
                    }
                    assert!(!cache.push(33, 32));
                    for _ in 0..32 {
                        cache.pop().unwrap();
                    }
                    assert_eq!(cache.pop(), None);
                }
            }
        }
    }
}
