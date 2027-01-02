use crate::{
    arch::{
        cpu::{local_cpu, CPU},
        interrupt::IRQ,
    },
    heap_support::{Arena, Backing},
    irq_alloc::IrqSafeAllocator,
};
use std::{
    alloc::{GlobalAlloc, Layout},
    cell::Cell,
    ptr,
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Barrier,
    },
};

type Heap<'a, const N: usize> = IrqSafeAllocator<Backing<'a>, N>;

fn drain<const N: usize>(heap: &Heap<N>) {
    // Each callback receives an exclusively owned backing block.
    heap.reclaim(|p, layout| unsafe { heap.heap.dealloc(p.as_ptr(), layout) });
}

fn complete<const N: usize>(heap: &Heap<N>) {
    drain(heap);
    assert_eq!(heap.heap.blocks(), 0);
    let runs = &heap.heap.runs;
    for class in 0..9 {
        assert!(runs.slabs.take_partial(class).is_none());
    }
    let order = runs.slabs.pages.ilog2() as usize;
    assert_eq!(runs.take(order), Some(0));
    assert_eq!(runs.take(0), None);
    runs.put(0, order);
}

fn allocate(heap: &impl GlobalAlloc, layout: Layout) -> usize {
    // Test callers keep each nonzero allocation until a matching free.
    let p = unsafe { heap.alloc(layout) };
    assert!(!p.is_null());
    assert_eq!(p.addr() % layout.align(), 0);
    p.expose_provenance()
}

fn release(heap: &impl GlobalAlloc, addr: usize, layout: Layout) {
    // All callers transfer sole ownership with the original layout.
    unsafe { heap.dealloc(ptr::with_exposed_provenance_mut(addr), layout) };
}

thread_local! {
    static AT: Cell<&'static str> = const { Cell::new("") };
    static FIRED: Cell<usize> = const { Cell::new(0) };
}

// Inject a single same-thread nested handler, including while the old
// consumer has observed links and just after the last unpin.
pub fn interrupt(heap: &impl GlobalAlloc, point: &str) {
    if AT.get() == point {
        AT.set("");
        assert_eq!(IRQ.replace(0), 1);
        let layout = Layout::from_size_align(32, 8).unwrap();
        let addr = allocate(heap, layout);
        release(heap, addr, layout);
        assert_eq!(IRQ.replace(1), 0);
        FIRED.set(FIRED.get() + 1);
    }
}

#[test]
fn interrupt_reentry_at_transfers() {
    let mut arena = Arena::new(65536);
    let heap = arena.heap::<2>(usize::MAX, local_cpu);
    let layout = Layout::from_size_align(32, 8).unwrap();
    for point in ["cache", "consume", "push", "retire"] {
        AT.set(point);
        let addr = allocate(&heap, layout);
        release(&heap, addr, layout);
        drain(&heap);
        assert_eq!(AT.get(), "", "{point}");
        assert_eq!(IRQ.get(), 1);
        complete(&heap);
    }
    assert_eq!(FIRED.get(), 4);
}

#[test]
fn all_cpus_release_into_one_slab() {
    const N: usize = 8;
    let mut arena = Arena::new(8192);
    let heap = arena.heap::<N>(1, local_cpu);
    let layout = Layout::new::<u64>();
    let slots: Vec<_> = (0..1022).map(|_| allocate(&heap, layout)).collect();
    assert!(slots.iter().all(|&p| p / 8192 == slots[0] / 8192));
    let start = Barrier::new(N);
    std::thread::scope(|scope| {
        for cpu in 0..N {
            let (heap, start, slots) = (&heap, &start, &slots);
            scope.spawn(move || {
                CPU.set(cpu);
                start.wait();
                for &addr in slots.iter().skip(cpu).step_by(N) {
                    release(heap, addr, layout);
                }
            });
        }
    });
    complete(&heap);
}

#[test]
fn recover_entire_arena_from_all_cpus_and_realloc() {
    const SIZE: usize = 4 << 20;
    let mut arena = Arena::new(SIZE);
    let heap = arena.heap::<64>(usize::MAX, local_cpu);
    let stack = Layout::from_size_align(32768, 32768).unwrap();
    let mut live = Vec::new();
    for cpu in 0..64 {
        CPU.set(cpu);
        live.push(allocate(&heap, stack));
        live.push(allocate(&heap, stack));
    }
    // All pages are live. Failure must preserve the old allocation.
    let p = ptr::with_exposed_provenance_mut::<u8>(live[0]);
    unsafe {
        p.write_bytes(0x5a, stack.size());
        assert!(heap.realloc(p, stack, stack.size() + 1).is_null());
        assert_eq!(p.read(), 0x5a);
    }
    for (i, addr) in live.into_iter().enumerate() {
        CPU.set(i / 2);
        release(&heap, addr, stack);
    }
    let large = Layout::from_size_align(SIZE, SIZE).unwrap();
    let addr = allocate(&heap, large);
    release(&heap, addr, large);
    let aligned = Layout::from_size_align(19, 1 << 21).unwrap();
    let p = ptr::with_exposed_provenance_mut::<u8>(allocate(&heap, aligned));
    // The highly aligned allocation remains in the same class. Check both
    // in-place growth and an actual move, then dirty the whole region.
    unsafe {
        p.write_bytes(0xa5, 19);
        assert_eq!(heap.realloc(p, aligned, 1024), p);
        let larger = Layout::from_size_align(1024, aligned.align()).unwrap();
        heap.dealloc(p, larger);
        let small = Layout::from_size_align(19, 8).unwrap();
        let p = heap.alloc(small);
        assert!(!p.is_null());
        p.write_bytes(0x55, 19);
        let moved = heap.realloc(p, small, 40000);
        assert!(!moved.is_null());
        assert_eq!(std::slice::from_raw_parts(moved, 19), &[0x55; 19]);
        heap.dealloc(moved, Layout::from_size_align(40000, 8).unwrap());
        let p = heap.alloc(large);
        assert!(!p.is_null());
        p.write_bytes(0xff, SIZE);
        heap.dealloc(p, large);
        let p = heap.alloc_zeroed(large);
        assert!(!p.is_null());
        assert!(std::slice::from_raw_parts(p, SIZE).iter().all(|&b| b == 0));
        heap.dealloc(p, large);
        let huge = Layout::from_size_align(isize::MAX as usize, 1).unwrap();
        assert!(heap.alloc(huge).is_null());
    }
    complete(&heap);
}

#[test]
fn concurrent_mixed_sizes_and_patterns() {
    const N: usize = 8;
    let mut arena = Arena::new(16 << 20);
    let heap = arena.heap::<N>(usize::MAX, local_cpu);
    let ranges = std::sync::Mutex::new(std::collections::BTreeMap::new());
    let done = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for cpu in 0..N {
            let (heap, ranges, done) = (&heap, &ranges, &done);
            scope.spawn(move || {
                CPU.set(cpu);
                let mut seed = cpu + 7;
                let mut live = Vec::<(usize, Layout, u8)>::new();
                for i in 0..4000 {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    if i < 3900 && live.len() < 48 && (live.is_empty() || seed >> 62 < 2) {
                        let mask = (1 << (seed % 18)) - 1;
                        let layout = Layout::from_size_align(
                            1 + ((seed >> 20) & mask),
                            1 << ((seed >> 12) % 16),
                        )
                        .unwrap();
                        // Leave other live ranges registered until their full
                        // patterns have been verified, including remote drains.
                        let p = unsafe { heap.alloc(layout) };
                        if p.is_null() {
                            continue;
                        }
                        let addr = p.expose_provenance();
                        assert_eq!(addr % layout.align(), 0);
                        let end = addr + layout.size();
                        {
                            let mut ranges = ranges.lock().unwrap();
                            if let Some((_, &prev)) = ranges.range(..end).next_back() {
                                assert!(prev <= addr, "overlapping live blocks");
                            }
                            assert!(ranges.insert(addr, end).is_none());
                        }
                        let byte = (seed >> 36) as u8;
                        // This entire allocation is now exclusively registered.
                        unsafe { p.write_bytes(byte, layout.size()) };
                        live.push((addr, layout, byte));
                    } else if !live.is_empty() {
                        let (addr, layout, byte) = live.swap_remove(seed % live.len());
                        // The entry is live and every requested byte was set.
                        let bytes = unsafe {
                            std::slice::from_raw_parts(
                                ptr::with_exposed_provenance::<u8>(addr),
                                layout.size(),
                            )
                        };
                        assert!(bytes.iter().all(|&b| b == byte));
                        assert!(ranges.lock().unwrap().remove(&addr).is_some());
                        release(heap, addr, layout);
                    }
                    if i % 127 == 0 {
                        drain(heap);
                    }
                }
                assert!(live.is_empty());
                done.fetch_add(1, Relaxed);
            });
        }
    });
    assert_eq!(done.load(Relaxed), N);
    assert!(ranges.lock().unwrap().is_empty());
    complete(&heap);
}

#[test]
fn dma_recovers_a_run_across_an_order_boundary() {
    let mut arena = Arena::new(64 << 10);
    let runs = arena.runs();
    assert_eq!(runs.take(4), Some(0));
    runs.insert(3..12);
    assert_eq!(runs.contiguous(8, 2), Some(4));
    assert_eq!(runs.take(0), Some(3));
    assert_eq!(runs.take(0), None);
    runs.insert(0..16);
    assert_eq!(runs.take(4), Some(0));
}
