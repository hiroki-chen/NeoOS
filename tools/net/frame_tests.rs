//! Exercise the per-CPU frame stacks over a small ordered bitmap. CPUs 0
//! and 1 have a stack, and higher ones use the bitmap as during boot.
use crate::{
    arch::{
        cpu::{CPU, MAX_CPU_NUM},
        interrupt::IRQ,
    },
    error::{Errno, KResult},
};
use std::{
    collections::BTreeSet,
    ops::Range,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};

#[path = "../../kernel/src/memory/frames.rs"]
mod frames;
use frames::{BitMapAlloc, FrameAllocator, BATCH, DEPTH};
#[path = "../../kernel/src/memory/physical.rs"]
pub(crate) mod physical;

use crate::sync::mutex::SpinLockNoInterrupt as Mutex;
struct Bits(Mutex<BTreeSet<usize>>);

impl BitMapAlloc for Bits {
    const CAPACITY: usize = 512;
    const DEFAULT: Self = Self(Mutex::new(BTreeSet::new()));
    fn refill(&self, batch: &mut [u32]) -> usize {
        let mut set = self.0.lock();
        assert_eq!(IRQ.get(), 0);
        let n = set.len().min(batch.len());
        for f in &mut batch[..n] {
            *f = set.pop_first().unwrap() as u32;
        }
        n
    }
    fn release(&self, batch: &[u32]) -> KResult<()> {
        let mut set = self.0.lock();
        assert_eq!(IRQ.get(), 0);
        let mut result = Ok(());
        for &f in batch.iter() {
            if !set.insert(f as usize) {
                result = Err(Errno::EINVAL);
            }
        }
        result
    }
    fn alloc_contiguous(&self, size: usize, align_log2: usize) -> KResult<usize> {
        let mut set = self.0.lock();
        assert_eq!(IRQ.get(), 0);
        let start = (0..Self::CAPACITY)
            .step_by(1 << align_log2)
            .find(|&i| set.range(i..i + size).count() == size)
            .ok_or(Errno::ENOMEM)?;
        set.retain(|i| !(start..start + size).contains(i));
        Ok(start)
    }
    fn insert(&self, range: Range<usize>) -> KResult<()> {
        self.0.lock().extend(range);
        Ok(())
    }
}

fn pool(frames: usize) -> FrameAllocator<Bits> {
    let pool = FrameAllocator::new();
    pool.insert(0..frames).unwrap();
    pool
}

#[test]
fn cached_frames_count_as_free_and_every_frame_can_be_allocated() {
    let pool = pool(3 * DEPTH);
    let total = 3 * DEPTH;
    let mut live = BTreeSet::new();
    // Leave frames in both stacks before using up the bitmap on CPU 0.
    for cpu in [1, 0] {
        CPU.set(cpu);
        let some: Vec<_> = (0..DEPTH).map(|_| pool.alloc().unwrap()).collect();
        assert_eq!(pool.counts(), (total, total - DEPTH));
        for frame in some {
            pool.dealloc(frame).unwrap();
        }
        assert_eq!(pool.counts(), (total, total));
    }
    for n in 1..=total {
        assert!(live.insert(pool.alloc().unwrap()));
        assert_eq!(pool.counts(), (total, total - n));
    }
    assert_eq!(pool.alloc(), Err(Errno::ENOMEM));
    assert_eq!(IRQ.get(), 1);
    for frame in live {
        pool.dealloc(frame).unwrap();
    }
    assert_eq!(pool.counts(), (total, total));
}

#[test]
fn contiguous_allocation_recovers_frames_cached_by_any_cpu() {
    let pool = pool(2 * DEPTH);
    for cpu in 0..2 {
        CPU.set(cpu);
        let frame = pool.alloc().unwrap();
        pool.dealloc(frame).unwrap();
    }
    CPU.set(0);
    assert_eq!(pool.alloc_contiguous(2 * DEPTH, 6), Ok(0));
    assert_eq!(pool.counts(), (2 * DEPTH, 0));
    assert_eq!(pool.alloc_contiguous(1, 0), Err(Errno::ENOMEM));
    // DMA buffers are allocated as a run but freed page by page.
    for frame in 0..2 * DEPTH {
        pool.dealloc(frame).unwrap();
    }
    assert_eq!(pool.alloc_contiguous(2 * DEPTH, 6), Ok(0));
}

#[test]
fn invalid_frees_are_reported_at_the_latest_with_their_batch() {
    let pool = pool(4 * DEPTH);
    assert_eq!(pool.dealloc(Bits::CAPACITY), Err(Errno::EINVAL));
    let live: Vec<_> = (0..3 * DEPTH).map(|_| pool.alloc().unwrap()).collect();
    let (twice, rest) = live.split_first().unwrap();
    let (first, second) = rest.split_at(DEPTH);
    pool.dealloc(*twice).unwrap();
    for &frame in first {
        pool.dealloc(frame).unwrap();
    }
    // The first batch is back in the bitmap, so this is a double free.
    pool.dealloc(*twice).unwrap();
    let errors = second
        .iter()
        .filter(|&&frame| pool.dealloc(frame) == Err(Errno::EINVAL))
        .count();
    assert_eq!(errors, 1);
    // Without a stack the bitmap answers immediately.
    CPU.set(MAX_CPU_NUM);
    assert_eq!(pool.dealloc(*twice), Err(Errno::EINVAL));
}

#[test]
fn concurrent_cpus_never_share_a_frame_or_lose_count() {
    const FRAMES: usize = 6 * DEPTH;
    let pool = pool(FRAMES);
    let owned = [const { AtomicBool::new(false) }; FRAMES];
    let done = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for cpu in 0..4 {
            let (pool, owned, done) = (&pool, &owned, &done);
            scope.spawn(move || {
                CPU.set(cpu);
                let mut live = Vec::new();
                let mut seed = cpu + 1;
                for _ in 0..5000 {
                    seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                    // Ask for more than exists, so CPUs must also steal.
                    if (seed >> 33) % 64 < 33 {
                        if let Ok(frame) = pool.alloc() {
                            assert!(!owned[frame].swap(true, SeqCst));
                            live.push(frame);
                        }
                    } else if !live.is_empty() {
                        let frame = live.swap_remove((seed >> 40) % live.len());
                        assert!(owned[frame].swap(false, SeqCst));
                        pool.dealloc(frame).unwrap();
                    }
                }
                for frame in live {
                    assert!(owned[frame].swap(false, SeqCst));
                    pool.dealloc(frame).unwrap();
                }
                done.fetch_add(1, SeqCst);
            });
        }
        while done.load(SeqCst) != 4 {
            let (total, free) = pool.counts();
            assert!(total == FRAMES && free <= total);
            if let Ok(start) = pool.alloc_contiguous(BATCH, 0) {
                for frame in start..start + BATCH {
                    assert!(!owned[frame].swap(true, SeqCst));
                }
                for frame in start..start + BATCH {
                    assert!(owned[frame].swap(false, SeqCst));
                    pool.dealloc(frame).unwrap();
                }
            }
        }
    });
    assert_eq!(pool.counts(), (FRAMES, FRAMES));
    assert_eq!(pool.alloc_contiguous(FRAMES, 0), Ok(0));
}

#[test]
fn heap_growth_recovers_cached_frames_and_returns_loans() {
    use crate::{heap, runs::PAGE};
    use physical::FRAMES;
    use std::alloc::{GlobalAlloc, Layout};
    // Boot storage and the emulated direct map outlive the static indexes.
    #[repr(align(4096))]
    struct Boot([u8; 2 * PAGE]);
    static mut BOOT: Boot = Boot([0; 2 * PAGE]);
    const PAGES: usize = 256;
    let map = Box::leak(Box::new(crate::heap_support::Arena::new(PAGES * PAGE)));
    // This is the only test using the two boot indexes. Install them
    // before use and exclude all metadata pages from the physical pool.
    let reserved = unsafe {
        heap::init((&raw mut BOOT).expose_provenance(), 2 * PAGE);
        physical::init_frame_index(map.base, PAGES, 0..PAGES).unwrap()
    };
    FRAMES.insert(0..reserved.start).unwrap();
    let total = reserved.start;
    assert_eq!(FRAMES.counts(), (total, total));
    let boot = Layout::from_size_align(PAGE, PAGE).unwrap();
    let large = Layout::from_size_align(128 * PAGE, 128 * PAGE).unwrap();
    let page = Layout::from_size_align(PAGE, PAGE).unwrap();
    // Hold both boot pages, then split the only suitable aligned run
    // among the frame stacks of two CPUs.
    let mut held = Vec::new();
    for cpu in [0, 1] {
        CPU.set(cpu);
        // Both live pointers are released below with their original layout.
        let p = unsafe { heap::ALLOCATOR.alloc(boot) };
        assert!(!p.is_null());
        held.push(p);
    }
    assert_eq!(FRAMES.counts(), (total, total));
    let mut frames = Vec::new();
    for _ in 0..total {
        frames.push(FRAMES.alloc().unwrap());
    }
    assert_eq!(FRAMES.counts(), (total, 0));
    for &f in &frames {
        if f < 128 {
            CPU.set(f % 2);
            FRAMES.dealloc(f).unwrap();
        }
    }
    assert_eq!(FRAMES.counts(), (total, 128));
    // The full aligned run spans both frame stacks.
    let p = unsafe { heap::ALLOCATOR.alloc(large) };
    assert_eq!(p.addr(), map.base);
    assert_eq!(FRAMES.counts(), (total, 0));
    // This allocation bypasses the page caches on return.
    unsafe { heap::ALLOCATOR.dealloc(p, large) };
    assert_eq!(FRAMES.counts(), (total, 128));
    // A cached heap page is charged until the cache is drained.
    let p = unsafe { heap::ALLOCATOR.alloc(page) };
    assert!(!p.is_null());
    unsafe { heap::ALLOCATOR.dealloc(p, page) };
    assert_eq!(FRAMES.counts(), (total, 127));
    for p in held {
        // Return the two boot pages, which are outside physical accounting.
        unsafe { heap::ALLOCATOR.dealloc(p, boot) };
    }
    heap::trim();
    assert_eq!(FRAMES.counts(), (total, 128));
    for f in frames.into_iter().filter(|&f| f >= 128) {
        FRAMES.dealloc(f).unwrap();
    }
    assert_eq!(FRAMES.counts(), (total, total));
    assert_eq!(FRAMES.alloc_contiguous(total, 0), Ok(0));
    assert_eq!(FRAMES.counts(), (total, 0));
    for f in 0..total {
        FRAMES.dealloc(f).unwrap();
    }
    assert_eq!(FRAMES.counts(), (total, total));
}
