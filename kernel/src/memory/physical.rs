//! Share the physical run index with the heap. Frame clients retain
//! their per-CPU stacks and the exact-length DMA interface.
use super::frames::{self, BitMapAlloc};
use crate::{
    error::{Errno, KResult},
    heap::PHYSICAL,
    runs::{Runs, MAX_ORDER, PAGE as PAGE_SIZE},
};
use core::ops::Range;

pub(crate) static FRAMES: frames::FrameAllocator<Physical> = frames::FrameAllocator::new();

/// Reserve the index from the largest conventional range before exposing
/// any of the map. The direct mapping covers the entire UEFI map.
///
/// # Safety
/// The BSP exclusively owns the mapped range at `base` plus the frame
/// offsets. Install once before interrupts and exclude the result from
/// every insertion.
pub(crate) unsafe fn init_frame_index(
    base: usize,
    end: usize,
    largest: Range<usize>,
) -> KResult<Range<usize>> {
    let pages = end
        .max(2)
        .checked_next_power_of_two()
        .ok_or(Errno::ENOMEM)?;
    if pages > Physical::CAPACITY {
        return Err(Errno::ENOMEM);
    }
    let words = Runs::words(pages);
    let count = (words * size_of::<usize>()).div_ceil(PAGE_SIZE);
    if largest.len() < count {
        return Err(Errno::ENOMEM);
    }
    let reserved = largest.end - count..largest.end;
    let ptr = (base + reserved.start * PAGE_SIZE) as *mut usize;
    // The reserved pages are aligned, mapped and never returned to FRAMES.
    unsafe {
        ptr.write_bytes(0, words);
        let storage = core::slice::from_raw_parts_mut(ptr, words);
        PHYSICAL.install(Runs::new(base, pages, storage));
    }
    Ok(reserved)
}

/// Return cached frames to the index before giving up on a run.
pub(crate) fn borrow_run(order: usize) -> Option<usize> {
    let runs = PHYSICAL.get();
    let page = runs.take(order).or_else(|| {
        FRAMES.drain();
        runs.take(order)
    })?;
    FRAMES.debit(1 << order);
    Some(page)
}

pub(crate) fn return_run(page: usize, order: usize) {
    FRAMES.credit(1 << order);
    PHYSICAL.get().put(page, order);
}

pub(crate) struct Physical;

impl BitMapAlloc for Physical {
    const CAPACITY: usize = 1 << MAX_ORDER;
    const DEFAULT: Self = Self;

    fn alloc_contiguous(&self, size: usize, align_log2: usize) -> KResult<usize> {
        PHYSICAL
            .get()
            .contiguous(size, align_log2)
            .ok_or(Errno::ENOMEM)
    }

    fn refill(&self, batch: &mut [u32]) -> usize {
        PHYSICAL.get().refill(batch)
    }

    fn release(&self, batch: &[u32]) -> KResult<()> {
        (batch.is_empty() || PHYSICAL.get().release(batch))
            .then_some(())
            .ok_or(Errno::EINVAL)
    }

    fn insert(&self, range: Range<usize>) -> KResult<()> {
        PHYSICAL.get().insert(range);
        Ok(())
    }
}
