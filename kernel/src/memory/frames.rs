//! Per-CPU frame stacks. A CPU number selects a starting point only.
//! Interrupts and remote withdrawals can leave holes below the top.
use crate::{
    arch::cpu::{local_cpu, MAX_CPU_NUM},
    error::{Errno, KResult},
};
use core::{
    ops::Range,
    sync::atomic::{
        AtomicU32, AtomicUsize,
        Ordering::{Acquire, Relaxed, Release},
    },
};

pub(crate) trait BitMapAlloc {
    const CAPACITY: usize;
    const DEFAULT: Self;
    fn refill(&self, batch: &mut [u32]) -> usize;
    fn release(&self, batch: &[u32]) -> KResult<()>;
    fn alloc_contiguous(&self, size: usize, align_log2: usize) -> KResult<usize>;
    fn insert(&self, range: Range<usize>) -> KResult<()>;
}

pub const DEPTH: usize = 64;
pub const BATCH: usize = DEPTH / 2;

// Frame zero uses the value one. Only the cells transfer ownership.
#[repr(align(64))]
struct Local {
    top: AtomicUsize,
    frames: [AtomicU32; DEPTH],
}

impl Local {
    const fn new() -> Self {
        Self {
            top: AtomicUsize::new(0),
            frames: [const { AtomicU32::new(0) }; DEPTH],
        }
    }

    fn take(&self, i: usize) -> Option<usize> {
        // Acquire the frame published by refill or deallocation.
        (self.frames[i].swap(0, Acquire) as usize).checked_sub(1)
    }

    fn pop(&self) -> Option<usize> {
        let mut pos = self.top.load(Relaxed);
        while pos > 0 {
            pos -= 1;
            if let Some(frame) = self.take(pos) {
                self.top.store(pos, Relaxed);
                return Some(frame);
            }
        }
        None
    }

    fn push(&self, frame: usize) -> bool {
        // Step over returns above a stale hint. Overflow empties both
        // halves, including holes left by an interrupt or remote drain.
        for pos in self.top.load(Relaxed)..DEPTH {
            if self.frames[pos]
                .compare_exchange(0, frame as u32 + 1, Release, Relaxed)
                .is_ok()
            {
                self.top.store(pos + 1, Relaxed);
                return true;
            }
        }
        false
    }
}

pub struct FrameAllocator<B> {
    pool: B,
    total: AtomicUsize,
    free: AtomicUsize,
    locals: [Local; MAX_CPU_NUM],
}

impl<B: BitMapAlloc> FrameAllocator<B> {
    pub const fn new() -> Self {
        assert!(B::CAPACITY <= u32::MAX as usize);
        Self {
            pool: B::DEFAULT,
            total: AtomicUsize::new(0),
            free: AtomicUsize::new(0),
            locals: [const { Local::new() }; MAX_CPU_NUM],
        }
    }

    pub fn insert(&self, range: Range<usize>) -> KResult<()> {
        let pages = range.len();
        self.pool.insert(range)?;
        self.total.fetch_add(pages, Relaxed);
        self.credit(pages);
        Ok(())
    }

    // Only crossing the allocator boundary affects the count. Credit
    // before publishing and debit after claiming. Ownership synchronizes
    // through the run or stack, never through these statistics.
    pub fn counts(&self) -> (usize, usize) {
        (self.total.load(Relaxed), self.free.load(Relaxed))
    }

    pub fn debit(&self, pages: usize) {
        self.free.fetch_sub(pages, Relaxed);
    }

    pub fn credit(&self, pages: usize) {
        self.free.fetch_add(pages, Relaxed);
    }

    /// None until every CPU can read its own index cheaply.
    fn local(&self) -> Option<&Local> {
        self.locals.get(local_cpu()?)
    }

    #[inline]
    pub fn alloc(&self) -> KResult<usize> {
        if let Some(local) = self.local() {
            if let Some(frame) = local.pop().or_else(|| self.refill(local)) {
                self.debit(1);
                return Ok(frame);
            }
        }
        self.alloc_contiguous(1, 0)
    }

    #[inline(never)]
    fn refill(&self, local: &Local) -> Option<usize> {
        let mut batch = [0; BATCH];
        // Leave the last few frames visible to an interrupt before
        // this CPU can publish its refill.
        let limit = if self.free.load(Relaxed) <= BATCH {
            1
        } else {
            BATCH
        };
        let n = self.pool.refill(&mut batch[..limit]);
        for i in 1..n {
            if !local.push(batch[i] as usize) {
                self.pool.release(&batch[i..n]).expect("duplicate frame");
                break;
            }
        }
        (n != 0).then_some(batch[0] as usize)
    }

    #[inline(never)]
    pub fn alloc_contiguous(&self, size: usize, align_log2: usize) -> KResult<usize> {
        let frame = self.pool.alloc_contiguous(size, align_log2).or_else(|_| {
            self.drain();
            self.pool.alloc_contiguous(size, align_log2)
        })?;
        self.debit(size);
        Ok(frame)
    }

    pub fn drain(&self) {
        for local in &self.locals {
            self.flush(local).expect("frame freed twice");
        }
    }

    fn flush(&self, local: &Local) -> KResult<()> {
        local.top.store(0, Relaxed);
        self.release(local, 0).and(self.release(local, BATCH))
    }

    fn release(&self, local: &Local, start: usize) -> KResult<()> {
        let mut batch = [0; BATCH];
        let mut n = 0;
        for i in start..start + BATCH {
            if local.frames[i].load(Relaxed) != 0 {
                if let Some(frame) = local.take(i) {
                    batch[n] = frame as u32;
                    n += 1;
                }
            }
        }
        self.pool.release(&batch[..n])
    }

    /// A double free of a cached frame may surface at batch return.
    pub fn dealloc(&self, frame: usize) -> KResult<()> {
        if frame >= B::CAPACITY {
            return Err(Errno::EINVAL);
        }
        self.credit(1);
        let result = if let Some(local) = self.local() {
            if local.push(frame) {
                return Ok(());
            }
            let result = self.flush(local);
            if !local.push(frame) {
                result.and(self.pool.release(&[frame as u32]))
            } else {
                result
            }
        } else {
            self.pool.release(&[frame as u32])
        };
        if result.is_err() {
            self.debit(1);
        }
        result
    }
}
