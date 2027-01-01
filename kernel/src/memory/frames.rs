//! Physical frames: a shared bitmap behind small per-CPU stacks.
//!
//! A fault takes one frame and munmap returns its frames one by one. The
//! stacks exchange batches with the bitmap, so most calls touch only the
//! local CPU's cache lines. Lock order is stack, then bitmap. Neither
//! lock may be held while allocating from the heap, which grows from here.
use super::BitMapAlloc;
use crate::{
    arch::cpu::{local_cpu, MAX_CPU_NUM},
    error::{Errno, KResult},
    sync::mutex::SpinLockNoInterrupt as Mutex,
};
use core::{
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering},
};

pub const DEPTH: usize = 64;
pub const BATCH: usize = DEPTH / 2;

/// Count pages under the same lock as the bitmap. Frames in a CPU's
/// stack are clear in the bitmap and counted by that stack instead.
struct Pool<B> {
    bitmap: B,
    total: usize,
    free: usize,
}

impl<B: BitMapAlloc> Pool<B> {
    fn take(&mut self) -> KResult<usize> {
        let frame = self.bitmap.alloc()?;
        self.free -= 1;
        Ok(frame)
    }

    fn take_contiguous(&mut self, size: usize, align_log2: usize) -> KResult<usize> {
        let frame = self.bitmap.alloc_contiguous(size, align_log2)?;
        self.free -= size;
        Ok(frame)
    }

    fn put(&mut self, frame: usize) -> KResult<()> {
        if self.free == self.total {
            return Err(Errno::EINVAL);
        }
        self.bitmap.dealloc(frame)?;
        self.free += 1;
        Ok(())
    }
}

/// The lock guards the stack. Other CPUs only take it when memory runs
/// out. `len` also lets them skip empty stacks and count free frames.
#[repr(align(64))]
struct Local {
    len: AtomicUsize,
    frames: Mutex<[u32; DEPTH]>,
}

impl Local {
    const fn new() -> Self {
        Self {
            len: AtomicUsize::new(0),
            frames: Mutex::new([0; DEPTH]),
        }
    }

    fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    fn set_len(&self, len: usize) {
        self.len.store(len, Ordering::Relaxed);
    }
}

pub struct FrameAllocator<B> {
    pool: Mutex<Pool<B>>,
    locals: [Local; MAX_CPU_NUM],
}

impl<B: BitMapAlloc> FrameAllocator<B> {
    pub const fn new() -> Self {
        assert!(B::CAPBILITY <= u32::MAX as usize);
        Self {
            pool: Mutex::new(Pool {
                bitmap: B::DEFAULT,
                total: 0,
                free: 0,
            }),
            locals: [const { Local::new() }; MAX_CPU_NUM],
        }
    }

    pub fn insert(&self, range: Range<usize>) -> KResult<()> {
        let pages = range.len();
        let mut pool = self.pool.lock();
        pool.bitmap.insert(range)?;
        pool.total += pages;
        pool.free += pages;
        Ok(())
    }

    /// Total and free frames. Batches move with the bitmap lock held, so
    /// this never misses or double counts a frame that is in transit.
    pub fn counts(&self) -> (usize, usize) {
        let pool = self.pool.lock();
        let cached: usize = self.locals.iter().map(Local::len).sum();
        (pool.total, pool.free + cached)
    }

    /// None until every CPU can read its own index cheaply.
    fn local(&self) -> Option<&Local> {
        self.locals.get(local_cpu()?)
    }

    pub fn alloc(&self) -> KResult<usize> {
        let Some(local) = self.local() else {
            return self.pool.lock().take();
        };
        {
            let mut frames = local.frames.lock();
            let mut len = local.len();
            if len == 0 {
                let mut pool = self.pool.lock();
                while len < BATCH {
                    let Ok(frame) = pool.take() else { break };
                    frames[len] = frame as u32;
                    len += 1;
                }
                local.set_len(len);
            }
            if len != 0 {
                local.set_len(len - 1);
                return Ok(frames[len - 1] as usize);
            }
        }
        self.steal()
    }

    /// The bitmap is empty. Use up the frames cached by other CPUs before
    /// failing. One of them may also have returned a batch in the meantime.
    fn steal(&self) -> KResult<usize> {
        for local in self.locals.iter().filter(|local| local.len() != 0) {
            let frames = local.frames.lock();
            let len = local.len();
            if len != 0 {
                local.set_len(len - 1);
                return Ok(frames[len - 1] as usize);
            }
        }
        self.pool.lock().take()
    }

    pub fn alloc_contiguous(&self, size: usize, align_log2: usize) -> KResult<usize> {
        let result = self.pool.lock().take_contiguous(size, align_log2);
        // A cached frame can be the only hole in an otherwise free range.
        if result.is_err() && self.drain() != 0 {
            return self.pool.lock().take_contiguous(size, align_log2);
        }
        result
    }

    /// Return every cached frame to the bitmap and report how many.
    fn drain(&self) -> usize {
        let mut count = 0;
        for local in self.locals.iter().filter(|local| local.len() != 0) {
            let frames = local.frames.lock();
            let mut pool = self.pool.lock();
            let len = local.len();
            for &frame in &frames[..len] {
                pool.put(frame as usize).expect("frame freed twice");
            }
            local.set_len(0);
            count += len;
        }
        count
    }

    /// The bitmap rejects a frame that is already free. For a cached frame
    /// that check, and the resulting error, wait until its batch returns.
    pub fn dealloc(&self, frame: usize) -> KResult<()> {
        if frame >= B::CAPBILITY {
            return Err(Errno::EINVAL);
        }
        let Some(local) = self.local() else {
            return self.pool.lock().put(frame);
        };
        let mut frames = local.frames.lock();
        let mut len = local.len();
        debug_assert!(!frames[..len].contains(&(frame as u32)));
        let mut result = Ok(());
        if len == DEPTH {
            // Keep the recently used half, which may still be in cache.
            let mut pool = self.pool.lock();
            for &old in &frames[..BATCH] {
                result = result.and(pool.put(old as usize));
            }
            frames.copy_within(BATCH.., 0);
            len -= BATCH;
            local.set_len(len);
        }
        frames[len] = frame as u32;
        local.set_len(len + 1);
        result
    }
}
