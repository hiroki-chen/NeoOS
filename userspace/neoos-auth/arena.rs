use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    ptr,
};

// Account file snapshots are dropped between login attempts. Reuse the
// same demand-paged BSS with a bit per 64 bytes.
const UNIT: usize = 64;
const SIZE: usize = 2 * 1024 * 1024;

#[repr(C, align(64))]
struct Arena {
    used: UnsafeCell<[u64; SIZE / UNIT / 64]>,
    data: UnsafeCell<[u8; SIZE]>,
}

// The helper has one thread. The terminal's signal handler does not
// allocate. Exec or exit discards the entire arena.
unsafe impl Sync for Arena {}

#[cfg_attr(not(test), global_allocator)]
static HEAP: Arena = Arena {
    used: UnsafeCell::new([0; SIZE / UNIT / 64]),
    data: UnsafeCell::new([0; SIZE]),
};

// Every live allocation owns a disjoint run of whole units.
unsafe impl GlobalAlloc for Arena {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Only this thread accesses the bitmap. Align the absolute address.
        let used = unsafe { &mut *self.used.get() };
        let base = self.data.get().cast::<u8>();
        let units = layout.size().div_ceil(UNIT);
        let mut start = base.align_offset(layout.align()) / UNIT;
        let stride = layout.align().div_ceil(UNIT);
        while start + units <= SIZE / UNIT {
            let range = start..start + units;
            if let Some(i) = range.clone().find(|i| used[i / 64] & (1 << (i % 64)) != 0) {
                start += (i + 1 - start).next_multiple_of(stride);
                continue;
            }
            for i in range {
                used[i / 64] |= 1 << (i % 64);
            }
            // The range fits the arena and was free before this call.
            return unsafe { base.add(start * UNIT) };
        }
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // The caller returns exactly the run reserved by alloc.
        let used = unsafe { &mut *self.used.get() };
        let start = (p.addr() - self.data.get().addr()) / UNIT;
        for i in start..start + layout.size().div_ceil(UNIT) {
            used[i / 64] &= !(1 << (i % 64));
        }
    }
}

#[test]
fn aligned_runs_and_snapshot_reuse() {
    // Only this test uses the arena. The test process has its own allocator.
    let mut live = Vec::new();
    for shift in 0..=18 {
        let layout = Layout::from_size_align(17 + shift, 1 << shift).unwrap();
        for _ in 0..2 {
            // Each pointer stays live until the matching release below.
            let p = unsafe { HEAP.alloc(layout) };
            assert!(!p.is_null());
            assert_eq!(p.addr() % layout.align(), 0);
            let byte = live.len() as u8;
            // All requested bytes belong to this allocation.
            unsafe { p.write_bytes(byte, layout.size()) };
            live.push((p, layout, byte));
        }
    }
    for (p, layout, byte) in live {
        // Each range was initialized above and remains exclusively held.
        unsafe {
            assert!(core::slice::from_raw_parts(p, layout.size())
                .iter()
                .all(|&b| b == byte));
            HEAP.dealloc(p, layout);
        }
    }
    let snapshot = Layout::from_size_align(256 * 1024, 1).unwrap();
    for _ in 0..3 {
        // Eight file snapshots use the entire arena. Return them before
        // retrying, as for a new authentication attempt.
        unsafe {
            let files = [(); 8].map(|_| HEAP.alloc(snapshot));
            assert!(files.iter().all(|p| !p.is_null()));
            assert!(HEAP.alloc(snapshot).is_null());
            for p in files {
                HEAP.dealloc(p, snapshot);
            }
        }
    }
}
