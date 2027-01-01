//! Clean 4 KiB disk pages shared by reads and read-only file mappings.
//! Each four-way set is ordered most recently used first.
use alloc::{sync::Arc, vec, vec::Vec};

pub const PAGE: usize = 4096;
pub const READ_AHEAD: usize = 16 * PAGE;
const WAYS: usize = 4;
const MIB: usize = 1024 * 1024;

/// Cache entries own full frames independently of the heap. A mapping
/// pins its immutable bytes even after eviction or a disk overwrite.
pub struct CachedPage {
    #[cfg(target_os = "none")]
    frame: crate::hal::PhysAddr,
    #[cfg(target_os = "none")]
    len: usize,
    #[cfg(not(target_os = "none"))]
    bytes: Vec<u8>,
}

impl CachedPage {
    #[cfg(target_os = "none")]
    fn new(bytes: &[u8]) -> Option<Arc<Self>> {
        assert!(bytes.len() <= PAGE);
        let frame = crate::memory::allocate_frame().ok()?;
        let dst = crate::memory::phys_to_virt(frame.as_u64()) as *mut u8;
        // The new frame is exclusively owned until publication.
        unsafe { dst.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
        Some(Arc::new(Self {
            frame,
            len: bytes.len(),
        }))
    }

    #[cfg(not(target_os = "none"))]
    fn new(bytes: &[u8]) -> Option<Arc<Self>> {
        Some(Arc::new(Self {
            bytes: bytes.to_vec(),
        }))
    }

    #[cfg(target_os = "none")]
    pub(crate) fn frame(&self) -> crate::hal::PhysAddr {
        assert_eq!(self.len, PAGE);
        self.frame
    }
}

impl core::ops::Deref for CachedPage {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        #[cfg(target_os = "none")]
        {
            let base = crate::memory::phys_to_virt(self.frame.as_u64());
            // Only the initialized prefix is exposed for a short final sector.
            unsafe { core::slice::from_raw_parts(base as *const u8, self.len) }
        }
        #[cfg(not(target_os = "none"))]
        &self.bytes
    }
}

#[cfg(target_os = "none")]
impl Drop for CachedPage {
    fn drop(&mut self) {
        crate::memory::deallocate_frame(self.frame.as_u64()).unwrap();
    }
}

struct Entry {
    base: usize,
    bytes: Arc<CachedPage>,
}

type Set = [Option<Entry>; WAYS];

pub struct ReadCache {
    sets: Vec<Set>,
    next: Option<usize>,
}

impl ReadCache {
    pub fn new() -> Self {
        #[cfg(target_os = "none")]
        let ram = crate::memory::physical_memory_bytes().0;
        #[cfg(not(target_os = "none"))]
        let ram = 0usize;
        Self::with_sets(Self::budget(ram) / (WAYS * PAGE))
    }

    fn budget(ram: usize) -> usize {
        // Keep the small-machine budget. On larger guests, make room
        // for a compiler, its shared libraries and the linker's inputs
        // together. Only the set index is allocated up front.
        let extra = ram.saturating_sub(4096 * MIB) / 8;
        (ram / 32 + extra)
            .next_multiple_of(16 * MIB)
            .clamp(16 * MIB, 1024 * MIB)
    }

    fn with_sets(n: usize) -> Self {
        Self {
            sets: (0..n).map(|_| [const { None }; WAYS]).collect(),
            next: None,
        }
    }

    fn set(&mut self, base: usize) -> &mut Set {
        let index = (base / PAGE) % self.sets.len();
        &mut self.sets[index]
    }

    fn position(set: &Set, base: usize) -> Option<usize> {
        set.iter()
            .position(|slot| slot.as_ref().is_some_and(|e| e.base == base))
    }

    fn insert(&mut self, base: usize, bytes: Arc<CachedPage>) {
        let set = self.set(base);
        set.rotate_right(1);
        set[0] = Some(Entry { base, bytes });
    }

    pub fn page(
        &mut self,
        base: usize,
        capacity: usize,
        read: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<Arc<CachedPage>> {
        self.fetch(base, capacity, false, |_, dst| read(dst))
    }

    /// Faults in executable code often jump back and forth within one
    /// region. Read around the fault but install only the requested PTE.
    pub fn mapped_page(
        &mut self,
        base: usize,
        capacity: usize,
        read: impl FnOnce(usize, &mut [u8]) -> bool,
    ) -> Option<Arc<CachedPage>> {
        self.fetch(base, capacity, true, read)
    }

    fn fetch(
        &mut self,
        base: usize,
        capacity: usize,
        mapped: bool,
        read: impl FnOnce(usize, &mut [u8]) -> bool,
    ) -> Option<Arc<CachedPage>> {
        debug_assert_eq!(base % PAGE, 0);
        if base >= capacity {
            return None;
        }
        let sequential = self.next == Some(base);
        self.next = base.checked_add(PAGE);
        let set = self.set(base);
        if let Some(i) = Self::position(set, base) {
            set[..=i].rotate_right(1);
            return Some(set[0].as_ref().unwrap().bytes.clone());
        }
        // Bound the transfer by existing hits on both sides. Use a
        // smaller window on machines with little room for speculative I/O.
        let mut start = base;
        let limit = if mapped && !sequential {
            let window = (self.sets.len() / 1024).clamp(1, READ_AHEAD / PAGE) * PAGE;
            let left = base / window * window;
            while start > left && Self::position(self.set(start - PAGE), start - PAGE).is_none() {
                start -= PAGE;
            }
            left.saturating_add(window)
        } else {
            base.saturating_add(if sequential { READ_AHEAD } else { PAGE })
        };
        let mut end = capacity.min(limit);
        for pos in (base.saturating_add(PAGE)..end).step_by(PAGE) {
            if Self::position(self.set(pos), pos).is_some() {
                end = pos;
                break;
            }
        }
        let mut bytes = vec![0; end - start];
        if !read(start, &mut bytes) {
            self.next = None;
            return None;
        }
        let requested = &bytes[base - start..];
        let first = CachedPage::new(&requested[..requested.len().min(PAGE)])?;
        for (pos, chunk) in (start..end).step_by(PAGE).zip(bytes.chunks(PAGE)) {
            if pos == base {
                continue;
            }
            let Some(page) = CachedPage::new(chunk) else {
                break;
            };
            // Speculative pages start at the back of the set. Only a
            // demand hit promotes one above pages in active use.
            let set = self.set(pos);
            let index = set.iter().position(Option::is_none).unwrap_or(WAYS - 1);
            set[index] = Some(Entry {
                base: pos,
                bytes: page,
            });
        }
        self.insert(base, first.clone());
        Some(first)
    }

    /// Evict before issuing a write, including on partial I/O failure.
    pub fn invalidate(&mut self, start: usize, end: usize) {
        if start >= end {
            return;
        }
        for base in (start / PAGE * PAGE..end).step_by(PAGE) {
            let set = self.set(base);
            if let Some(i) = Self::position(set, base) {
                set[i] = None;
                set[i..].rotate_left(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_budget_scales_above_four_gib_and_stays_bounded() {
        for (ram, budget) in [
            (256, 16),
            (1024, 32),
            (4096, 128),
            (4097, 144),
            (8192, 768),
            (12288, 1024),
            (65536, 1024),
        ] {
            assert_eq!(ReadCache::budget(ram * MIB), budget * MIB);
        }
    }

    #[test]
    fn consecutive_reads_batch_without_crossing_capacity_or_serving_stale_data() {
        let mut cache = ReadCache::new();
        let size = 3 * PAGE + 512;
        cache
            .page(0, size, |dst| {
                assert_eq!(dst.len(), PAGE);
                true
            })
            .unwrap();
        let page = cache
            .page(PAGE, size, |dst| {
                assert_eq!(dst.len(), size - PAGE);
                dst[PAGE..].fill(7);
                true
            })
            .unwrap();
        assert_eq!(page.len(), PAGE);
        let old = cache
            .page(2 * PAGE, size, |_| panic!("prefetch miss"))
            .unwrap();
        assert_eq!(old[0], 7);
        assert_eq!(
            cache
                .page(3 * PAGE, size, |_| panic!("tail miss"))
                .unwrap()
                .len(),
            512
        );
        cache.invalidate(2 * PAGE, 2 * PAGE + 512);
        let fresh = cache
            .page(2 * PAGE, size, |dst| {
                dst.fill(8);
                true
            })
            .unwrap();
        assert_eq!((fresh[0], old[0]), (8, 7));
    }

    #[test]
    fn journal_write_evicts_both_partial_pages_and_preserves_readers() {
        let mut cache = ReadCache::new();
        let size = 3 * PAGE;
        for base in [0, PAGE, PAGE * 2] {
            cache
                .page(base, size, |data| {
                    data.fill(1);
                    true
                })
                .unwrap();
        }
        let old = cache.page(0, size, |_| panic!("cache miss")).unwrap();
        cache.invalidate(512, PAGE + 512);
        for base in [0, PAGE] {
            let new = cache
                .page(base, size, |data| {
                    data.fill(2);
                    true
                })
                .unwrap();
            assert_eq!(new[0], 2);
        }
        assert_eq!(old[0], 1);
        assert_eq!(
            cache
                .page(2 * PAGE, size, |_| panic!("unrelated eviction"))
                .unwrap()[0],
            1
        );
    }

    #[test]
    fn misses_check_tags_and_never_cache_failed_reads() {
        let mut cache = ReadCache::new();
        let collision = cache.sets.len() * PAGE;
        let size = collision + 512;
        cache.page(0, size, |_| true).unwrap();
        assert!(cache.page(collision, size, |_| false).is_none());
        let last = cache
            .page(collision, size, |data| {
                data.fill(3);
                true
            })
            .unwrap();
        assert_eq!(last.len(), 512);
        assert_eq!(last[0], 3);
        cache.invalidate(0, PAGE);
        cache
            .page(collision, size, |_| panic!("wrong tag evicted"))
            .unwrap();
        assert!(cache.page(0, size, |_| false).is_none());
    }

    #[test]
    fn collisions_share_a_set_and_hits_refresh_recency() {
        let mut cache = ReadCache::with_sets(2);
        let size = 32 * PAGE;
        for i in 0..WAYS {
            cache.page(i * 2 * PAGE, size, |_| true).unwrap();
        }
        let pinned = cache.page(0, size, |_| panic!("lost page")).unwrap();
        cache.page(WAYS * 2 * PAGE, size, |_| true).unwrap();
        assert!(cache.page(2 * PAGE, size, |_| false).is_none());
        assert!(Arc::ptr_eq(
            &pinned,
            &cache.page(0, size, |_| panic!("lost hit")).unwrap()
        ));
    }

    #[test]
    fn mapped_faults_read_both_directions_without_replacing_neighbors() {
        let mut cache = ReadCache::with_sets(8 * 1024);
        let end = 7 * PAGE;
        let saved = cache
            .page(PAGE, end, |dst| {
                dst.fill(1);
                true
            })
            .unwrap();
        let fault = cache
            .mapped_page(5 * PAGE, end, |start, bytes| {
                assert_eq!((start, bytes.len()), (2 * PAGE, 5 * PAGE));
                for (i, page) in bytes.chunks_mut(PAGE).enumerate() {
                    page.fill(i as u8 + 2);
                }
                true
            })
            .unwrap();
        assert_eq!(fault[0], 5);
        for i in 1..7 {
            assert_eq!(
                cache.page(i * PAGE, end, |_| panic!("miss")).unwrap()[0],
                i as u8
            );
        }
        cache.invalidate(3 * PAGE, 4 * PAGE);
        let retry = cache
            .mapped_page(3 * PAGE, end, |start, bytes| {
                assert_eq!((start, bytes.len()), (3 * PAGE, PAGE));
                bytes.fill(42);
                true
            })
            .unwrap();
        assert_eq!(retry[0], 42);
        assert!(Arc::ptr_eq(
            &saved,
            &cache.page(PAGE, end, |_| panic!("miss")).unwrap()
        ));
        assert!(cache
            .mapped_page(end, end, |_, _| panic!("past end"))
            .is_none());
    }
}
