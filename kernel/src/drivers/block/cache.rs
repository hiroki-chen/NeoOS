//! Bounded, read-through DMA page cache. It never holds dirty data.
use alloc::{sync::Arc, vec, vec::Vec};

pub const PAGE: usize = 4096;
pub const READ_AHEAD: usize = 16 * PAGE;
// Allocate pages only on demand. A direct mapping also bounds lookup cost.
const SLOTS: usize = 16 * 1024 * 1024 / PAGE;

struct Entry {
    base: usize,
    bytes: Arc<Vec<u8>>,
}

pub struct ReadCache {
    slots: Vec<Option<Entry>>,
    next: Option<usize>,
}

impl ReadCache {
    pub fn new() -> Self {
        Self {
            slots: (0..SLOTS).map(|_| None).collect(),
            next: None,
        }
    }

    /// The caller drops its cache lock before copying to user memory, which
    /// can fault and recursively require a different page from this disk.
    pub fn page(
        &mut self,
        base: usize,
        capacity: usize,
        read: impl FnOnce(&mut [u8]) -> bool,
    ) -> Option<Arc<Vec<u8>>> {
        debug_assert_eq!(base % PAGE, 0);
        let sequential = self.next == Some(base);
        self.next = base.checked_add(PAGE);
        if let Some(entry) = &self.slots[(base / PAGE) % SLOTS] {
            if entry.base == base {
                return Some(entry.bytes.clone());
            }
        }
        // Fetch consecutive pages in one transfer. Stop at the end of
        // the device or the first page already present in the cache.
        let limit = if sequential { READ_AHEAD } else { PAGE };
        let mut size = capacity.checked_sub(base)?.min(limit);
        for offset in (PAGE..size).step_by(PAGE) {
            let pos = base + offset;
            if self.slots[(pos / PAGE) % SLOTS]
                .as_ref()
                .is_some_and(|e| e.base == pos)
            {
                size = offset;
                break;
            }
        }
        let mut bytes = vec![0; size];
        if size == 0 || !read(&mut bytes) {
            self.next = None;
            return None;
        }
        if size > PAGE {
            for (i, page) in bytes.chunks(PAGE).enumerate().skip(1) {
                let pos = base + i * PAGE;
                self.slots[(pos / PAGE) % SLOTS] = Some(Entry {
                    base: pos,
                    bytes: Arc::new(page.to_vec()),
                });
            }
            bytes.truncate(PAGE);
            bytes.shrink_to_fit();
        }
        let bytes = Arc::new(bytes);
        self.slots[(base / PAGE) % SLOTS] = Some(Entry {
            base,
            bytes: bytes.clone(),
        });
        Some(bytes)
    }

    /// Journal writes can span two pages even for a single DMA command.
    /// Evict before issuing the command, including on a partial I/O failure.
    pub fn invalidate(&mut self, start: usize, end: usize) {
        if start >= end {
            return;
        }
        for base in (start / PAGE * PAGE..end).step_by(PAGE) {
            let slot = &mut self.slots[(base / PAGE) % SLOTS];
            if slot.as_ref().is_some_and(|entry| entry.base == base) {
                *slot = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let collision = SLOTS * PAGE;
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
}
