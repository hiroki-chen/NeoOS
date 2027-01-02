//! Aligned runs and partial slabs. Metadata outlives every use of a page.
use crate::sync::mutex::SpinLockNoInterrupt;
use core::{
    ops::Range,
    sync::atomic::{
        AtomicUsize,
        Ordering::{Acquire, Relaxed, Release},
    },
};

pub const PAGE: usize = 4096;
pub const MAX_ORDER: usize = 28; // 1 TiB
const FANOUT: usize = 16;
const SMALL_CLASSES: usize = 9;

// A leaf bit is the sole transfer of ownership. Each internal counter
// covers 16 children. Charge before publication and discharge after a
// claim. A paused update can leave an extra path to try, never hide one.
#[derive(Clone, Copy)]
struct Index<'a> {
    tree: &'a [AtomicUsize],
    first: usize,
}

impl<'a> Index<'a> {
    const EMPTY: Self = Self {
        tree: &[],
        first: 0,
    };

    const fn shape(bits: usize) -> (usize, usize) {
        let words = bits.div_ceil(64);
        let mut width = 1;
        while width < words {
            width *= FANOUT;
        }
        ((width - 1) / (FANOUT - 1), words)
    }

    fn new(storage: &mut &'a [AtomicUsize], bits: usize) -> Self {
        let (first, words) = Self::shape(bits);
        let (tree, rest) = storage.split_at(first + words);
        *storage = rest;
        Self { tree, first }
    }

    fn charge(&self, mut node: usize, delta: isize) {
        while node != 0 {
            node = (node - 1) / FANOUT;
            // Counts only guide the search. No payload is read through them.
            self.tree[node].fetch_add(delta as usize, Relaxed);
        }
    }

    fn take(&self, node: usize) -> Option<usize> {
        let word = self.tree.get(node)?;
        let mut bits = word.load(Relaxed);
        if bits == 0 {
            return None;
        }
        if node < self.first {
            let start = node * FANOUT + 1;
            return (start..start + FANOUT).find_map(|child| self.take(child));
        }
        while bits != 0 {
            // Acquire the current occupant even if the mask repeated.
            match word.compare_exchange_weak(bits, bits & (bits - 1), Acquire, Relaxed) {
                Ok(_) => {
                    self.charge(node, -1);
                    return Some((node - self.first) * 64 + bits.trailing_zeros() as usize);
                }
                Err(now) => bits = now,
            }
        }
        None
    }

    fn claim(&self, i: usize) -> bool {
        let node = self.first + i / 64;
        let bit = 1 << (i % 64);
        if self.tree[node].fetch_and(!bit, Acquire) & bit == 0 {
            return false;
        }
        self.charge(node, -1);
        true
    }

    fn publish(&self, i: usize) {
        let node = self.first + i / 64;
        self.charge(node, 1);
        self.tree[node].fetch_or(1 << (i % 64), Release);
    }
}

const WORD: usize = usize::BITS as usize;
const SHIFT: usize = WORD.ilog2() as usize;
const BATCH_ORDER: usize = 5;

// Combine adjacent aligned halves, keeping the first bit of each run.
fn pairs(bits: usize, k: usize) -> usize {
    let half = 1 << k;
    bits & (bits >> half) & (usize::MAX / ((1 << half) + 1))
}

// Cache the longest DMA fit seen for each alignment. The scan holds
// no pages between chunks. Every edit invalidates all cached results.
#[derive(Clone, Copy, Default)]
struct Scan {
    page: usize,
    start: usize,
    best: usize,
    len: usize,
}

impl Scan {
    fn extend(&mut self, end: usize) {
        if end > self.start + self.len {
            self.len = end - self.start;
            self.best = self.start;
        }
    }
}

// A leaf is a free mask. Above it store the largest aligned order plus
// one, or zero for empty. Only the run lock can access these words.
struct Tree<'a> {
    nodes: &'a mut [usize],
    order: usize,
    valid: usize,
    scans: [Scan; MAX_ORDER + 1],
}

impl<'a> Tree<'a> {
    const fn new(nodes: &'a mut [usize], order: usize) -> Self {
        Self {
            nodes,
            order,
            valid: 0,
            scans: [Scan {
                page: 0,
                start: 0,
                best: 0,
                len: 0,
            }; MAX_ORDER + 1],
        }
    }

    fn best(&self, i: usize, order: usize) -> usize {
        let mut bits = self.nodes[i];
        if order > SHIFT || bits == 0 {
            return bits;
        }
        let mut order = 1;
        for k in 0..SHIFT {
            bits = pairs(bits, k);
            order += usize::from(bits != 0);
        }
        order
    }

    // A fully free node owns the entire subtree. Its descendants are
    // zero, so a returned frame can update its leaf directly.
    fn split(&mut self, i: usize, order: usize) {
        if self.nodes[i] == order + 1 {
            let child = if order == SHIFT + 1 {
                usize::MAX
            } else {
                order
            };
            self.nodes[2 * i] = child;
            self.nodes[2 * i + 1] = child;
        }
    }

    fn join(&mut self, i: usize, order: usize) {
        let a = self.best(2 * i, order - 1);
        let b = self.best(2 * i + 1, order - 1);
        self.nodes[i] = if a == order && b == order {
            self.nodes[2 * i] = 0;
            self.nodes[2 * i + 1] = 0;
            order + 1
        } else {
            a.max(b)
        };
    }

    // A successful search opens full nodes on the selected path.
    // The caller always claims the result before unlocking.
    fn find(&mut self, want: usize) -> Option<usize> {
        let mut order = self.order;
        let mut i = 1;
        if self.best(i, order) <= want {
            return None;
        }
        while order > SHIFT && order > want {
            self.split(i, order);
            order -= 1;
            i *= 2;
            if self.best(i, order) <= want {
                i += 1;
            }
        }
        let base = (i << order) - (1 << self.order);
        if order > SHIFT {
            return Some(base);
        }
        let mut bits = self.nodes[i];
        for k in 0..want {
            bits = pairs(bits, k);
        }
        Some(base + bits.trailing_zeros() as usize)
    }

    fn edit(&mut self, i: usize, order: usize, start: usize, end: usize, free: bool) {
        if order == SHIFT {
            let mask = (usize::MAX << start) & (usize::MAX >> (WORD - end));
            if free {
                self.nodes[i] |= mask;
            } else {
                self.nodes[i] &= !mask;
            }
        } else if start == 0 && end == 1 << order {
            self.nodes[i] = if free { order + 1 } else { 0 };
        } else {
            self.split(i, order);
            let half = 1 << (order - 1);
            if start < half {
                self.edit(2 * i, order - 1, start, end.min(half), free);
            }
            if end > half {
                self.edit(
                    2 * i + 1,
                    order - 1,
                    start.saturating_sub(half),
                    end - half,
                    free,
                );
            }
            self.join(i, order);
        }
    }

    fn set(&mut self, range: Range<usize>, free: bool) {
        self.valid = 0;
        self.edit(1, self.order, range.start, range.end, free);
    }

    fn leaf(&self, page: usize) -> usize {
        ((1 << self.order) + page) / WORD
    }

    // Zero can also mean that an ancestor owns the entire free run.
    fn mask(&self, mut i: usize) -> usize {
        if self.nodes[i] != 0 {
            return self.nodes[i];
        }
        let mut order = SHIFT;
        while i > 1 {
            order += 1;
            i /= 2;
            if self.nodes[i] != 0 {
                return if self.nodes[i] == order + 1 {
                    usize::MAX
                } else {
                    0
                };
            }
        }
        0
    }

    fn update(&mut self, mut i: usize, bits: usize) {
        self.valid = 0;
        let old = self.nodes[i];
        self.nodes[i] = bits;
        // Isolated pages cannot change the order of a nonempty leaf.
        if old != 0 && bits != 0 && pairs(old, 0) == pairs(bits, 0) {
            return;
        }
        let mut order = SHIFT;
        while i > 1 {
            i /= 2;
            order += 1;
            let prev = self.nodes[i];
            self.join(i, order);
            if prev == self.nodes[i] {
                break;
            }
        }
    }
}

pub struct Runs<'a> {
    tree: SpinLockNoInterrupt<Tree<'a>>,
    pub slabs: Slabs<'a>,
}

// The slab index shares the address range but never takes the run lock.
pub struct Slabs<'a> {
    partial: [Index<'a>; SMALL_CLASSES],
    pub base: usize,
    pub pages: usize,
}

impl<'a> Runs<'a> {
    pub const EMPTY: Self = Self {
        tree: SpinLockNoInterrupt::new(Tree::new(&mut [], 0)),
        slabs: Slabs {
            partial: [Index::EMPTY; SMALL_CLASSES],
            base: 0,
            pages: 0,
        },
    };

    pub const fn words(pages: usize) -> usize {
        let (first, leaves) = Index::shape(pages / 2);
        SMALL_CLASSES * (first + leaves) + 2 * pages.div_ceil(WORD)
    }

    /// Storage is zeroed and dedicated to this index.
    pub fn new(base: usize, pages: usize, storage: &'a mut [usize]) -> Self {
        assert!(pages.is_power_of_two() && (2..=1 << MAX_ORDER).contains(&pages));
        assert!(base.is_multiple_of(pages / 2 * PAGE));
        let (nodes, rest) = storage.split_at_mut(2 * pages.div_ceil(WORD));
        // The disjoint tail is word aligned and accessed only as atomics
        // for the lifetime of the index. Both targets have 64-bit words.
        let mut rest = unsafe {
            core::slice::from_raw_parts(rest.as_mut_ptr().cast::<AtomicUsize>(), rest.len())
        };
        let order = pages.max(WORD).ilog2() as usize;
        Self {
            tree: SpinLockNoInterrupt::new(Tree::new(nodes, order)),
            slabs: Slabs {
                base,
                pages,
                partial: core::array::from_fn(|_| Index::new(&mut rest, pages / 2)),
            },
        }
    }

    pub fn take(&self, order: usize) -> Option<usize> {
        if order > MAX_ORDER || !self.slabs.base.is_multiple_of(PAGE << order) {
            return None;
        }
        self.contiguous(1 << order, order)
    }

    pub fn contiguous(&self, size: usize, align: usize) -> Option<usize> {
        if size == 0 || size > self.slabs.pages || align > MAX_ORDER {
            return None;
        }
        let order = align.max(size.next_power_of_two().ilog2() as usize);
        loop {
            let mut tree = self.tree.lock();
            if let Some(start) = tree.find(order) {
                tree.set(start..start + size, false);
                return Some(start);
            }
            if size == 1 << order && align == order {
                return None;
            }

            // Only exact DMA can need a fit across buddy boundaries.
            // Limit each guard to another 16 masks, including on a miss.
            let bit = 1 << align;
            let mut scan = if tree.valid & bit == 0 {
                Scan::default()
            } else {
                tree.scans[align]
            };
            for _ in 0..16 {
                if scan.page >= self.slabs.pages || scan.len >= size {
                    break;
                }
                let mut used = !tree.mask(tree.leaf(scan.page));
                while used != 0 {
                    let hole = scan.page + used.trailing_zeros() as usize;
                    scan.extend(hole);
                    scan.start = (hole + 1).next_multiple_of(bit);
                    used &= used - 1;
                }
                scan.page += WORD;
                scan.extend(scan.page);
            }
            if scan.len >= size {
                tree.set(scan.best..scan.best + size, false);
                return Some(scan.best);
            }
            if scan.page >= self.slabs.pages {
                return None;
            }
            tree.scans[align] = scan;
            tree.valid |= bit;
        }
    }

    pub fn put(&self, page: usize, order: usize) {
        self.insert(page..page + (1 << order))
    }

    pub fn insert(&self, range: Range<usize>) {
        assert!(range.end <= self.slabs.pages);
        if !range.is_empty() {
            self.tree.lock().set(range, true);
        }
    }

    pub fn refill(&self, batch: &mut [u32]) -> usize {
        if self.slabs.pages == 0 {
            return 0;
        }
        assert!(batch.len() <= 1 << BATCH_ORDER);
        let mut tree = self.tree.lock();
        // Claim a full half-word before expanding it outside the guard.
        if batch.len() == 1 << BATCH_ORDER {
            if let Some(page) = tree.find(BATCH_ORDER) {
                let i = tree.leaf(page);
                let mask = ((1usize << batch.len()) - 1) << (page % WORD);
                let bits = tree.nodes[i] & !mask;
                tree.update(i, bits);
                drop(tree);
                for (i, dst) in batch.iter_mut().enumerate() {
                    *dst = (page + i) as u32;
                }
                return batch.len();
            }
        }
        let mut n = 0;
        while n < batch.len() {
            let Some(page) = tree.find(0) else { break };
            let i = tree.leaf(page);
            let mut bits = tree.nodes[i];
            while bits != 0 && n < batch.len() {
                batch[n] = (page & !(WORD - 1)) as u32 + bits.trailing_zeros();
                bits &= bits - 1;
                n += 1;
            }
            tree.update(i, bits);
        }
        n
    }

    pub fn release(&self, batch: &[u32]) -> bool {
        assert!(batch.len() <= 1 << BATCH_ORDER);
        let mut tree = self.tree.lock();
        let mut valid = true;
        let mut rest = batch;
        while let Some(&page) = rest.first() {
            let i = tree.leaf(page as usize);
            let old = tree.mask(i);
            let mut bits = old;
            while let Some((&frame, tail)) = rest.split_first() {
                if frame as usize / WORD != page as usize / WORD {
                    break;
                }
                let bit = 1 << (frame as usize % WORD);
                valid &= bits & bit == 0;
                bits |= bit;
                rest = tail;
            }
            if old != bits {
                tree.update(i, bits);
            }
        }
        valid
    }

    #[cfg(not(target_os = "none"))]
    pub fn is_free(&self, page: usize) -> bool {
        let tree = self.tree.lock();
        let i = tree.leaf(page);
        tree.mask(i) & (1 << (page % WORD)) != 0
    }
}

impl Slabs<'_> {
    pub fn contains(&self, addr: usize) -> bool {
        addr.wrapping_sub(self.base) < self.pages * PAGE
    }

    pub fn take_partial(&self, class: usize) -> Option<usize> {
        self.partial[class]
            .take(0)
            .map(|i| self.base + i * 2 * PAGE)
    }

    pub fn claim_partial(&self, class: usize, addr: usize) -> bool {
        self.partial[class].claim((addr - self.base) / (2 * PAGE))
    }

    pub fn publish_partial(&self, class: usize, addr: usize) {
        self.partial[class].publish((addr - self.base) / (2 * PAGE));
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn dma_scans_cross_chunks_and_invalidate_on_edit() {
        let mut words = [0; Runs::words(8192)];
        let runs = Runs::new(0, 8192, &mut words);
        runs.insert(900..3850);
        assert_eq!(runs.contiguous(3000, 2), None);
        assert_eq!(runs.contiguous(2950, 2), Some(900));
        assert_eq!(runs.contiguous(1, 0), None);
        runs.insert(0..1000);
        runs.insert(8191..8192);
        assert_eq!(runs.contiguous(1001, 3), None);
        assert_eq!(runs.take(9), Some(0));
        assert_eq!(runs.contiguous(1000, 3), None);
        runs.put(0, 9);
        assert_eq!(runs.contiguous(1000, 3), Some(0));
        assert_eq!(runs.take(0), Some(8191));
        assert_eq!(runs.take(0), None);
    }

    #[test]
    fn aligned_dma_matches_a_flat_map() {
        const N: usize = 4096;
        let mut words = [0; Runs::words(N)];
        let runs = Runs::new(0, N, &mut words);
        let mut free = [true; N];
        let mut held = Vec::<Range<usize>>::new();
        runs.insert(0..N);
        let mut seed = 17usize;
        for _ in 0..3000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            if !held.is_empty() && seed >> 61 < 3 {
                let range = held.swap_remove((seed >> 8) % held.len());
                free[range.clone()].fill(true);
                runs.insert(range);
                continue;
            }
            let len = 1 + (seed >> 32) % 300;
            let align = (seed >> 17) % 13;
            if let Some(p) = runs.contiguous(len, align) {
                assert_eq!(p % (1 << align), 0);
                let range = p..p + len;
                assert!(free[range.clone()].iter().all(|&b| b));
                free[range.clone()].fill(false);
                held.push(range);
            } else {
                assert!(!(0..=N - len)
                    .step_by(1 << align)
                    .any(|p| free[p..p + len].iter().all(|&b| b)));
            }
        }
        for range in held {
            runs.insert(range);
        }
        assert_eq!(runs.take(12), Some(0));
        assert_eq!(runs.take(0), None);
    }

    #[test]
    fn fragmented_refill_uses_every_leaf_and_returns_the_whole_batch() {
        let mut words = [0; Runs::words(2048)];
        let runs = Runs::new(0, 2048, &mut words);
        for page in (0..2048).step_by(64) {
            runs.put(page, 0);
        }
        let mut batch = [0; 32];
        assert_eq!(runs.refill(&mut batch), 32);
        assert_eq!(runs.take(0), None);
        batch.sort_unstable();
        assert_eq!(batch, core::array::from_fn(|i| (64 * i) as u32));
        assert!(runs.release(&batch));
        assert!(!runs.release(&batch));
        for i in 0..32 {
            runs.insert(64 * i + 1..64 * (i + 1));
        }
        assert!(!runs.release(&batch));
        assert_eq!(runs.take(11), Some(0));
        assert_eq!(runs.take(0), None);
    }

    #[test]
    fn batches_race_single_and_contiguous_claims() {
        use std::sync::atomic::{AtomicBool, Ordering::AcqRel};
        let mut words = [0; Runs::words(256)];
        let runs = Runs::new(0, 256, &mut words);
        let live = [const { AtomicBool::new(false) }; 256];
        runs.insert(0..256);
        std::thread::scope(|scope| {
            for cpu in 0..8 {
                let (runs, live) = (&runs, &live);
                scope.spawn(move || {
                    for i in 0..1000 {
                        let mut batch = [0; 32];
                        let n = match (cpu + i) % 4 {
                            0 | 1 => {
                                let Some(p) = runs.take(0) else { continue };
                                batch[0] = p as u32;
                                1
                            }
                            2 => {
                                let Some(p) = runs.contiguous(3, 2) else {
                                    continue;
                                };
                                assert_eq!(p % 4, 0);
                                for j in 0..3 {
                                    batch[j] = (p + j) as u32;
                                }
                                3
                            }
                            _ => {
                                let n = runs.refill(&mut batch);
                                if n == 0 {
                                    continue;
                                }
                                n
                            }
                        };
                        for &p in &batch[..n] {
                            assert!(!live[p as usize].swap(true, AcqRel));
                        }
                        for &p in &batch[..n] {
                            assert!(live[p as usize].swap(false, AcqRel));
                        }
                        assert!(runs.release(&batch[..n]));
                    }
                });
            }
        });
        assert_eq!(runs.take(8), Some(0));
        assert_eq!(runs.take(0), None);
    }

    #[test]
    fn concurrent_claims_on_the_last_run() {
        let mut store = [0; Runs::words(256)];
        let runs = Runs::new(0, 256, &mut store);
        let barrier = Barrier::new(8);
        let misses = AtomicUsize::new(0);
        runs.insert(0..128);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..64 {
                        barrier.wait();
                        let claims = [(); 8].map(|_| runs.take(1));
                        barrier.wait();
                        for claim in claims {
                            if let Some(p) = claim {
                                runs.put(p, 1);
                            } else {
                                misses.fetch_add(1, Relaxed);
                            }
                        }
                    }
                });
            }
        });
        assert_eq!(misses.load(Relaxed), 0);
        assert_eq!(runs.take(7), Some(0));
        assert_eq!(runs.take(0), None);
    }
}
