//! Host tests for the actual VMA index, with flags standing in for the backing
//! callbacks. Run with rustc --edition=2021 --test tools/vma.rs -o /tmp/vma-test.
#![feature(btree_cursors)]

extern crate alloc;

#[path = "../kernel/src/mm/areas.rs"]
mod areas;

use areas::Areas;
use std::{cell::Cell, ops::Range};

type ArenaFlags = u8;

#[derive(Clone, Debug, PartialEq)]
struct Arena {
    range: Range<u64>,
    flags: ArenaFlags,
}

thread_local!(static CHECKS: Cell<usize> = const { Cell::new(0) });

impl Arena {
    fn can_join(&self, right: &Self) -> bool {
        CHECKS.set(CHECKS.get() + 1);
        self.range.end == right.range.start && self.flags == right.flags
    }

    fn append(&mut self, right: &Self) {
        self.range.end = right.range.end;
    }
}

fn insert(areas: &mut Areas, range: Range<u64>, flags: ArenaFlags) {
    let new = Arena { range, flags };
    areas.insert(new.clone(), |mapped| assert_eq!(mapped, &new));
}

#[test]
fn untouched_joins_never_cover_a_faulted_page() {
    // A split can leave either hint extending beyond its current piece.
    // Try all subranges, including empty hints and disjoint fragments.
    for a in 0..=8 {
        for b in a..=8 {
            for c in 0..=8 {
                for d in c..=8 {
                    let left = a..b;
                    let right = c..d;
                    let joined = areas::join_untouched(&left, &(1..4), &right, &(4..7));
                    let valid = |x| {
                        (1..4).contains(&x) && left.contains(&x)
                            || (4..7).contains(&x) && right.contains(&x)
                    };
                    assert!(joined.clone().all(valid));
                    let mut longest = 0;
                    let mut run = 0;
                    for page in 1..7 {
                        run = if valid(page) { run + 1 } else { 0 };
                        longest = longest.max(run);
                    }
                    assert_eq!(joined.end - joined.start, longest);
                }
            }
        }
    }
}

#[test]
fn two_neighbors_only() {
    let mut areas = Areas::default();
    for i in 0..4096 {
        insert(&mut areas, 4 * i..4 * i + 1, 1);
    }
    let base = 2048 * 4;
    for i in [1, 3, 2] {
        // extend left, prepend right, bridge both
        CHECKS.set(0);
        insert(&mut areas, base + i..base + i + 1, 1);
        assert_eq!(CHECKS.get(), 2);
    }
    assert_eq!(areas.find(base).unwrap().range, base..base + 5);
    assert_eq!(areas.find_mut(base + 4).unwrap().range, base..base + 5);
    assert!(areas.find_mut(base + 5).is_none());
    CHECKS.set(0);
    areas.protect(base + 1..base + 3, 2);
    assert_eq!(CHECKS.get(), 2);
    CHECKS.set(0);
    areas.protect(base + 1..base + 3, 1);
    assert_eq!(CHECKS.get(), 2);
    assert_eq!(areas.find(base).unwrap().range, base..base + 5);
    CHECKS.set(0);
    areas.remove(base + 2..base + 3, |_, r| assert_eq!(r, base + 2..base + 3));
    assert_eq!(CHECKS.get(), 1);
    assert_eq!(areas.find(base).unwrap().range, base..base + 2);
    assert!(areas.find(base + 2).is_none());
    assert_eq!(areas.find(base + 3).unwrap().range, base + 3..base + 5);
    areas.remove(0..16384, |_, _| {});
    assert_eq!(areas.iter().count(), 0);
}

#[test]
fn overlap_rejected_before_mapping() {
    let mut areas = Areas::default();
    insert(&mut areas, 4..8, 1);
    for range in [0..5, 4..8, 5..6, 6..9, 1..10] {
        assert!(!areas.is_free(range.clone()));
        let mut mapped = false;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            areas.insert(Arena { range, flags: 2 }, |_| mapped = true);
        }));
        assert!(result.is_err() && !mapped);
    }
    assert!(areas.is_free(0..4) && areas.is_free(8..9));
}

#[test]
fn fragmented_ranges_match_page_model() {
    let mut areas = Areas::default();
    let mut pages = [0u8; 512];
    let mut seed = 923;
    let mut random = || {
        seed = (seed * 48271u64) % 2147483647;
        seed
    };
    for _ in 0..10_000 {
        let start = random() % pages.len() as u64;
        let end = (start + 1 + random() % 16).min(pages.len() as u64);
        let flags = (random() % 4) as u8;
        let range = start..end;
        let slice = &mut pages[start as usize..end as usize];
        assert_eq!(areas.is_free(range.clone()), slice.iter().all(|&p| p == 0));
        if flags != 0 && !slice.contains(&0) {
            areas.protect(range.clone(), flags);
        } else {
            areas.remove(range.clone(), |area, span| {
                assert!(span.start >= start && span.end <= end);
                for i in span {
                    assert_eq!(std::mem::take(&mut slice[(i - start) as usize]), area.flags);
                }
            });
            assert!(slice.iter().all(|&p| p == 0));
            if flags != 0 {
                insert(&mut areas, range.clone(), flags);
            }
        }
        slice.fill(flags);
        assert_eq!(areas.overlapping(range).count(), usize::from(flags != 0));
        assert_eq!(areas.find(start).map_or(0, |a| a.flags), flags);

        let mut model = [0; 512];
        let mut last = (0, 0);
        for area in areas.iter() {
            let Range { start, end } = area.range;
            assert!(last.0 <= start && start < end);
            assert_ne!(last, (start, area.flags), "missed merge");
            model[start as usize..end as usize].fill(area.flags);
            last = (end, area.flags);
        }
        assert_eq!(model, pages);
    }
    areas.clear();
    assert_eq!(areas.iter().count(), 0);
}
