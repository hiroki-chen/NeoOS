//! Page-aligned, nonempty, disjoint half-open ranges keyed by their start.
//! A tree lookup costs O(log n). Edits use a cursor and check at most the two
//! neighboring boundaries, without rescanning or shifting unrelated VMAs.

use super::{Arena, ArenaFlags};
use alloc::collections::{btree_map::CursorMut, BTreeMap};
use core::ops::{Bound::Included, Range};

/// A private VMA can remember one interval with no translations or pending
/// faults. Splits copy the hint. Intersect it with each surviving piece
/// before a join, the only operation that can expand a piece again.
pub(super) fn join_untouched(
    left: &Range<u64>,
    left_area: &Range<u64>,
    right: &Range<u64>,
    right_area: &Range<u64>,
) -> Range<u64> {
    let a = left.start.max(left_area.start)..left.end.min(left_area.end);
    let b = right.start.max(right_area.start)..right.end.min(right_area.end);
    if !a.is_empty() && !b.is_empty() && a.end == b.start {
        a.start..b.end
    } else if b.end.saturating_sub(b.start) > a.end.saturating_sub(a.start) {
        b
    } else if !a.is_empty() {
        a
    } else {
        0..0
    }
}

#[derive(Clone, Default)]
pub(super) struct Areas(BTreeMap<u64, Arena>);

impl Areas {
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Arena> {
        self.0.values()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn find(&self, addr: u64) -> Option<&Arena> {
        let (_, area) = self.0.range(..=addr).next_back()?;
        (addr < area.range.end).then_some(area)
    }

    pub fn find_mut(&mut self, addr: u64) -> Option<&mut Arena> {
        let (_, area) = self.0.range_mut(..=addr).next_back()?;
        (addr < area.range.end).then_some(area)
    }

    pub fn overlapping(&self, range: Range<u64>) -> impl Iterator<Item = &Arena> {
        let first = self
            .find(range.start)
            .map_or(range.start, |a| a.range.start);
        let end = if range.is_empty() { first } else { range.end };
        self.0.range(first..end).map(|(_, a)| a)
    }

    pub fn is_free(&self, range: Range<u64>) -> bool {
        let cursor = self.0.lower_bound(Included(&range.start));
        cursor
            .peek_prev()
            .is_none_or(|(_, a)| a.range.end <= range.start)
            && cursor.peek_next().is_none_or(|(&k, _)| k >= range.end)
    }

    pub fn insert(&mut self, mut area: Arena, map: impl FnOnce(&Arena)) {
        assert!(!area.range.is_empty());
        let mut cursor = self.0.lower_bound_mut(Included(&area.range.start));
        let left = cursor.peek_prev().is_some_and(|(_, prev)| {
            assert!(prev.range.end <= area.range.start, "overlapping VMA");
            prev.can_join(&area)
        });
        let right = cursor.peek_next().is_some_and(|(_, next)| {
            assert!(area.range.end <= next.range.start, "overlapping VMA");
            area.can_join(next)
        });

        // Only the new pages need PTEs. Adjacent mappings retain their data.
        map(&area);
        if right {
            let (_, next) = cursor.remove_next().unwrap();
            area.append(&next);
        }
        if left {
            cursor.peek_prev().unwrap().1.append(&area);
        } else {
            // Also handles prepending: the new start is the new tree key.
            cursor.insert_before(area.range.start, area).unwrap();
        }
    }

    /// Change only the metadata after validating coverage and updating PTEs.
    /// Record the two cut points, then visit each affected boundary once.
    pub fn protect(&mut self, range: Range<u64>, flags: ArenaFlags) {
        self.split_at(range.start);
        self.split_at(range.end);
        let mut cursor = self.0.lower_bound_mut(Included(&range.start));
        while let Some((&start, area)) = cursor.peek_next() {
            if start >= range.end {
                break;
            }
            area.flags = flags.clone();
            if !join_next(&mut cursor) {
                cursor.next();
            }
        }
        join_next(&mut cursor);
    }

    fn split_at(&mut self, addr: u64) {
        let mut cursor = self.0.lower_bound_mut(Included(&addr));
        if let Some((_, prev)) = cursor.peek_prev() {
            if addr < prev.range.end {
                let mut tail = prev.clone();
                tail.range.start = addr;
                prev.range.end = addr;
                cursor.insert_after(addr, tail).unwrap();
            }
        }
    }

    pub fn remove(&mut self, range: Range<u64>, mut unmap: impl FnMut(&Arena, Range<u64>)) {
        if range.is_empty() {
            return;
        }
        let mut cursor = self.0.lower_bound_mut(Included(&range.start));
        if let Some((_, prev)) = cursor.peek_prev() {
            if prev.range.end > range.start {
                unmap(prev, range.start..range.end.min(prev.range.end));
                // Cutting a hole is the only case needing a cloned callback.
                let tail = (prev.range.end > range.end).then(|| prev.clone());
                prev.range.end = range.start;
                if let Some(mut tail) = tail {
                    tail.range.start = range.end;
                    cursor.insert_after(range.end, tail).unwrap();
                }
            }
        }
        while cursor.peek_next().is_some_and(|(&k, _)| k < range.end) {
            let (start, mut area) = cursor.remove_next().unwrap();
            unmap(&area, start..range.end.min(area.range.end));
            if area.range.end > range.end {
                area.range.start = range.end;
                cursor.insert_after(range.end, area).unwrap();
                break;
            }
        }
        // A hole normally remains here. Never join across it.
        join_next(&mut cursor);
    }
}

fn join_next(cursor: &mut CursorMut<'_, u64, Arena>) -> bool {
    let view = cursor.as_cursor();
    let (Some((_, left)), Some((_, right))) = (view.peek_prev(), view.peek_next()) else {
        return false;
    };
    if !left.can_join(right) {
        return false;
    }
    let (_, right) = cursor.remove_next().unwrap();
    cursor.peek_prev().unwrap().1.append(&right);
    true
}
