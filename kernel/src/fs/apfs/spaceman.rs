//! Keep a generation of immutable chunk bitmaps and their free runs. An
//! unchanged chunk retains its physical address, transaction ID and counts.
//! The two possible addresses for a block are selected independently:
//! alternating the entire internal pool by XID would overwrite reused blocks.
use super::*;
use core::ops::Range;

pub(super) struct Chunk {
    xid: u64,
    addr: u64,
    available: u32,
    bits: Vec<u8>,
    runs: Vec<Range<u64>>,
}

impl Chunk {
    pub(super) fn new(layout: &Layout, i: usize, xid: u64, addr: u64, bits: Vec<u8>) -> Self {
        let start = i as u64 * BLOCKS_PER_CHUNK;
        let end = layout.blocks.min(start + BLOCKS_PER_CHUNK);
        let used = bits.iter().map(|b| b.count_ones()).sum::<u32>();
        let mut pos = layout.data_start().max(start);
        let mut runs = Vec::new();
        // Scan one machine word at a time, skipping whole occupied or
        // free words. Keep only ranges in the file allocation pool.
        while pos < end {
            let bit = (pos - start) as usize;
            let word = u64_at(&bits, (bit / 64) * 8) >> (bit % 64);
            let span = (64 - bit % 64) as u64;
            if word & 1 != 0 {
                pos += span.min(word.trailing_ones() as u64);
            } else {
                let next = end.min(pos + span.min(word.trailing_zeros() as u64));
                extend_run(&mut runs, pos..next);
                pos = next;
            }
        }
        Self {
            xid,
            addr,
            available: (end - start) as u32 - used,
            bits,
            runs,
        }
    }
}

fn extend_run(runs: &mut Vec<Range<u64>>, run: Range<u64>) {
    if let Some(last) = runs.last_mut() {
        if last.end == run.start {
            last.end = run.end;
            return;
        }
    }
    runs.push(run);
}

pub(super) struct SpaceMap {
    pub(super) xid: u64,
    pub(super) base: u64,
    pub(super) chunks: Vec<Arc<Chunk>>,
    pub(super) cibs: Vec<u64>,
    pub(super) free: u64,
}

impl SpaceMap {
    pub(super) fn allocator(&self) -> FreeSpace {
        let mut runs = Vec::new();
        for chunk in &self.chunks {
            for run in &chunk.runs {
                extend_run(&mut runs, run.clone());
            }
        }
        runs.reverse();
        FreeSpace(runs)
    }

    pub(super) fn slots(&self) -> Vec<u64> {
        let bits = &self.chunks[0].bits;
        (CHECKPOINT_END..CHECKPOINT_END + 2 * SLOT_BLOCKS)
            .rev()
            .filter(|&addr| {
                (addr - CHECKPOINT_END) % SLOT_BLOCKS >= 5
                    && bits[addr as usize / 8] & (1 << (addr % 8)) == 0
            })
            .collect()
    }
}

impl Layout {
    pub(super) fn valid_slot(&self, addr: u64, index: u64) -> bool {
        addr == IP_BASE + index || addr == IP_BASE + self.chunks + self.cibs + index
    }

    fn destination(&self, index: u64, old: u64) -> u64 {
        let preferred = self.ip_start + index;
        if old != preferred {
            preferred
        } else if preferred == IP_BASE + index {
            preferred + self.chunks + self.cibs
        } else {
            preferred - self.chunks - self.cibs
        }
    }
}

/// Only touched chunks get a mutable copy. Reject attempts to free an
/// already-free block or claim an allocated block before writing any I/O.
struct Edits<'a> {
    previous: &'a SpaceMap,
    blocks: u64,
    bits: Vec<Option<Vec<u8>>>,
}

impl Edits<'_> {
    fn change(&mut self, mut start: u64, end: u64, allocate: bool) -> KResult<()> {
        check(start < end && end <= self.blocks)?;
        while start < end {
            let i = (start / BLOCKS_PER_CHUNK) as usize;
            let bits = self.bits[i].get_or_insert_with(|| self.previous.chunks[i].bits.clone());
            let index = (start % BLOCKS_PER_CHUNK) as usize;
            let width = (end - start).min(8 - start % 8);
            let mask = (((1u16 << width) - 1) << (index % 8)) as u8;
            let byte = &mut bits[index / 8];
            check(*byte & mask == if allocate { 0 } else { mask })?;
            *byte ^= mask;
            start += width;
        }
        Ok(())
    }

    fn forks(
        &mut self,
        from: &meta::FileExtentMap,
        to: &meta::FileExtentMap,
        changes: &BTreeSet<u64>,
        allocate: bool,
    ) -> KResult<()> {
        for &id in changes {
            let key = |logical_addr| meta::JFileExtentKey {
                hdr: meta::JKey {
                    obj_id_and_type: id | ((meta::APFS_TYPE_FILE_EXTENT as u64) << 60),
                },
                logical_addr,
            };
            // A small write can split a multi-GiB extent. Walk the two
            // ordered streams together and skip physically identical
            // subranges even if neither extent boundary stayed the same.
            let mut other = to.range(key(0)..=key(u64::MAX)).peekable();
            for (k, extent) in from.range(key(0)..=key(u64::MAX)) {
                let first = k.logical_addr / B as u64;
                let end = first + extent.block_len() as u64;
                let physical = |at| extent.phys_block_num + (at - first);
                let mut cursor = first;
                while let Some((right, mapping)) = other.peek() {
                    let start = right.logical_addr / B as u64;
                    if start >= end {
                        break;
                    }
                    let last = start + mapping.block_len() as u64;
                    let overlap = start.max(first);
                    if last > overlap
                        && physical(overlap) == mapping.phys_block_num + (overlap - start)
                    {
                        if cursor < overlap {
                            self.change(physical(cursor), physical(overlap), allocate)?;
                        }
                        cursor = end.min(last);
                    }
                    if last > end {
                        break;
                    }
                    other.next();
                }
                if cursor < end {
                    self.change(physical(cursor), physical(end), allocate)?;
                }
            }
        }
        Ok(())
    }
}

impl Image {
    fn changed_chunks(
        &self,
        previous: &SpaceMap,
        trees: &pack::Trees,
        snapshot: &Snapshot,
        changes: &BTreeSet<u64>,
    ) -> KResult<Vec<Option<Vec<u8>>>> {
        let mut edits = Edits {
            previous,
            blocks: self.layout.blocks,
            bits: vec![None; previous.chunks.len()],
        };
        edits.change(previous.base, previous.base + 5, false)?;
        let retained: BTreeSet<_> = self
            .index
            .nodes()
            .filter(|n| n.xid() < self.layout.xid)
            .map(|n| n.addr)
            .collect();
        for node in trees.nodes().filter(|n| !retained.contains(&n.addr)) {
            edits.change(node.addr, node.addr + 1, false)?;
        }
        let old = &snapshot.base.file_extent_map;
        edits.forks(old, &self.extents, changes, false)?;
        edits.forks(&self.extents, old, changes, true)?;
        edits.change(self.layout.meta_start, self.next, true)?;
        for node in self.index.nodes().filter(|n| n.xid() == self.layout.xid) {
            edits.change(node.addr, node.addr + 1, true)?;
        }
        Ok(edits.bits)
    }

    fn full_allocation(&self) -> Vec<u8> {
        let layout = &self.layout;
        let mut bitmap = vec![0; B * layout.chunks as usize];
        mark(&mut bitmap, 0, CHECKPOINT_END);
        mark(&mut bitmap, IP_BITMAP, IP_BASE + layout.pool_blocks);
        mark(&mut bitmap, layout.meta_start, self.next);
        for node in self.index.nodes() {
            mark(&mut bitmap, node.addr, node.addr + 1);
        }
        for extent in self.extents.values() {
            let start = extent.phys_block_num;
            mark(&mut bitmap, start, start + extent.block_len() as u64);
        }
        bitmap
    }

    pub(super) fn spaceman(
        &mut self,
        sm: &mut [u8],
        previous: Option<&SpaceMap>,
        delta: Option<(&pack::Trees, &Snapshot)>,
    ) -> KResult<SpaceMap> {
        let layout = &self.layout;
        let xid = layout.xid;
        let edits =
            delta.and_then(|(trees, snapshot)| Some((trees, snapshot, snapshot.changes.as_ref()?)));
        let updates = match (previous, edits) {
            (Some(old), Some((trees, snapshot, changes))) => {
                self.changed_chunks(old, trees, snapshot, changes)?
            }
            _ => self
                .full_allocation()
                .chunks_exact(B)
                .map(|b| Some(b.to_vec()))
                .collect(),
        };
        let mut next = SpaceMap {
            xid,
            base: layout.meta_start,
            chunks: Vec::new(),
            cibs: Vec::new(),
            free: 0,
        };
        let mut ip = vec![0; B];
        for (i, update) in updates.into_iter().enumerate() {
            let old = previous.map(|index| &index.chunks[i]);
            let chunk = if let Some(old) =
                old.filter(|old| update.as_ref().is_none_or(|v| v == &old.bits))
            {
                old.clone()
            } else {
                let bits = update.ok_or(Errno::EINVAL)?;
                let addr = if bits.iter().all(|&v| v == 0) {
                    0
                } else {
                    let addr = layout.destination(i as u64, old.map_or(0, |chunk| chunk.addr));
                    self.metadata.push((addr, bits.clone()));
                    addr
                };
                Arc::new(Chunk::new(layout, i, xid, addr, bits))
            };
            if chunk.addr != 0 {
                mark(&mut ip, chunk.addr - IP_BASE, chunk.addr - IP_BASE + 1);
            }
            next.free += chunk.available as u64;
            next.chunks.push(chunk);
        }
        #[cfg(test)]
        {
            let full = self.full_allocation();
            for (i, chunk) in next.chunks.iter().enumerate() {
                assert!(
                    chunk.bits == full[i * B..(i + 1) * B],
                    "incremental bitmap differs in chunk {i}"
                );
            }
        }
        for (i, group) in next.chunks.chunks(CHUNKS_PER_CIB as usize).enumerate() {
            let old = previous.map_or(0, |index| index.cibs[i]);
            let addr = if group.iter().all(|chunk| chunk.xid != xid) {
                old
            } else {
                let addr = layout.destination(layout.chunks + i as u64, old);
                let mut cib = vec![0; B];
                set32(&mut cib, 24, 0x4000_0007);
                set32(&mut cib, 32, i as u32);
                set32(&mut cib, 36, group.len() as u32);
                for (j, chunk) in group.iter().enumerate() {
                    let start = (i as u64 * CHUNKS_PER_CIB + j as u64) * BLOCKS_PER_CHUNK;
                    let pos = 40 + j * 32;
                    set64(&mut cib, pos, chunk.xid);
                    set64(&mut cib, pos + 8, start);
                    set32(
                        &mut cib,
                        pos + 16,
                        (layout.blocks - start).min(BLOCKS_PER_CHUNK) as u32,
                    );
                    set32(&mut cib, pos + 20, chunk.available);
                    set64(&mut cib, pos + 24, chunk.addr);
                }
                seal(&mut cib, addr, xid)?;
                self.metadata.push((addr, cib));
                addr
            };
            next.cibs.push(addr);
            mark(&mut ip, addr - IP_BASE, addr - IP_BASE + 1);
            set64(sm, 384 + 8 * i, addr);
        }
        let current = ((xid - 1) % 16) as u16;
        let previous = (current + 15) % 16;
        self.metadata.push((IP_BITMAP + current as u64, ip));
        set64(sm, 72, next.free);
        set16(sm, 320, (current + 1) % 16);
        set16(sm, 322, previous);
        set64(sm, 336, xid);
        set16(sm, 344, current);
        for i in 0u16..16 {
            set16(
                sm,
                352 + 2 * i as usize,
                if i == current || i == previous {
                    u16::MAX
                } else {
                    (i + 1) % 16
                },
            );
        }
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(xid: u64, last: u64) -> Image {
        let layout = Layout::new((MAX_CONTAINER / B) as u64, xid).unwrap();
        let mut image = Image::new(layout, FreeSpace(Vec::new()), 0x464, 16);
        for (id, block) in [(30, BLOCKS_PER_CHUNK + 1), (31, last)] {
            image.extents.insert(
                meta::JFileExtentKey {
                    hdr: meta::JKey {
                        obj_id_and_type: id,
                    },
                    logical_addr: 0,
                },
                meta::JFileExtentVal {
                    len_and_flags: B as u64,
                    phys_block_num: block,
                    crypto_id: 0,
                },
            );
        }
        image
    }

    #[test]
    fn retained_chunk_and_cib_are_never_rewritten_after_an_even_number_of_cuts() {
        let high = CHUNKS_PER_CIB * BLOCKS_PER_CHUNK + 16;
        let mut sm = vec![0; B];
        let mut first = image(2, high);
        let mut previous = first.spaceman(&mut sm, None, None).unwrap();
        let retained = previous.chunks[1].addr;
        let mut last = high;
        for xid in 3..=40 {
            if xid % 3 == 2 {
                last += 1;
            }
            let mut next = image(xid, last);
            let current = next.spaceman(&mut sm, Some(&previous), None).unwrap();
            let high_index = CHUNKS_PER_CIB as usize;
            let dirty = xid % 3 == 2;
            assert_eq!(current.cibs[1] != previous.cibs[1], dirty);
            assert_eq!(
                current.chunks[high_index].addr != previous.chunks[high_index].addr,
                dirty
            );
            assert_eq!(current.chunks[1].addr, retained);
            assert_eq!(current.chunks[1].xid, 2);
            assert_eq!(current.free, previous.free);
            assert_eq!(next.metadata.len(), if dirty { 5 } else { 3 });
            for (block, _) in next.metadata {
                assert!(!previous.cibs.contains(&block));
                assert!(!previous.chunks.iter().any(|c| c.addr == block));
            }
            previous = current;
        }
    }
}
