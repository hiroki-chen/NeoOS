//! Bulk-load sorted catalog, extent-reference and object-map records.
//! APFS stores keys forward from the end of the table of contents and values
//! backward from the node end (before the 40-byte footer on the root).
use super::meta::{BTreeFlags, BTreeNodeFlags, ObjectTypeFlags, ObjectTypes, BLOCK_SIZE};
use crate::{
    error::{Errno, KResult},
    utils::calc_fletcher64,
};
use alloc::{vec, vec::Vec};

type Record = (Vec<u8>, Vec<u8>);
type Block = (u64, Vec<u8>);
const HEADER: usize = 56;
const FOOTER: usize = 40;
const BODY: usize = BLOCK_SIZE - HEADER;

struct Layout {
    xid: u64,
    subtype: u32,
    physical: bool,
    fixed: Option<(usize, usize)>,
    count: usize,
    longest: (usize, usize),
}

impl Layout {
    fn table(&self, level: u16, count: usize) -> usize {
        match self.fixed {
            // Fixed nodes preallocate a full table even on a partly filled
            // root. Each index value is an OID, regardless of the leaf type.
            Some((key, value)) => 4 * (BODY / (key + if level == 0 { value } else { 8 } + 4)),
            None => 8 * count.max(1),
        }
    }

    fn fit(&self, records: &[Record], level: u16, root: bool) -> usize {
        let limit = BODY - if root { FOOTER } else { 0 };
        let mut used = 0;
        for (i, (key, val)) in records.iter().enumerate() {
            let table = self.table(level, i + 1);
            used += key.len() + val.len();
            if used + table > limit || (self.fixed.is_some() && (i + 1) * 4 > table) {
                return i;
            }
        }
        records.len()
    }

    fn node(
        &self,
        oid: u64,
        level: u16,
        records: &[Record],
        total: Option<usize>,
    ) -> KResult<Block> {
        let mut buf = vec![0u8; BLOCK_SIZE];
        let root = total.is_some();
        let mut node_type = if root {
            ObjectTypes::OBJECT_TYPE_BTREE
        } else {
            ObjectTypes::OBJECT_TYPE_BTREE_NODE
        }
        .bits() as u32;
        let mut flags = BTreeNodeFlags::empty();
        let mut tree_flags = BTreeFlags::empty();
        if self.physical {
            node_type |= ObjectTypeFlags::OBJ_PHYSICAL.bits();
            tree_flags |= BTreeFlags::BTREE_PHYSICAL;
        }
        if root {
            flags |= BTreeNodeFlags::BTNODE_ROOT;
        }
        if level == 0 {
            flags |= BTreeNodeFlags::BTNODE_LEAF;
        }
        if self.fixed.is_some() {
            flags |= BTreeNodeFlags::BTNODE_FIXED_KV_SIZE;
        } else {
            tree_flags |= BTreeFlags::BTREE_KV_NONALIGNED;
        }
        buf[8..16].copy_from_slice(&oid.to_le_bytes());
        buf[16..24].copy_from_slice(&self.xid.to_le_bytes());
        buf[24..28].copy_from_slice(&node_type.to_le_bytes());
        buf[28..32].copy_from_slice(&self.subtype.to_le_bytes());
        buf[32..34].copy_from_slice(&flags.bits().to_le_bytes());
        buf[34..36].copy_from_slice(&level.to_le_bytes());
        buf[36..40].copy_from_slice(&(records.len() as u32).to_le_bytes());
        let table = self.table(level, records.len());
        let end = BLOCK_SIZE - if root { FOOTER } else { 0 };
        let mut key_pos = HEADER + table;
        let mut val_pos = end;
        let mut toc = HEADER;
        for (key, val) in records {
            val_pos -= val.len();
            let mut field = |n: usize| {
                buf[toc..toc + 2].copy_from_slice(&(n as u16).to_le_bytes());
                toc += 2;
            };
            field(key_pos - HEADER - table);
            if self.fixed.is_none() {
                field(key.len());
            }
            field(end - val_pos);
            if self.fixed.is_none() {
                field(val.len());
            }
            buf[key_pos..key_pos + key.len()].copy_from_slice(key);
            key_pos += key.len();
            buf[val_pos..val_pos + val.len()].copy_from_slice(val);
        }
        // Table, contiguous free space, then two empty free lists.
        for (dst, n) in buf[40..HEADER].chunks_exact_mut(2).zip([
            0,
            table,
            key_pos - HEADER - table,
            val_pos - key_pos,
            0xffff,
            0,
            0xffff,
            0,
        ]) {
            dst.copy_from_slice(&(n as u16).to_le_bytes());
        }
        if let Some(nodes) = total {
            let (k, v) = self.fixed.unwrap_or_default();
            for (dst, n) in buf[end..end + 24].chunks_exact_mut(4).zip([
                tree_flags.bits(),
                BLOCK_SIZE as u32,
                k as u32,
                v as u32,
                self.longest.0 as u32,
                self.longest.1 as u32,
            ]) {
                dst.copy_from_slice(&n.to_le_bytes());
            }
            buf[end + 24..end + 32].copy_from_slice(&(self.count as u64).to_le_bytes());
            buf[end + 32..].copy_from_slice(&(nodes as u64).to_le_bytes());
        }
        let checksum = calc_fletcher64(&buf[8..])?;
        buf[..8].copy_from_slice(&checksum.to_le_bytes());
        Ok((oid, buf))
    }
}

/// The caller supplies the tree's comparison order and reserves root_id.
/// Allocate all other OIDs consecutively, returning the root last.
pub(super) fn tree(
    mut items: Vec<Record>,
    xid: u64,
    root_id: u64,
    next_id: &mut u64,
    subtype: u32,
    physical: bool,
    fixed: Option<(usize, usize)>,
) -> KResult<Vec<Block>> {
    if fixed.is_some_and(|sizes| sizes != (16, 16)) || root_id == 0 || xid == 0 {
        return Err(Errno::EINVAL);
    }
    let mut longest = fixed.unwrap_or_default();
    for (key, value) in &items {
        if key.is_empty()
            || value.is_empty()
            || fixed.is_some_and(|s| s != (key.len(), value.len()))
        {
            return Err(Errno::EINVAL);
        }
        if key.len() > BODY || value.len() > BODY {
            return Err(Errno::ENOSPC);
        }
        longest.0 = longest.0.max(key.len());
        longest.1 = longest.1.max(value.len());
    }
    let layout = Layout {
        xid,
        subtype,
        physical,
        fixed,
        count: items.len(),
        longest,
    };
    let mut level = 0;
    let mut blocks = Vec::new();
    let mut next = *next_id;
    while layout.fit(&items, level, true) < items.len() {
        let mut parents = Vec::new();
        let mut remaining = items.as_slice();
        while !remaining.is_empty() {
            let n = layout.fit(remaining, level, false);
            if n == 0 {
                return Err(Errno::ENOSPC);
            }
            if next == root_id || next == 0 {
                return Err(Errno::EINVAL);
            }
            let (chunk, rest) = remaining.split_at(n);
            blocks.push(layout.node(next, level, chunk, None)?);
            parents.push((chunk[0].0.clone(), next.to_le_bytes().to_vec()));
            next = next.checked_add(1).ok_or(Errno::EOVERFLOW)?;
            remaining = rest;
        }
        if level != 0 && parents.len() == items.len() {
            return Err(Errno::ENOSPC);
        }
        items = parents;
        level += 1;
    }
    blocks.push(layout.node(root_id, level, &items, Some(blocks.len() + 1))?);
    *next_id = next;
    Ok(blocks)
}
