//! Incremental CoW for the three mutable APFS B-trees. Keep the previous
//! node boundaries as fences, so an insertion near the first key does not
//! shift all following leaves. Never use a hash alone to reuse disk blocks.
use super::{Layout, Record, Records, BODY, FOOTER, HEADER};
use crate::error::{Errno, KResult};
use crate::fs::apfs::{meta, names, read_object, read_omap, Device};
use alloc::{
    collections::{BTreeSet, VecDeque},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::cmp::Ordering;

fn short(buf: &[u8], at: usize) -> usize {
    u16::from_le_bytes(buf[at..at + 2].try_into().unwrap()) as usize
}
fn word(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(buf[at..at + 4].try_into().unwrap())
}
fn long(buf: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(buf[at..at + 8].try_into().unwrap())
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Kind {
    Omap = 11,
    Catalog = 14,
    Extents = 15,
}

impl Kind {
    pub(crate) fn cmp(self, a: &[u8], b: &[u8]) -> Ordering {
        match self {
            Self::Extents => long(a, 0).cmp(&long(b, 0)),
            Self::Omap => (long(a, 0), long(a, 8)).cmp(&(long(b, 0), long(b, 8))),
            Self::Catalog => long(a, 0)
                .rotate_left(4)
                .cmp(&long(b, 0).rotate_left(4))
                .then_with(|| {
                    if a.len() == 8 || b.len() == 8 {
                        return a.len().cmp(&b.len());
                    }
                    match (long(a, 0) >> 60) as u8 {
                        meta::APFS_TYPE_DIR_REC => (word(a, 8) >> 10)
                            .cmp(&(word(b, 8) >> 10))
                            .then_with(|| a[12..].cmp(&b[12..])),
                        meta::APFS_TYPE_XATTR => a[8..].cmp(&b[8..]),
                        _ => long(a, 8).cmp(&long(b, 8)),
                    }
                }),
        }
    }
    fn layout(self, xid: u64, records: &[Record]) -> Layout {
        let fixed = (self == Self::Omap).then_some((16, 16));
        Layout {
            xid,
            subtype: self as u32,
            physical: self != Self::Catalog,
            fixed,
            count: records.len(),
            longest: records
                .iter()
                .fold(fixed.unwrap_or_default(), |(k, v), (key, value)| {
                    (k.max(key.len()), v.max(value.len()))
                }),
        }
    }
}

#[derive(Clone)]
pub(crate) struct Node {
    pub addr: u64,
    pub bytes: Arc<Vec<u8>>,
}
impl Node {
    pub fn oid(&self) -> u64 {
        long(&self.bytes, 8)
    }
    pub fn xid(&self) -> u64 {
        long(&self.bytes, 16)
    }
    fn count(&self) -> usize {
        word(&self.bytes, 36) as usize
    }
    fn level(&self) -> usize {
        short(&self.bytes, 34)
    }
    // Only canonical nodes from the NeoOS writer are admitted for reuse.
    fn record(&self, i: usize) -> KResult<Record<'_>> {
        let b = &self.bytes;
        let table = short(b, 42);
        let fixed = word(b, 28) == Kind::Omap as u32;
        let stride = if fixed { 4 } else { 8 };
        if (i + 1) * stride > table || table > BODY || short(b, 40) != 0 {
            return Err(Errno::EINVAL);
        }
        let at = HEADER + i * stride;
        let key = HEADER + table + short(b, at);
        let (len, offset, n) = if fixed {
            (16, short(b, at + 2), if self.level() == 0 { 16 } else { 8 })
        } else {
            (short(b, at + 2), short(b, at + 4), short(b, at + 6))
        };
        let end = b.len() - if short(b, 32) & 1 != 0 { FOOTER } else { 0 };
        let start = end.checked_sub(offset).ok_or(Errno::EINVAL)?;
        if len < 8 || key + len > start || n > offset || n == 0 {
            return Err(Errno::EINVAL);
        }
        let key = &b[key..key + len];
        if word(b, 28) == Kind::Catalog as u32
            && len != 8
            && len < 16
            && !((long(key, 0) >> 60) as u8 == meta::APFS_TYPE_DIR_REC && len >= 14)
        {
            return Err(Errno::EINVAL);
        }
        Ok((key, &b[start..start + n]))
    }

    fn same(&self, records: &[Record]) -> bool {
        self.count() == records.len()
            && records
                .iter()
                .enumerate()
                .all(|(i, pair)| self.record(i).as_ref() == Ok(pair))
    }
}

#[derive(Default)]
pub(crate) struct Tree {
    levels: Vec<Vec<Node>>,
}
impl Tree {
    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.levels.iter().flatten()
    }
    pub fn root(&self) -> u64 {
        self.levels.last().unwrap()[0].addr
    }

    fn load(
        dev: &Arc<dyn Device>,
        kind: Kind,
        root: u64,
        omap: Option<&meta::ObjectMap>,
        xid: u64,
        blocks: u64,
    ) -> KResult<Self> {
        let mut tree = Self::default();
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::from([(root, None)]);
        while let Some((id, parent)) = queue.pop_front() {
            let (addr, version) = match omap {
                Some(map) => {
                    let (key, value) = map
                        .range(
                            ..=meta::ObjectMapKey {
                                ok_oid: id,
                                ok_xid: xid,
                            },
                        )
                        .next_back()
                        .ok_or(Errno::EINVAL)?;
                    if key.ok_oid != id
                        || value.ov_size != meta::BLOCK_SIZE as u32
                        || value.ov_flags != 0
                    {
                        return Err(Errno::EINVAL);
                    }
                    (value.ov_paddr, Some(key.ok_xid))
                }
                None => (id, None),
            };
            if addr >= blocks || !seen.insert(addr) {
                return Err(Errno::EINVAL);
            }
            let node = Node {
                addr,
                bytes: Arc::new(read_object(dev, addr)?),
            };
            let level = node.level();
            let flags = short(&node.bytes, 32);
            if node.oid() != id
                || node.xid() > xid
                || version.is_some_and(|x| x != node.xid())
                || word(&node.bytes, 28) != kind as u32
                || level > 16
                || parent.is_some_and(|p| p != level + 1)
                || (flags & 1 != 0) != parent.is_none()
                || (flags & 2 != 0) != (level == 0)
                || (flags & 4 != 0) != (kind == Kind::Omap)
                || (node.count() == 0 && (parent.is_some() || level != 0))
            {
                return Err(Errno::EINVAL);
            }
            if parent.is_none() {
                tree.levels.resize_with(level + 1, Vec::new);
            }
            for i in 0..node.count() {
                let (_, value) = node.record(i)?;
                if level > 0 {
                    if value.len() != 8 {
                        return Err(Errno::EINVAL);
                    }
                    queue.push_back((long(value, 0), Some(level)));
                }
            }
            tree.levels[level].push(node);
        }
        if omap.is_some_and(|map| map.len() != seen.len()) {
            return Err(Errno::EINVAL);
        }
        Ok(tree)
    }

    /// Compute the size after compaction without allocating or sealing
    /// any nodes. This also lets a shrinking catalog migrate out of the pool.
    pub fn packed_size(input: &[Record]) -> KResult<usize> {
        let mut level_keys;
        let mut records = input;
        let layout = Kind::Catalog.layout(1, records);
        let mut total = 1;
        let mut level = 0;
        while layout.fit(records, level, true) < records.len() {
            let mut parents = Vec::new();
            let mut rest = records;
            while !rest.is_empty() {
                let n = layout.fit(rest, level, false);
                if n == 0 {
                    return Err(Errno::ENOSPC);
                }
                parents.push((rest[0].0, &[0u8; 8][..]));
                rest = &rest[n..];
            }
            if level > 0 && parents.len() >= records.len() {
                return Err(Errno::ENOSPC);
            }
            total += parents.len();
            level_keys = parents;
            records = &level_keys;
            level += 1;
        }
        Ok(total)
    }

    /// Match runs at each level against the last published tree. A changed
    /// virtual node keeps its OID and gets a new OMAP version. Changed
    /// physical nodes propagate their new addresses into the parent.
    pub fn update(
        &self,
        input: &[Record],
        kind: Kind,
        xid: u64,
        next_oid: &mut u64,
        mut alloc: impl FnMut() -> KResult<u64>,
    ) -> KResult<Self> {
        let mut items;
        let mut slices;
        let mut records = input;
        let layout = kind.layout(xid, records);
        let mut tree = Self::default();
        let mut count = 1;
        loop {
            let level = tree.levels.len();
            if level > 16 {
                return Err(Errno::ENOSPC);
            }
            if layout.fit(records, level as u16, true) == records.len() {
                // The catalog reader resolves children at the root XID.
                let addr = alloc()?;
                let id = if layout.physical {
                    addr
                } else {
                    super::super::checkpoint::ROOT_TREE
                };
                let (_, bytes) = layout.node(id, level as u16, records, Some(count))?;
                tree.levels.push(vec![Node {
                    addr,
                    bytes: Arc::new(bytes),
                }]);
                break;
            }
            let old = self
                .levels
                .get(level)
                .filter(|_| level + 1 < self.levels.len())
                .map_or(&[][..], |nodes| nodes.as_slice());
            let mut parents = Records::default();
            let mut nodes = Vec::new();
            let mut rest = records;
            for i in 0..old.len().max(1) {
                if rest.is_empty() {
                    break;
                }
                let limit = if let Some(next) = old.get(i + 1) {
                    let fence = next.record(0)?.0;
                    rest.partition_point(|(key, _)| kind.cmp(key, fence).is_lt())
                } else {
                    rest.len()
                };
                let (mut run, remaining) = rest.split_at(limit);
                rest = remaining;
                let mut candidate = old.get(i);
                while !run.is_empty() {
                    let n = layout.fit(run, level as u16, false);
                    if n == 0 {
                        return Err(Errno::ENOSPC);
                    }
                    let (chunk, tail) = run.split_at(n);
                    let node = if let Some(prev) = candidate.filter(|prev| prev.same(chunk)) {
                        prev.clone()
                    } else {
                        let addr = alloc()?;
                        let id = if layout.physical {
                            addr
                        } else if let Some(prev) = candidate {
                            prev.oid()
                        } else {
                            let id = *next_oid;
                            *next_oid = next_oid.checked_add(1).ok_or(Errno::EOVERFLOW)?;
                            id
                        };
                        let (_, bytes) = layout.node(id, level as u16, chunk, None)?;
                        Node {
                            addr,
                            bytes: Arc::new(bytes),
                        }
                    };
                    parents.append(chunk[0].0, &node.oid().to_le_bytes());
                    nodes.push(node);
                    candidate = None;
                    run = tail;
                }
            }
            if !rest.is_empty() || (level > 0 && nodes.len() >= records.len()) {
                return Err(Errno::ENOSPC);
            }
            count += nodes.len();
            tree.levels.push(nodes);
            items = parents;
            slices = items.slices();
            records = &slices;
        }
        Ok(tree)
    }
}

#[derive(Default)]
pub(crate) struct Trees {
    pub catalog: Tree,
    pub omap: Tree,
    pub extents: Tree,
}
impl Trees {
    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.catalog
            .nodes()
            .chain(self.omap.nodes())
            .chain(self.extents.nodes())
    }
    pub fn load(
        dev: &Arc<dyn Device>,
        base: u64,
        extent_root: u64,
        xid: u64,
        blocks: u64,
    ) -> KResult<Self> {
        let map = read_omap(dev, base + 3)?;
        let root = map.root_node.btn_o.o_oid;
        Ok(Self {
            catalog: Tree::load(
                dev,
                Kind::Catalog,
                super::super::checkpoint::ROOT_TREE,
                Some(&map.omap),
                xid,
                blocks,
            )?,
            omap: Tree::load(dev, Kind::Omap, root, None, xid, blocks)?,
            extents: Tree::load(dev, Kind::Extents, extent_root, None, xid, blocks)?,
        })
    }
}

impl Tree {
    /// Borrow the published leaf bytes and the edits for this build only.
    /// The resulting tree owns its new nodes and shares immutable old ones.
    /// Dentries, sibling maps and extent references are addressed by keys
    /// other than their file ID, so use the owner in their value instead.
    pub fn merge<'a>(
        &'a self,
        kind: Kind,
        dirty: &BTreeSet<u64>,
        edits: &'a Records,
    ) -> KResult<Vec<Record<'a>>> {
        let leaves = &self.levels[0];
        let count: usize = leaves.iter().map(Node::count).sum();
        let updates = edits.slices();
        let mut out = Vec::with_capacity(count + updates.len());
        let mut edits = updates.into_iter().peekable();
        for leaf in leaves {
            for i in 0..leaf.count() {
                let (key, val) = leaf.record(i)?;
                let header = long(key, 0);
                let owner = match (kind, (header >> 60) as u8) {
                    (Kind::Catalog, meta::APFS_TYPE_DIR_REC | meta::APFS_TYPE_SIBLING_MAP) => {
                        if val.len() < 8 {
                            return Err(Errno::EINVAL);
                        }
                        long(val, 0)
                    }
                    (Kind::Catalog, _) => header & meta::OBJ_ID_MASK,
                    (Kind::Extents, meta::APFS_TYPE_EXTENT) if val.len() == 20 => long(val, 8),
                    _ => return Err(Errno::EINVAL),
                };
                if dirty.contains(&owner) {
                    continue;
                }
                while let Some(pair) = edits.next_if(|(k, _)| kind.cmp(k, key).is_lt()) {
                    out.push(pair);
                }
                out.push((key, val));
            }
        }
        out.extend(edits);
        Ok(out)
    }

    fn directory_name(key: &[u8]) -> KResult<&str> {
        let name = key
            .get(12..)
            .and_then(|s| s.strip_suffix(&[0]))
            .ok_or(Errno::EINVAL)?;
        core::str::from_utf8(name).map_err(|_| Errno::EINVAL)
    }

    pub fn unique_names(records: &[Record], case_insensitive: bool) -> KResult<bool> {
        let normalized = |key: &[u8]| -> KResult<Vec<u8>> {
            let mut result = Vec::new();
            names::hash_into(Self::directory_name(key)?, case_insensitive, &mut result);
            Ok(result)
        };
        // Only names sharing a parent and hash need full normalization.
        // Check across leaf boundaries and across old/new records.
        let mut last_group = None;
        let mut last_name = &[][..];
        let mut seen = BTreeSet::new();
        for &(key, _) in records {
            if (long(key, 0) >> 60) as u8 != meta::APFS_TYPE_DIR_REC {
                continue;
            }
            let group = (long(key, 0), word(key, 8) >> meta::J_DREC_HASH_SHIFT);
            if Some(group) == last_group {
                if seen.is_empty() {
                    seen.insert(normalized(last_name)?);
                }
                if !seen.insert(normalized(key)?) {
                    return Ok(false);
                }
            } else {
                seen.clear();
            }
            last_group = Some(group);
            last_name = key;
        }
        Ok(true)
    }

    /// The merged catalog borrows immutable published nodes. Copy only
    /// directory keys into one buffer and keep all values and other keys.
    pub fn make_case_sensitive<'a>(
        records: &mut [Record<'a>],
        keys: &'a mut Vec<u8>,
    ) -> KResult<()> {
        let is_dir = |key: &[u8]| (long(key, 0) >> 60) as u8 == meta::APFS_TYPE_DIR_REC;
        let bytes = records
            .iter()
            .filter(|(key, _)| is_dir(key))
            .map(|(key, _)| key.len())
            .sum();
        keys.try_reserve_exact(bytes).map_err(|_| Errno::ENOMEM)?;
        keys.resize(bytes, 0);
        let mut rest = keys.as_mut_slice();
        let mut normalized = Vec::new();
        for (key, _) in records.iter_mut().filter(|(key, _)| is_dir(key)) {
            let name = Self::directory_name(key)?;
            let field = names::name_len_and_hash(name, false, &mut normalized);
            let (new, tail) = rest.split_at_mut(key.len());
            rest = tail;
            new.copy_from_slice(key);
            new[8..12].copy_from_slice(&field.to_le_bytes());
            *key = new;
        }
        records.sort_unstable_by(|(a, _), (b, _)| Kind::Catalog.cmp(a, b));
        Ok(())
    }
}
