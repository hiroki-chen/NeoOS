//! Native APFS transactions for labelled, single-volume mkapfs images.
//!
//! Rebuild the catalog, extents, object maps and allocation metadata in
//! a disjoint set of blocks before publishing the descriptor-ring NXSB.
//! The ring advertises exactly one live checkpoint. Block zero, used to
//! locate the ring after a crash, is never overwritten while mounted.
//! Unsupported layouts continue to use the durable redo log only.
use super::{
    data::{Extent, FileData},
    journal::Journal,
    meta::{self, FsMap, JInodeKey, JInodeVal, BLOCK_SIZE as B, OBJ_ID_MASK},
    pack, read_object, read_object_unchecked, AppleFileSystem, Device, DrecFlags,
};
use crate::{
    error::{Errno, KResult},
    function, kinfo,
    time::{SystemTime, UNIX_EPOCH},
    utils::calc_fletcher64,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::{ffi::CStr, sync::atomic::Ordering};
use rcore_fs::vfs::{FileSystem, FsError, Result as FsResult};
use spin::RwLock;
use unicode_normalization::UnicodeNormalization;

type Record = (Vec<u8>, Vec<u8>);
type Block = (u64, Vec<u8>);

// Layout used by Linux apfsprogs with one chunk-info block. The old
// container and volume metadata lie below the initial internal pool.
const NX_OMAP: u64 = 20_000;
const IP_BITMAP: u64 = 21_000;
const IP_BASE: u64 = IP_BITMAP + 16;
const CHECKPOINT_END: u64 = 65 + 5904;
const VOLUME: u64 = 0x402;
const ROOT_TREE: u64 = 0x403;
const BLOCKS_PER_CHUNK: u64 = B as u64 * 8;

fn u16_at(p: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(p[off..off + 2].try_into().unwrap())
}
fn u32_at(p: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(p[off..off + 4].try_into().unwrap())
}
fn u64_at(p: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(p[off..off + 8].try_into().unwrap())
}
fn set16(p: &mut [u8], off: usize, v: u16) {
    p[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn set32(p: &mut [u8], off: usize, v: u32) {
    p[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn set64(p: &mut [u8], off: usize, v: u64) {
    p[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn seal(p: &mut [u8], oid: u64, xid: u64) -> KResult<()> {
    set64(p, 8, oid);
    set64(p, 16, xid);
    let checksum = calc_fletcher64(&p[8..])?;
    set64(p, 0, checksum);
    Ok(())
}

fn write_block(dev: &dyn Device, block: u64, data: &[u8]) -> KResult<()> {
    let offset = (block as usize).checked_mul(B).ok_or(Errno::EOVERFLOW)?;
    if data.len() != B || dev.write_checkpoint_at(offset, data)? != B {
        return Err(Errno::EIO);
    }
    Ok(())
}

fn check(ok: bool) -> KResult<()> {
    if ok {
        Ok(())
    } else {
        Err(Errno::EOPNOTSUPP)
    }
}

struct Layout {
    xid: u64,
    blocks: u64,
    chunks: u64,
    pool_blocks: u64,
    bank_start: u64,
    bank_end: u64,
    ip_start: u64,
}

impl Layout {
    fn new(blocks: u64, xid: u64) -> KResult<Self> {
        let chunks = blocks.div_ceil(BLOCKS_PER_CHUNK);
        check(blocks >= 32768 && chunks <= 126 && xid > 0)?;
        // Two disjoint generations for both the volume and the CIB+bitmaps.
        let pool_blocks = 3 * (chunks + 1);
        let first = IP_BASE + pool_blocks;
        let size = (blocks - first) / 2;
        let slot = if xid % 2 == 0 { 1 } else { 0 };
        let bank_start = first + size * slot;
        Ok(Self {
            xid,
            blocks,
            chunks,
            pool_blocks,
            bank_start,
            bank_end: bank_start + size,
            ip_start: IP_BASE + slot * (chunks + 1),
        })
    }
}

/// Only one bank is available for files and volume metadata. The remaining
/// free blocks include the alternate bank and holes before the internal pool.
pub(super) fn available_blocks(blocks: usize, free: usize) -> usize {
    let Ok(layout) = Layout::new(blocks as u64, 1) else {
        return free;
    };
    let fixed = CHECKPOINT_END + IP_BASE - IP_BITMAP + layout.pool_blocks;
    let occupied = (blocks - free).saturating_sub(fixed as usize);
    ((layout.bank_end - layout.bank_start) as usize)
        .saturating_sub(occupied)
        .min(free)
}

struct Fork {
    data: Arc<RwLock<FileData>>,
    start: u64,
    size: usize,
    blocks: u64,
}

impl Fork {
    fn write(&self, dev: &dyn Device, buf: &mut [u8]) -> KResult<()> {
        let data = self.data.read();
        for i in 0..self.blocks {
            let offset = i as usize * B;
            let n = B.min(self.size - offset);
            buf[n..].fill(0);
            let count = data
                .read_at(offset, &mut buf[..n], |pos, dst| {
                    match dev.read_buf_at(pos, dst) {
                        Ok(n) if n == dst.len() => Ok(()),
                        _ => Err(super::data::DataError::Device),
                    }
                })
                .map_err(|_| Errno::EIO)?;
            if count != n {
                return Err(Errno::EIO);
            }
            write_block(dev, self.start + i, buf)?;
        }
        Ok(())
    }
    fn rebase(&self) {
        let extents = if self.blocks == 0 {
            Vec::new()
        } else {
            vec![Extent {
                logical: 0,
                physical_block: self.start,
                len: self.blocks as usize * B,
            }]
        };
        // Every native file occupies at most one contiguous extent.
        *self.data.write() = FileData::new(self.size, extents).expect("validated APFS extent");
    }
}

struct Image {
    layout: Layout,
    data: Vec<Fork>,
    metadata: Vec<Block>,
    next: u64,
    next_oid: u64,
    next_cnid: u64,
    files: u64,
    dirs: u64,
}

fn key(id: u64, kind: u8) -> Vec<u8> {
    (id | ((kind as u64) << 60)).to_le_bytes().to_vec()
}
fn omap_item(id: u64, xid: u64, physical: u64) -> Record {
    let mut key = id.to_le_bytes().to_vec();
    key.extend(xid.to_le_bytes());
    let mut value = vec![0; 16];
    set32(&mut value, 4, B as u32);
    set64(&mut value, 8, physical);
    (key, value)
}

fn inode_value(inode: &JInodeVal, parent: u64, name: &[u8], fork: Option<&Fork>) -> Vec<u8> {
    // APFS packs a 92-byte prefix followed by an xfield table. Each
    // xfield payload, including the NUL-terminated name, is padded to 8.
    let mut value = vec![0; 92];
    set64(&mut value, 0, parent);
    set64(&mut value, 8, inode.private_id);
    set64(&mut value, 16, inode.create_time);
    set64(&mut value, 24, inode.mod_time);
    set64(&mut value, 32, inode.change_time);
    set64(&mut value, 40, inode.access_time);
    set32(&mut value, 56, inode.nchildren_or_link as u32);
    set32(&mut value, 60, inode.default_protection_class);
    set32(&mut value, 64, inode.write_generation_counter);
    set32(&mut value, 68, inode.bsd_flags);
    set32(&mut value, 72, inode.owner);
    set32(&mut value, 76, inode.group);
    let mode = if fork.is_some() {
        meta::S_IFREG
    } else {
        meta::S_IFDIR
    };
    set16(&mut value, 80, (inode.mode & !meta::S_IFMT) | mode);
    let payload = (name.len() + 1).next_multiple_of(8);
    let stream = fork.filter(|f| f.size > 0);
    value.extend((1 + u16::from(stream.is_some())).to_le_bytes());
    value.extend(((payload + if stream.is_some() { 40 } else { 0 }) as u16).to_le_bytes());
    value.extend([meta::INO_EXT_TYPE_NAME, 2]);
    value.extend(((name.len() + 1) as u16).to_le_bytes());
    if stream.is_some() {
        value.extend([meta::INO_EXT_TYPE_DSTREAM, 0x20, 40, 0]);
    }
    let length = value.len() + payload;
    value.extend(name);
    value.resize(length, 0);
    if let Some(f) = stream {
        value.extend((f.size as u64).to_le_bytes());
        value.extend((f.blocks * B as u64).to_le_bytes());
        value.extend(0u64.to_le_bytes());
        value.extend((f.size as u64).to_le_bytes());
        value.extend(0u64.to_le_bytes());
    }
    value
}

// On the case-insensitive mkapfs profile the dentry hash covers the
// normalized UTF-32LE scalars, including neither a BOM nor a terminator.
fn folded(name: &str) -> KResult<Vec<u8>> {
    // Rust's lowercase mapping differs from Unicode full case folding.
    // Only emit hashes for ranges with known APFS folding rules. Keep
    // other names in the redo log rather than creating unfindable entries.
    let mut bytes = Vec::new();
    for c in name.nfd() {
        match c as u32 {
            0x00df => bytes.extend(b"s\0\0\0s\0\0\0"),
            0x00b5 => bytes.extend(0x03bcu32.to_le_bytes()),
            0x01..=0xff
            | 0x300..=0x344
            | 0x346..=0x36f
            | 0x410..=0x44f
            | 0x1100..=0x11ff
            | 0x2000..=0x206f
            | 0x3000..=0x30ff
            | 0x3400..=0x4dbf
            | 0x4e00..=0x9fff
            | 0xff01..=0xff65
            | 0x1f300..=0x1faff
            | 0x20000..=0x2a6df => {
                for folded in c.to_lowercase() {
                    bytes.extend((folded as u32).to_le_bytes());
                }
            }
            _ => return Err(Errno::EOPNOTSUPP),
        }
    }
    Ok(bytes)
}
fn hash(folded: &[u8]) -> u32 {
    (!meta::CASTAGNOLI.checksum(folded)) << 10
}

impl Image {
    fn new(layout: Layout, next_oid: u64, next_cnid: u64) -> Self {
        // Reserve fixed addresses for NX omap and its root, APSB, and
        // the volume omap. Other physical blocks follow the file data.
        let next = layout.bank_start + 4;
        Self {
            layout,
            data: Vec::new(),
            metadata: Vec::new(),
            next,
            next_oid,
            next_cnid,
            files: 0,
            dirs: 0,
        }
    }

    fn catalog(&mut self, map: &mut FsMap) -> KResult<(Vec<Record>, Vec<Record>)> {
        let mut items = Vec::new();
        let mut refs = Vec::new();
        let mut names = BTreeMap::new();
        let mut children = BTreeMap::new();
        let mut folded_names = BTreeSet::new();
        for (k, v) in &map.dir_record_map {
            let parent = k.hdr.get_oid();
            let id = v.file_id;
            let name = CStr::from_bytes_until_nul(&k.name)
                .map_err(|_| Errno::EINVAL)?
                .to_str()
                .map_err(|_| Errno::EINVAL)?;
            if matches!(name, "." | "..") {
                continue;
            }
            let node = map
                .inode_map
                .get(&JInodeKey::new(id))
                .ok_or(Errno::EINVAL)?;
            let dir = v.flags == DrecFlags::DT_DIR.bits();
            check(dir || v.flags == DrecFlags::DT_REG.bits())?;
            if parent == meta::ROOT_DIR_RECORD_ID {
                check(dir && matches!((id, name), (2, "root") | (3, "private-dir")))?;
            } else {
                *children.entry(parent).or_insert(0i32) += 1;
            }
            let folded = folded(name)?;
            let hash = hash(&folded);
            check(folded_names.insert((parent, folded)))?;
            let mut dkey = key(parent, meta::APFS_TYPE_DIR_REC);
            dkey.extend((hash | ((name.len() + 1) as u32)).to_le_bytes());
            dkey.extend(name.as_bytes());
            dkey.push(0);
            let mut value = id.to_le_bytes().to_vec();
            value.extend(v.date_added.to_le_bytes());
            value.extend(v.flags.to_le_bytes());
            if !dir && node.read().nchildren_or_link > 1 {
                // Every name of a multiply linked inode needs its own
                // dentry xfield, sibling link and reverse sibling map.
                let sibling = self.next_cnid;
                check(self.next_cnid < OBJ_ID_MASK)?;
                self.next_cnid += 1;
                value.extend([1, 0, 8, 0, 1, 0x20, 8, 0]);
                value.extend(sibling.to_le_bytes());
                let mut link = key(id, meta::APFS_TYPE_SIBLING_LINK);
                link.extend(sibling.to_le_bytes());
                let mut dest = parent.to_le_bytes().to_vec();
                dest.extend(((name.len() + 1) as u16).to_le_bytes());
                dest.extend(name.as_bytes());
                dest.push(0);
                items.push((link, dest));
                items.push((
                    key(sibling, meta::APFS_TYPE_SIBLING_MAP),
                    id.to_le_bytes().to_vec(),
                ));
            }
            items.push((dkey, value));
            let entry = names
                .entry(id)
                .or_insert((dir, parent, name.as_bytes().to_vec(), 0));
            check(entry.0 == dir)?;
            entry.3 += 1;
        }
        check(
            names.len() == map.inode_map.len() && names.contains_key(&2) && names.contains_key(&3),
        )?;
        for parent in children.keys() {
            check(names.get(parent).is_some_and(|entry| entry.0))?;
        }
        for (id, (dir, parent, name, links)) in names {
            let node = map.inode_map.get(&JInodeKey::new(id)).unwrap().clone();
            let inode = node.read();
            check(inode.private_id == id && inode.internal_flags == 0)?;
            let fork = if dir {
                check(
                    links == 1
                        && inode.parent_id == parent
                        && children.get(&id).copied().unwrap_or(0) == inode.nchildren_or_link,
                )?;
                if id >= 16 {
                    self.dirs += 1;
                }
                None
            } else {
                check(links == inode.nchildren_or_link)?;
                self.files += 1;
                let data = map.data_for(id, &inode)?;
                let size = data.read().size;
                let blocks = size.div_ceil(B) as u64;
                let start = self.next;
                self.next = self.next.checked_add(blocks).ok_or(Errno::ENOSPC)?;
                if self.next > self.layout.bank_end {
                    return Err(Errno::ENOSPC);
                }
                if blocks > 0 {
                    items.push((
                        key(id, meta::APFS_TYPE_DSTREAM_ID),
                        1u32.to_le_bytes().to_vec(),
                    ));
                    let mut ext = key(id, meta::APFS_TYPE_FILE_EXTENT);
                    ext.extend(0u64.to_le_bytes());
                    let mut val = (blocks * B as u64).to_le_bytes().to_vec();
                    val.extend(start.to_le_bytes());
                    val.extend(0u64.to_le_bytes());
                    items.push((ext, val));
                    let mut physical = (blocks | (1u64 << 60)).to_le_bytes().to_vec();
                    physical.extend(id.to_le_bytes());
                    physical.extend(1u32.to_le_bytes());
                    refs.push((key(start, meta::APFS_TYPE_EXTENT), physical));
                }
                self.data.push(Fork {
                    data,
                    start,
                    size,
                    blocks,
                });
                self.data.last()
            };
            items.push((
                key(id, meta::APFS_TYPE_INODE),
                inode_value(&inode, parent, &name, fork),
            ));
        }
        // Rotate the type into the low bits to order by (oid, type).
        items.sort_unstable_by(|(a, _), (b, _)| {
            u64_at(a, 0)
                .rotate_left(4)
                .cmp(&u64_at(b, 0).rotate_left(4))
                .then_with(|| {
                    if a.len() == 8 {
                        return core::cmp::Ordering::Equal;
                    }
                    if u64_at(a, 0) >> 60 == meta::APFS_TYPE_DIR_REC as u64 {
                        (u32_at(a, 8) >> 10)
                            .cmp(&(u32_at(b, 8) >> 10))
                            .then_with(|| a[12..].cmp(&b[12..]))
                    } else {
                        u64_at(a, 8).cmp(&u64_at(b, 8))
                    }
                })
        });
        Ok((items, refs))
    }

    /// Reserve the root before allocating any child physical nodes.
    fn physical_tree(&mut self, records: Vec<Record>, subtype: u32) -> KResult<u64> {
        let root = self.next;
        self.next += 1;
        let fixed = if subtype == 11 { Some((16, 16)) } else { None };
        self.metadata.extend(pack::tree(
            records,
            self.layout.xid,
            root,
            &mut self.next,
            subtype,
            true,
            fixed,
        )?);
        Ok(root)
    }

    fn trees(&mut self, map: &mut FsMap, mut volume: Vec<u8>) -> KResult<()> {
        let (catalog, refs) = self.catalog(map)?;
        let xid = self.layout.xid;
        let mut omap = Vec::new();
        let base = self.layout.bank_start;
        for (oid, node) in pack::tree(catalog, xid, ROOT_TREE, &mut self.next_oid, 14, false, None)?
        {
            omap.push(omap_item(oid, xid, self.next));
            self.metadata.push((self.next, node));
            self.next += 1;
        }
        omap.sort_unstable_by_key(|(k, _)| u64_at(k, 0));
        let volmap = self.physical_tree(omap, 11)?;
        let extents = self.physical_tree(refs, 15)?;
        let snapshots = self.physical_tree(Vec::new(), 16)?;
        if self.next > self.layout.bank_end {
            return Err(Errno::ENOSPC);
        }

        let mut nx_next = base + 2;
        self.metadata.extend(pack::tree(
            vec![omap_item(VOLUME, xid, base + 2)],
            xid,
            base + 1,
            &mut nx_next,
            11,
            true,
            Some((16, 16)),
        )?);
        check(nx_next == base + 2)?;
        for (oid, tree, flags) in [(base, base + 1, 1), (base + 3, volmap, 0)] {
            let mut block = vec![0; B];
            set32(&mut block, 24, 0x4000_000b);
            set32(&mut block, 32, flags);
            set32(&mut block, 40, 0x4000_0002);
            set32(&mut block, 44, 0x4000_0002);
            set64(&mut block, 48, tree);
            seal(&mut block, oid, xid)?;
            self.metadata.push((oid, block));
        }
        // Count the volume's trees and extents, excluding its own APSB
        // and the container-level OMAP and OMAP root.
        let allocated = self.next - base - 3;
        let previous = u64_at(&volume, 88);
        let total = u64_at(&volume, 224)
            .checked_add(allocated)
            .ok_or(Errno::EOVERFLOW)?;
        let freed = u64_at(&volume, 232)
            .checked_add(previous)
            .ok_or(Errno::EOVERFLOW)?;
        // mkapfs does not include the five format-time blocks in these counters.
        set64(&mut volume, 88, allocated);
        set64(&mut volume, 128, base + 3);
        set64(&mut volume, 144, extents);
        set64(&mut volume, 152, snapshots);
        set64(&mut volume, 176, self.next_cnid);
        set64(&mut volume, 184, self.files);
        set64(&mut volume, 192, self.dirs);
        set64(&mut volume, 224, total);
        set64(&mut volume, 232, if xid == 2 { 0 } else { freed });
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Errno::EIO)?
            .as_nanos() as u64;
        set64(&mut volume, 256, now);
        volume[320..352].fill(0);
        volume[320..325].copy_from_slice(b"NeoOS");
        set64(&mut volume, 352, now);
        set64(&mut volume, 360, xid);
        seal(&mut volume, VOLUME, xid)?;
        self.metadata.push((base + 2, volume));
        Ok(())
    }

    /// Rebuild a single-CIB spaceman. The currently valid and preceding
    /// internal-pool bitmaps stay out of the free ring.
    fn spaceman(&mut self, sm: &mut [u8]) -> KResult<()> {
        let layout = &self.layout;
        let xid = layout.xid;
        let mut bitmap = vec![0; B * layout.chunks as usize];
        mark(&mut bitmap, 0, CHECKPOINT_END);
        mark(&mut bitmap, IP_BITMAP, IP_BASE + layout.pool_blocks);
        mark(&mut bitmap, layout.bank_start, self.next);
        let mut ip = vec![0; B];
        let mut cib = vec![0; B];
        set32(&mut cib, 24, 0x4000_0007);
        set32(&mut cib, 36, layout.chunks as u32);
        let mut available = 0;
        for (i, bits) in bitmap.chunks_exact(B).enumerate() {
            let start = i as u64 * BLOCKS_PER_CHUNK;
            let count = (layout.blocks - start).min(BLOCKS_PER_CHUNK);
            let used = bits.iter().map(|b| b.count_ones()).sum::<u32>();
            let pos = 40 + i * 32;
            set64(&mut cib, pos, xid);
            set64(&mut cib, pos + 8, start);
            set32(&mut cib, pos + 16, count as u32);
            set32(&mut cib, pos + 20, count as u32 - used);
            available += count - used as u64;
            if used != 0 {
                let addr = layout.ip_start + i as u64;
                set64(&mut cib, pos + 24, addr);
                self.metadata.push((addr, bits.to_vec()));
                mark(&mut ip, addr - IP_BASE, addr - IP_BASE + 1);
            }
        }
        let cib_addr = layout.ip_start + layout.chunks;
        seal(&mut cib, cib_addr, xid)?;
        self.metadata.push((cib_addr, cib));
        mark(&mut ip, cib_addr - IP_BASE, cib_addr - IP_BASE + 1);
        let current = ((xid - 1) % 16) as u16;
        let previous = (current + 15) % 16;
        self.metadata.push((IP_BITMAP + current as u64, ip));
        set64(sm, 72, available);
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
        set64(sm, 384, cib_addr);
        Ok(())
    }
}

fn mark(bits: &mut [u8], start: u64, end: u64) {
    for n in start..end {
        bits[n as usize / 8] |= 1 << (n % 8);
    }
}

/// Layout validation is deliberately narrow. Never treat unaccounted
/// blocks on another volume, a shared extent or a snapshot as free.
fn validate(fs: &AppleFileSystem, nx: &[u8], sm: &[u8], vol: &[u8], old: &Layout) -> KResult<()> {
    let xid = old.xid;
    let fresh = xid == 1;
    let base = if fresh { NX_OMAP } else { old.bank_start };
    check(
        u64_at(nx, 8) == 1
            && u32_at(nx, 24) == 0x8000_0001
            && u64_at(nx, 48) == 0
            && u64_at(nx, 56) == 0
            && u64_at(nx, 64) == 2
            && u32_at(nx, 104) == 64
            && u32_at(nx, 108) == 5904
            && u64_at(nx, 112) == 1
            && u64_at(nx, 120) == 65
            && u32_at(nx, 140) == 2
            && u32_at(nx, 148) == 4
            && u64_at(nx, 152) == 0x400
            && u64_at(nx, 160) == base
            && u64_at(nx, 168) == 0x401
            && u64_at(nx, 184) == VOLUME
            && u64_at(nx, 96) == xid + 1
            && (0x406..=OBJ_ID_MASK).contains(&u64_at(nx, 88))
            && nx[192..984].iter().all(|&n| n == 0)
            && nx[1240..1312].iter().all(|&n| n == 0),
    )?;
    check(
        u64_at(vol, 8) == VOLUME
            && u64_at(vol, 16) == xid
            && u32_at(vol, 24) == 13
            && &vol[32..36] == b"APSB"
            && u64_at(vol, 40) == 2
            && u64_at(vol, 48) == 0
            && u64_at(vol, 56) == 1
            && u64_at(vol, 72) == 0
            && u64_at(vol, 80) == 0
            && u64_at(vol, 128) == base + 3
            && u64_at(vol, 136) == ROOT_TREE
            && u64_at(vol, 160) == 0
            && u64_at(vol, 168) == 0
            && u64_at(vol, 200) == 0
            && u64_at(vol, 208) == 0
            && u64_at(vol, 216) == 0
            && u64_at(vol, 264) == 1
            && vol[272..].starts_with(b"mkapfs by eafer ")
            && if fresh {
                u64_at(vol, 88) == 5
                    && u64_at(vol, 176) == 16
                    && u64_at(vol, 184) == 0
                    && u64_at(vol, 192) == 0
                    && vol[320] == 0
            } else {
                vol[320..].starts_with(b"NeoOS\0") && u64_at(vol, 360) == xid
            },
    )?;
    check(
        u64_at(sm, 8) == 0x400
            && u64_at(sm, 16) == xid
            && u32_at(sm, 24) == 0x8000_0005
            && u32_at(sm, 32) == B as u32
            && u32_at(sm, 36) == BLOCKS_PER_CHUNK as u32
            && u64_at(sm, 48) == old.blocks
            && u64_at(sm, 56) == old.chunks
            && u64_at(sm, 64) == 1
            && u32_at(sm, 80) == 384
            && u64_at(sm, 152) == old.pool_blocks
            && u32_at(sm, 160) == 1
            && u32_at(sm, 164) == 16
            && u64_at(sm, 168) == IP_BITMAP
            && u64_at(sm, 176) == IP_BASE
            && u64_at(sm, 200) == 0
            && u64_at(sm, 240) == 0
            && u32_at(sm, 324) == 336
            && u32_at(sm, 328) == 344
            && u32_at(sm, 332) == 352
            && u16_at(sm, 344) == ((xid - 1) % 16) as u16,
    )?;
    let cib_addr = u64_at(sm, 384);
    check(
        cib_addr
            == if fresh {
                IP_BASE + 1
            } else {
                old.ip_start + old.chunks
            },
    )?;
    let cib = read_object(&fs.device, cib_addr)?;
    check(
        u64_at(&cib, 8) == cib_addr
            && u64_at(&cib, 16) == xid
            && u32_at(&cib, 24) == 0x4000_0007
            && u32_at(&cib, 32) == 0
            && u32_at(&cib, 36) == old.chunks as u32,
    )?;
    let end = base
        .checked_add(u64_at(vol, 88))
        .and_then(|n| n.checked_add(3))
        .ok_or(Errno::EOVERFLOW)?;
    check(end <= if fresh { IP_BITMAP } else { old.bank_end })?;
    let mut expected = vec![0; old.chunks as usize * B];
    mark(&mut expected, 0, CHECKPOINT_END);
    mark(&mut expected, IP_BITMAP, IP_BASE + old.pool_blocks);
    mark(&mut expected, base, end);
    let mut ip = vec![0; B];
    mark(&mut ip, cib_addr - IP_BASE, cib_addr - IP_BASE + 1);
    let mut free = 0;
    for (i, bits) in expected.chunks_exact(B).enumerate() {
        let start = i as u64 * BLOCKS_PER_CHUNK;
        let count = (old.blocks - start).min(BLOCKS_PER_CHUNK) as u32;
        let available = count - bits.iter().map(|b| b.count_ones()).sum::<u32>();
        let off = 40 + i * 32;
        check(
            u64_at(&cib, off) == xid
                && u64_at(&cib, off + 8) == start
                && u32_at(&cib, off + 16) == count
                && u32_at(&cib, off + 20) == available,
        )?;
        free += available as u64;
        let addr = u64_at(&cib, 64 + i * 32);
        if addr == 0 {
            check(bits.iter().all(|&b| b == 0))?;
        } else {
            check(
                addr == old.ip_start + i as u64 && read_object_unchecked(&fs.device, addr)? == bits,
            )?;
            mark(&mut ip, addr - IP_BASE, addr - IP_BASE + 1);
        }
    }
    check(
        free == u64_at(sm, 72)
            && read_object_unchecked(&fs.device, IP_BITMAP + u16_at(sm, 344) as u64)? == ip,
    )
}

impl AppleFileSystem {
    pub(super) fn mutation(&self) -> FsResult<spin::RwLockReadGuard<'_, ()>> {
        if self.device.supports_checkpoints()
            && !self.defer_checkpoint.load(Ordering::Acquire)
            && self
                .journal
                .read()
                .as_ref()
                .is_some_and(Journal::needs_checkpoint)
        {
            self.sync()?;
        }
        Ok(self.transaction.read())
    }

    pub(super) fn sync_checkpoint(&self) -> FsResult<()> {
        let _freeze = self.transaction.write();
        let mut guard = self.journal.write();
        let Some(log) = guard.as_mut() else {
            if self.modified.load(Ordering::Acquire) {
                return Err(FsError::NotSupported);
            }
            return self.device.sync().map_err(|_| FsError::DeviceError);
        };
        if log.failed {
            return Err(FsError::DeviceError);
        }
        let import_pending = !self.has_native_checkpoint() && self.modified.load(Ordering::Acquire);
        if self.device.supports_checkpoints() && (log.dirty() || import_pending) {
            match self.commit(log) {
                Ok(()) => {
                    self.defer_checkpoint.store(false, Ordering::Release);
                    return Ok(());
                }
                // Unsupported profiles and oversized live sets remain
                // durable in the redo log. Avoid retrying on every write.
                Err(Errno::EBUSY) => {}
                Err(reason @ (Errno::ENOSPC | Errno::EOPNOTSUPP)) => {
                    if !self.defer_checkpoint.swap(true, Ordering::AcqRel) {
                        kinfo!(
                            "APFS checkpoint deferred ({:?}), retaining redo log",
                            reason
                        );
                    }
                }
                Err(_) => return Err(FsError::DeviceError),
            }
        }
        self.device.sync().map_err(|_| FsError::DeviceError)
    }

    fn commit(&self, log: &mut Journal) -> KResult<()> {
        let volumes = self.volumn_lists.read();
        let [volume] = volumes.as_slice() else {
            return Err(Errno::EOPNOTSUPP);
        };
        let mut map = volume.fs_map.write();
        map.unlinked.retain(|weak| weak.strong_count() > 0);
        if !map.unlinked.is_empty() {
            return Err(Errno::EBUSY);
        }
        let (xid, blocks, desc, data) = {
            let nx = self.superblock.read();
            check(
                nx.nx_xp_desc_base == 1
                    && nx.nx_xp_desc_blocks == 64
                    && nx.nx_xp_data_base == 65
                    && nx.nx_xp_data_blocks == 5904
                    && nx.nx_xp_desc_index < 64
                    && nx.nx_xp_desc_index % 2 == 0
                    && nx.nx_xp_data_index < 5904
                    && nx.nx_xp_data_index % 4 == 0
                    && nx.nx_o.o_xid < u64::MAX - 1,
            )?;
            (
                nx.nx_o.o_xid,
                nx.nx_block_count,
                nx.nx_xp_desc_index as u64,
                nx.nx_xp_data_index as u64,
            )
        };
        let old = Layout::new(blocks, xid)?;
        let mut nx = read_object(&self.device, 2 + desc)?;
        check(
            u64_at(&nx, 16) == xid
                && u64_at(&nx, 40) == blocks
                && u32_at(&nx, 136) as u64 == desc
                && u32_at(&nx, 144) as u64 == data,
        )?;
        let base = if xid == 1 { NX_OMAP } else { old.bank_start };
        check(u64_at(&nx, 160) == base)?;
        let vol = read_object(&self.device, base + 2)?;
        let mut sm = read_object(&self.device, 65 + data + 3)?;
        validate(self, &nx, &sm, &vol, &old)?;
        check(
            !map.unsupported_records && map.dir_stat_map.is_empty() && map.phys_ext_map.is_empty(),
        )?;
        // All on-disk sources must be in the current bank, even when the
        // corresponding file was deleted or truncated in the redo log.
        let end = base + u64_at(&vol, 88) + 3;
        for (key, value) in &map.file_extent_map {
            check(
                xid > 1
                    && key.logical_addr == 0
                    && value.crypto_id == 0
                    && value.block_len() > 0
                    && value.len_and_flags == value.block_len() as u64 * B as u64
                    && value.phys_block_num >= base + 4
                    && value
                        .phys_block_num
                        .checked_add(value.block_len() as u64)
                        .is_some_and(|n| n <= end),
            )?;
        }
        let mut occupied = volume.occupied_inode_numbers.write();
        let next_cnid = (occupied.last().copied().unwrap_or(0) + 1).max(u64_at(&vol, 176));
        check((16..=OBJ_ID_MASK).contains(&next_cnid))?;
        let xid = xid + 1;
        let mut image = Image::new(Layout::new(blocks, xid)?, u64_at(&nx, 88), next_cnid);
        image.trees(&mut map, vol)?;
        image.spaceman(&mut sm)?;
        let free_blocks = u64_at(&sm, 72);
        let next_desc = (desc + 2) % 64;
        let next_data = (data + 4) % 5904;
        // Preserve the empty reaper and both empty free queue roots.
        for (i, id) in [(0, 0x401), (1, 0x404), (2, 0x405)] {
            let mut block = read_object(&self.device, 65 + data + i)?;
            check(
                u64_at(&block, 8) == id
                    && u64_at(&block, 16) == old.xid
                    && if i == 0 {
                        u32_at(&block, 24) == 0x8000_0011
                            && u64_at(&block, 40) == 0
                            && u64_at(&block, 48) == 0
                    } else {
                        u32_at(&block, 24) == 0x8000_0002
                            && u32_at(&block, 28) == 9
                            && u32_at(&block, 36) == 0
                    },
            )?;
            seal(&mut block, id, xid)?;
            image.metadata.push((65 + next_data + i, block));
        }
        seal(&mut sm, 0x400, xid)?;
        image.metadata.push((65 + next_data + 3, sm));
        let mut cpm = read_object(&self.device, 1 + desc)?;
        check(
            u64_at(&cpm, 8) == 1 + desc
                && u64_at(&cpm, 16) == old.xid
                && u32_at(&cpm, 24) == 0x4000_000c
                && u32_at(&cpm, 32) == 1
                && u32_at(&cpm, 36) == 4,
        )?;
        for (i, (id, index)) in [(0x401, 0), (0x400, 3), (0x404, 1), (0x405, 2)]
            .into_iter()
            .enumerate()
        {
            let off = 40 + i * 40;
            check(
                u32_at(&cpm, off + 8) == B as u32
                    && u64_at(&cpm, off + 24) == id
                    && u64_at(&cpm, off + 32) == 65 + data + index,
            )?;
            set64(&mut cpm, off + 32, 65 + next_data + index);
        }
        seal(&mut cpm, 1 + next_desc, xid)?;
        image.metadata.push((1 + next_desc, cpm));
        set64(&mut nx, 88, image.next_oid);
        set64(&mut nx, 96, xid + 1);
        set32(&mut nx, 128, ((next_desc + 2) % 64) as u32);
        set32(&mut nx, 132, ((next_data + 4) % 5904) as u32);
        set32(&mut nx, 136, next_desc as u32);
        set32(&mut nx, 144, next_data as u32);
        set64(&mut nx, 160, image.layout.bank_start);
        seal(&mut nx, 1, xid)?;

        // No writes until every extent and tree has fit and all source
        // metadata has been checked. A crash here leaves the old NXSB.
        let dev = &*self.device;
        let mut buf = vec![0; B];
        for fork in &image.data {
            fork.write(dev, &mut buf)?;
        }
        for (addr, block) in &image.metadata {
            write_block(dev, *addr, block)?;
        }
        dev.sync()?;
        // The publication write might have reached storage even on a
        // short write or failed barrier. Require remount before appending.
        if write_block(dev, 2 + next_desc, &nx)
            .and_then(|()| dev.sync())
            .is_err()
        {
            log.failed = true;
            return Err(Errno::EIO);
        }
        for fork in &image.data {
            fork.rebase();
        }
        map.file_extent_map.clear();
        map.committed_data_blocks = image.data.iter().map(|fork| fork.blocks as usize).sum();
        self.spaceman.write().sm_dev[0].sm_free_count = free_blocks;
        // Drop dead IDs, but preserve the allocation high-water mark even
        // if the highest ID was deleted or is a hard-link sibling.
        occupied.retain(|id| map.inode_map.contains_key(&JInodeKey::new(*id)));
        occupied.insert(image.next_cnid - 1);
        let mut sb = self.superblock.write();
        // Copy the integer-only NX prefix just serialized above.
        sb.as_mut()
            .copy_from_slice(&nx[..core::mem::size_of::<meta::NxSuperBlock>()]);
        sb.sync();
        self.native.store(true, Ordering::Release);
        self.modified.store(false, Ordering::Release);
        log.checkpointed(dev, xid).map_err(|_| Errno::EIO)?;
        kinfo!(
            "APFS checkpoint {} committed ({} blocks), redo log recycled",
            xid,
            image.next - image.layout.bank_start
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_insensitive_directory_keys() {
        // The two names emitted by Linux mkapfs on an empty image.
        assert_eq!(hash(&folded("root").unwrap()), 0xb671_e400);
        assert_eq!(hash(&folded("private-dir").unwrap()), 0xaca6_8c00);
        assert_eq!(folded("ROOT").unwrap(), folded("root").unwrap());
        assert_eq!(folded("É").unwrap(), folded("e\u{301}").unwrap());
        assert_eq!(folded("Straße").unwrap(), folded("STRASSE").unwrap());
        assert_ne!(folded("目录").unwrap(), folded("文件").unwrap());
    }

    #[test]
    fn allocation_banks_stay_disjoint() {
        assert!(Layout::new(32767, 1).is_err());
        assert!(Layout::new(127 * BLOCKS_PER_CHUNK, 1).is_err());
        for blocks in [32768, 102400] {
            let odd = Layout::new(blocks, 3).unwrap();
            let even = Layout::new(blocks, 4).unwrap();
            assert!(odd.ip_start + odd.chunks < even.ip_start);
            assert!(even.ip_start + even.chunks < IP_BASE + odd.pool_blocks);
            assert!(IP_BASE + odd.pool_blocks <= odd.bank_start);
            assert!(odd.bank_end <= even.bank_start);
            assert!(even.bank_end <= blocks);
        }
    }

    #[test]
    fn spaceman_uses_only_current_generation_after_ring_wrap() {
        let mut image = Image::new(Layout::new(102400, 17).unwrap(), 0x464, 16);
        let mut sm = vec![0; B];
        image.spaceman(&mut sm).unwrap();
        assert_eq!(u16_at(&sm, 344), 0);
        assert_eq!(u16_at(&sm, 320), 1);
        assert_eq!(u16_at(&sm, 322), 15);
        let used = 65 + 5904 + 16 + image.layout.pool_blocks + 4;
        assert_eq!(u64_at(&sm, 72), image.layout.blocks - used);
        let get = |id| {
            &image
                .metadata
                .iter()
                .find(|(block, _)| *block == id)
                .unwrap()
                .1
        };
        let cib = get(u64_at(&sm, 384));
        assert_eq!(u64_at(cib, 16), 17);
        assert_eq!(u64_at(cib, 0), calc_fletcher64(&cib[8..]).unwrap());
        let first_chunk = get(u64_at(cib, 64));
        let allocated = |b: u64| first_chunk[b as usize / 8] & (1 << (b % 8)) != 0;
        assert!(!allocated(NX_OMAP));
        assert!(allocated(image.layout.bank_start));
        assert!(!allocated(image.next));
        assert_eq!(u64_at(cib, 64 + 32), 0);
        assert_eq!(u64_at(cib, 64 + 64), 0);
        assert_eq!(u64_at(cib, 64 + 96), 0);
    }
}
