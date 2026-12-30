//! Native APFS transactions for labelled, single-volume mkapfs images.
//!
//! Keep clean data extents in place. Stage modified blocks and rebuilt
//! trees outside the published allocation before switching the ring NXSB.
//! The ring advertises exactly one live checkpoint. Block zero, used to
//! locate the ring after a crash, is never overwritten while mounted.
//! Unsupported layouts continue to use the durable redo log only.
use super::{
    data::{DataError, Extent, FileData},
    journal::Journal,
    meta::{self, FsMap, JInodeKey, JInodeVal, BLOCK_SIZE as B, OBJ_ID_MASK},
    names, pack, read_object, read_object_unchecked, AppleFileSystem, Device, DrecFlags,
};
use crate::{
    error::{Errno, KResult},
    function, kinfo,
    time::{SystemTime, UNIX_EPOCH},
    utils::calc_fletcher64,
};
use alloc::{collections::BTreeMap, sync::Arc, vec, vec::Vec};
use core::{ffi::CStr, sync::atomic::Ordering};
use rcore_fs::vfs::{FileSystem, FsError, Result as FsResult};
use spin::RwLock;

type Record = (Vec<u8>, Vec<u8>);
type Block = (u64, Vec<u8>);

// Layout used by Linux apfsprogs with direct chunk-info pointers. The old
// container and volume metadata lie below the initial internal pool.
const NX_OMAP: u64 = 20_000;
const IP_BITMAP: u64 = 21_000;
const IP_BASE: u64 = IP_BITMAP + 16;
const CHECKPOINT_END: u64 = 65 + 5904;
const SLOT_BLOCKS: u64 = (NX_OMAP - CHECKPOINT_END) / 2;
const VOLUME: u64 = 0x402;
const ROOT_TREE: u64 = 0x403;
const BLOCKS_PER_CHUNK: u64 = B as u64 * 8;
const CHUNKS_PER_CIB: u64 = (B as u64 - 40) / 32;
pub(crate) const MAX_CONTAINER: usize = 20 << 30;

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

fn write_blocks(dev: &dyn Device, block: u64, data: &[u8]) -> KResult<()> {
    let offset = (block as usize).checked_mul(B).ok_or(Errno::EOVERFLOW)?;
    if dev.write_checkpoint_at(offset, data)? != data.len() {
        return Err(Errno::EIO);
    }
    Ok(())
}

/// Stay within the device's DMA buffer and fall back to shorter transfers
/// if the heap is fragmented. Reuse these buffers for the whole transaction.
fn scratch(dev: &dyn Device) -> KResult<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut blocks = dev.checkpoint_transfer_size().min(1 << 20) / B;
    while blocks > 0 {
        if bytes.try_reserve_exact(blocks * B).is_ok() {
            bytes.resize(blocks * B, 0);
            return Ok(bytes);
        }
        blocks /= 2;
    }
    Err(Errno::ENOMEM)
}

/// FileData can interleave native extents and journal patches. Keep their
/// sequential streams separate and avoid polluting the normal read cache.
#[derive(Default)]
struct Window {
    first: usize,
    valid: usize,
    bytes: Vec<u8>,
}

impl Window {
    fn read(
        &mut self,
        dev: &dyn Device,
        end: usize,
        mut pos: usize,
        mut dst: &mut [u8],
    ) -> Result<(), DataError> {
        if pos.checked_add(dst.len()).is_none_or(|stop| stop > end) {
            return Err(DataError::Device);
        }
        while !dst.is_empty() {
            if pos < self.first || pos >= self.first + self.valid {
                if self.bytes.is_empty() {
                    self.bytes = scratch(dev).map_err(|_| DataError::Device)?;
                }
                let first = pos / B * B;
                let sequential = self.valid != 0 && first == self.first + self.valid;
                // A redo payload can start mid-block. Read just what a
                // random patch needs, then expand on sequential access.
                let wanted = if sequential {
                    self.bytes.len()
                } else {
                    (pos - first + dst.len())
                        .next_multiple_of(B)
                        .min(self.bytes.len())
                };
                let len = wanted.min((end - first) / B * B);
                if len == 0 {
                    // Old journal reservations can end in a partial block.
                    return match dev.read_buf_at(pos, dst) {
                        Ok(n) if n == dst.len() => Ok(()),
                        _ => Err(DataError::Device),
                    };
                }
                if !matches!(dev.read_checkpoint_at(first, &mut self.bytes[..len]), Ok(n) if n == len)
                {
                    return Err(DataError::Device);
                }
                self.first = first;
                self.valid = len;
            }
            let offset = pos - self.first;
            let n = dst.len().min(self.valid - offset);
            dst[..n].copy_from_slice(&self.bytes[offset..offset + n]);
            dst = &mut dst[n..];
            pos += n;
        }
        Ok(())
    }
}

/// Coalesce adjacent staged blocks, including across short files. Never
/// include the publishing NXSB in a batch with the blocks it references.
struct Batch {
    first: u64,
    data: Vec<u8>,
    used: usize,
}

impl Batch {
    fn reserve(&mut self, dev: &dyn Device, addr: u64, len: usize) -> KResult<&mut [u8]> {
        if self.used == self.data.len() || self.first + (self.used / B) as u64 != addr {
            self.flush(dev)?;
        }
        if self.used == 0 {
            self.first = addr;
        }
        let start = self.used;
        self.used += len.min(self.data.len() - start);
        Ok(&mut self.data[start..self.used])
    }

    fn flush(&mut self, dev: &dyn Device) -> KResult<()> {
        if self.used > 0 {
            write_blocks(dev, self.first, &self.data[..self.used])?;
            self.used = 0;
        }
        Ok(())
    }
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
    cibs: u64,
    pool_blocks: u64,
    meta_start: u64,
    meta_end: u64,
    ip_start: u64,
}

impl Layout {
    fn new(blocks: u64, xid: u64) -> KResult<Self> {
        let chunks = blocks.div_ceil(BLOCKS_PER_CHUNK);
        check((32768..=(MAX_CONTAINER / B) as u64).contains(&blocks) && xid > 0)?;
        let cibs = chunks.div_ceil(CHUNKS_PER_CIB);
        let pool_blocks = 3 * (chunks + cibs);
        let slot = u64::from(xid % 2 == 0);
        // Prefer alternating slots in the gap before mkapfs's NX object
        // map. Larger trees use a free run selected after planning file data.
        let meta_start = CHECKPOINT_END + SLOT_BLOCKS * slot;
        Ok(Self {
            xid,
            blocks,
            chunks,
            cibs,
            pool_blocks,
            meta_start,
            meta_end: meta_start + SLOT_BLOCKS,
            ip_start: IP_BASE + slot * (chunks + cibs),
        })
    }

    fn data_start(&self) -> u64 {
        IP_BASE + self.pool_blocks
    }

    // Previous NeoOS checkpoints packed metadata and all file contents
    // into one half of the data area. Accept that layout as an input only.
    fn legacy_bank(&self) -> core::ops::Range<u64> {
        let size = (self.blocks - self.data_start()) / 2;
        let start = self.data_start() + size * u64::from(self.xid % 2 == 0);
        start..start + size
    }
}

pub(super) fn available_blocks(blocks: usize, free: usize, live: usize, omap: u64) -> usize {
    let Ok(layout) = Layout::new(blocks as u64, 1) else {
        return free;
    };
    // When metadata lives in the data pool, spaceman counts the entire
    // gap below the internal pool as free. File allocation skips that gap.
    if omap >= layout.data_start() {
        return free.saturating_sub((IP_BITMAP - CHECKPOINT_END) as usize);
    }
    (blocks - layout.data_start() as usize)
        .saturating_sub(live)
        .min(free)
}

/// Free runs in reverse order. The entire published generation stays
/// pinned, including files removed or truncated by not-yet-checkpointed
/// operations. Newly allocated blocks are consumed only once per commit.
struct FreeSpace(Vec<core::ops::Range<u64>>);

impl FreeSpace {
    // File allocation consumes low addresses first. Place large checkpoints
    // at the other end, keeping the legacy bank address unambiguous on mount.
    fn take_metadata(&mut self, blocks: u64, legacy: u64) -> KResult<core::ops::Range<u64>> {
        for (index, run) in self.0.iter_mut().enumerate() {
            if run.end - run.start < blocks {
                continue;
            }
            let mut start = run.end - blocks;
            if start == legacy {
                if start == run.start {
                    continue;
                }
                start -= 1;
            }
            run.end = start;
            if run.is_empty() {
                self.0.remove(index);
            }
            return Ok(start..start + blocks);
        }
        Err(Errno::ENOSPC)
    }

    fn take(&mut self, logical: usize, bytes: usize) -> KResult<Extent> {
        let run = self.0.last_mut().ok_or(Errno::ENOSPC)?;
        let blocks = (run.end - run.start).min((bytes / B) as u64);
        let physical_block = run.start;
        run.start += blocks;
        if run.start == run.end {
            self.0.pop();
        }
        Ok(Extent {
            logical,
            physical_block,
            len: blocks as usize * B,
        })
    }
}

struct Fork {
    data: Arc<RwLock<FileData>>,
    size: usize,
    blocks: u64,
    extents: Vec<Extent>,
    writes: Vec<Extent>,
}

impl Fork {
    fn plan(data: Arc<RwLock<FileData>>, free: &mut FreeSpace) -> KResult<Self> {
        let file = data.read();
        let size = file.size;
        let blocks = size.div_ceil(B) as u64;
        let end = size.checked_next_multiple_of(B).ok_or(Errno::ENOSPC)?;
        let clean = file.unchanged_extents();
        drop(file);
        let mut fork = Self {
            data,
            size,
            blocks,
            extents: Vec::new(),
            writes: Vec::new(),
        };
        let mut pos = 0;
        for extent in clean {
            fork.allocate(free, pos, extent.logical)?;
            pos = extent.logical + extent.len;
            fork.push(extent);
        }
        fork.allocate(free, pos, end)?;
        Ok(fork)
    }

    fn allocate(&mut self, free: &mut FreeSpace, mut pos: usize, end: usize) -> KResult<()> {
        while pos < end {
            let extent = free.take(pos, end - pos)?;
            pos += extent.len;
            self.writes.push(extent);
            self.push(extent);
        }
        Ok(())
    }

    // Consecutive logical blocks with consecutive addresses need only
    // one catalog and extent-reference entry, even across checkpoints.
    fn push(&mut self, extent: Extent) {
        if let Some(last) = self.extents.last_mut() {
            if last.physical_block + (last.len / B) as u64 == extent.physical_block {
                last.len += extent.len;
                return;
            }
        }
        self.extents.push(extent);
    }

    fn write(
        &self,
        dev: &dyn Device,
        batch: &mut Batch,
        mut read: impl FnMut(usize, &mut [u8]) -> Result<(), DataError>,
    ) -> KResult<()> {
        let data = self.data.read();
        for extent in &self.writes {
            let mut done = 0;
            while done < extent.len {
                let offset = extent.logical + done;
                let addr = extent.physical_block + (done / B) as u64;
                let buf = batch.reserve(dev, addr, extent.len - done)?;
                let n = buf.len().min(self.size - offset);
                let count = data
                    .read_at(offset, &mut buf[..n], &mut read)
                    .map_err(|_| Errno::EIO)?;
                if count != n {
                    return Err(Errno::EIO);
                }
                buf[n..].fill(0);
                done += buf.len();
            }
        }
        Ok(())
    }
}

struct Image {
    layout: Layout,
    free: FreeSpace,
    extents: meta::FileExtentMap,
    data: Vec<Fork>,
    metadata: Vec<Block>,
    next: u64,
    next_oid: u64,
    next_cnid: u64,
    files: u64,
    dirs: u64,
    symlinks: u64,
    other: u64,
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

fn inode_value(
    inode: &JInodeVal,
    parent: u64,
    name: &[u8],
    mode: u16,
    fork: Option<&Fork>,
) -> Vec<u8> {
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

impl Image {
    fn new(layout: Layout, free: FreeSpace, next_oid: u64, next_cnid: u64) -> Self {
        // Reserve fixed addresses for NX omap and its root, APSB, and
        // the volume omap. Tree blocks follow these four objects.
        let next = layout.meta_start + 4;
        Self {
            layout,
            free,
            extents: BTreeMap::new(),
            data: Vec::new(),
            metadata: Vec::new(),
            next,
            next_oid,
            next_cnid,
            files: 0,
            dirs: 0,
            symlinks: 0,
            other: 0,
        }
    }

    /// The two input windows and the output buffer are each capped at
    /// 1 MiB and released before publication and the in-memory rebase.
    fn stage(&mut self, dev: &dyn Device) -> KResult<()> {
        let mut batch = Batch {
            first: 0,
            data: scratch(dev)?,
            used: 0,
        };
        let native_end = self.layout.blocks as usize * B;
        let capacity = dev.capacity().ok_or(Errno::EIO)?;
        let mut native = Window::default();
        let mut journal = Window::default();
        for fork in &self.data {
            fork.write(dev, &mut batch, |pos, dst| {
                if pos < native_end {
                    native.read(dev, native_end, pos, dst)
                } else {
                    journal.read(dev, capacity, pos, dst)
                }
            })?;
        }
        self.metadata.sort_unstable_by_key(|&(addr, _)| addr);
        for (addr, block) in &self.metadata {
            batch.reserve(dev, *addr, B)?.copy_from_slice(block);
        }
        batch.flush(dev)
    }

    fn catalog(&mut self, map: &mut FsMap) -> KResult<(pack::Records, pack::Records)> {
        let mut items = pack::Records::default();
        let mut refs = pack::Records::default();
        let mut names = BTreeMap::new();
        let mut children = BTreeMap::new();
        let mut folded_names = Vec::new();
        let mut normalized = Vec::new();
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
            let mode = match DrecFlags::from_bits(v.flags) {
                Some(DrecFlags::DT_DIR) => meta::S_IFDIR,
                Some(DrecFlags::DT_REG) => meta::S_IFREG,
                Some(DrecFlags::DT_FIFO) => meta::S_IFIFO,
                Some(DrecFlags::DT_LNK) => meta::S_IFLNK,
                _ => return Err(Errno::EINVAL),
            };
            let dir = mode == meta::S_IFDIR;
            if parent == meta::ROOT_DIR_RECORD_ID {
                check(dir && matches!((id, name), (2, "root") | (3, "private-dir")))?;
            } else {
                *children.entry(parent).or_insert(0i32) += 1;
            }
            // validate() admits only the case-insensitive mkapfs profile.
            if !names::supported(name) {
                return Err(Errno::EOPNOTSUPP);
            }
            let offset = normalized.len();
            let hash = names::hash_into(name, true, &mut normalized) << meta::J_DREC_HASH_SHIFT;
            folded_names.push((parent, offset..normalized.len()));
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
            let index = items.push((dkey, value));
            let entry = names.entry(id).or_insert((mode, parent, index, 0));
            check(entry.0 == mode)?;
            entry.3 += 1;
        }
        // Compare full normalized names within each parent. Hash
        // collisions are possible and do not imply duplicate names.
        let compare = |a: &(u64, core::ops::Range<usize>), b: &(u64, core::ops::Range<usize>)| {
            a.0.cmp(&b.0)
                .then_with(|| normalized[a.1.clone()].cmp(&normalized[b.1.clone()]))
        };
        folded_names.sort_unstable_by(compare);
        check(
            folded_names
                .windows(2)
                .all(|pair| !compare(&pair[0], &pair[1]).is_eq()),
        )?;
        drop(folded_names);
        drop(normalized);
        check(
            names.len() == map.inode_map.len() && names.contains_key(&2) && names.contains_key(&3),
        )?;
        for parent in children.keys() {
            check(
                names
                    .get(parent)
                    .is_some_and(|entry| entry.0 == meta::S_IFDIR),
            )?;
        }
        for (id, (mode, parent, index, links)) in names {
            let node = map.inode_map.get(&JInodeKey::new(id)).unwrap().clone();
            let inode = node.read();
            check(inode.private_id == id && inode.internal_flags == 0)?;
            let fork = if mode == meta::S_IFDIR {
                check(
                    links == 1
                        && inode.parent_id == parent
                        && children.get(&id).copied().unwrap_or(0) == inode.nchildren_or_link,
                )?;
                if id >= 16 {
                    self.dirs += 1;
                }
                None
            } else if mode == meta::S_IFLNK {
                check(links == 1 && inode.nchildren_or_link == 1)?;
                let target = map.symlinks.get(&id).ok_or(Errno::EINVAL)?;
                let mut attr = key(id, meta::APFS_TYPE_XATTR);
                attr.extend((meta::SYMLINK_XATTR.len() as u16).to_le_bytes());
                attr.extend(meta::SYMLINK_XATTR);
                let mut value = meta::SYMLINK_FLAGS.to_le_bytes().to_vec();
                value.extend(((target.len() + 1) as u16).to_le_bytes());
                value.extend_from_slice(target);
                value.push(0);
                items.push((attr, value));
                self.symlinks += 1;
                None
            } else if mode == meta::S_IFIFO {
                check(links == inode.nchildren_or_link)?;
                self.other += 1;
                None
            } else {
                check(links == inode.nchildren_or_link)?;
                self.files += 1;
                let data = map.data_for(id, &inode)?;
                let fork = Fork::plan(data, &mut self.free)?;
                if fork.blocks > 0 {
                    items.push((
                        key(id, meta::APFS_TYPE_DSTREAM_ID),
                        1u32.to_le_bytes().to_vec(),
                    ));
                }
                for extent in &fork.extents {
                    let start = extent.physical_block;
                    let blocks = (extent.len / B) as u64;
                    self.extents.insert(
                        meta::JFileExtentKey {
                            hdr: meta::JKey {
                                obj_id_and_type: id | ((meta::APFS_TYPE_FILE_EXTENT as u64) << 60),
                            },
                            logical_addr: extent.logical as u64,
                        },
                        meta::JFileExtentVal {
                            len_and_flags: extent.len as u64,
                            phys_block_num: start,
                            crypto_id: 0,
                        },
                    );
                    let mut ext = key(id, meta::APFS_TYPE_FILE_EXTENT);
                    ext.extend((extent.logical as u64).to_le_bytes());
                    let mut val = (extent.len as u64).to_le_bytes().to_vec();
                    val.extend(start.to_le_bytes());
                    val.extend(0u64.to_le_bytes());
                    items.push((ext, val));
                    let mut physical = (blocks | (1u64 << 60)).to_le_bytes().to_vec();
                    physical.extend(id.to_le_bytes());
                    physical.extend(1u32.to_le_bytes());
                    refs.push((key(start, meta::APFS_TYPE_EXTENT), physical));
                }
                self.data.push(fork);
                self.data.last()
            };
            // Dentry keys store the name after the 12-byte key header,
            // followed by a NUL. Offsets stay valid until the final sort.
            let dkey = items.key(index);
            let value = inode_value(&inode, parent, &dkey[12..dkey.len() - 1], mode, fork);
            items.push((key(id, meta::APFS_TYPE_INODE), value));
        }
        check(self.symlinks == map.symlinks.len() as u64)?;
        // Rotate the type into the low bits to order by (oid, type).
        items.sort_keys_by(|a, b| {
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
        // Reused and newly allocated runs can occur in any physical order.
        refs.sort_keys_by(|a, b| u64_at(a, 0).cmp(&u64_at(b, 0)));
        Ok((items, refs))
    }

    /// Reserve the root before allocating any child physical nodes.
    fn physical_tree(&mut self, records: impl Into<pack::Records>, subtype: u32) -> KResult<u64> {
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
        let nodes = pack::tree(catalog, xid, ROOT_TREE, &mut self.next_oid, 14, false, None)?;
        // Four header objects, catalog, volume OMAP, extent references
        // and the empty snapshot tree. Assign physical addresses only once.
        let needed = 4
            + nodes.len() as u64
            + pack::uniform_blocks(nodes.len(), 16, 16, true) as u64
            + pack::uniform_blocks(self.extents.len(), 8, 20, false) as u64
            + 1;
        if needed > SLOT_BLOCKS {
            let run = self
                .free
                .take_metadata(needed, self.layout.legacy_bank().start)?;
            self.layout.meta_start = run.start;
            self.layout.meta_end = run.end;
            self.next = run.start + 4;
        }
        let mut omap = Vec::with_capacity(nodes.len());
        let base = self.layout.meta_start;
        for (oid, node) in nodes {
            omap.push(omap_item(oid, xid, self.next));
            self.metadata.push((self.next, node));
            self.next += 1;
        }
        omap.sort_unstable_by_key(|(k, _)| u64_at(k, 0));
        let volmap = self.physical_tree(omap, 11)?;
        let extents = self.physical_tree(refs, 15)?;
        let snapshots = self.physical_tree(Vec::new(), 16)?;
        check(self.next == base + needed && self.next <= self.layout.meta_end)?;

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
        let data_blocks = self.data.iter().map(|f| f.blocks).sum::<u64>();
        let allocated = self.next - base - 3 + data_blocks;
        let reused = data_blocks
            - self
                .data
                .iter()
                .flat_map(|f| &f.writes)
                .map(|e| (e.len / B) as u64)
                .sum::<u64>();
        let previous = u64_at(&volume, 88);
        let total = u64_at(&volume, 224)
            .checked_add(allocated - reused)
            .ok_or(Errno::EOVERFLOW)?;
        let freed = u64_at(&volume, 232)
            .checked_add(previous.checked_sub(reused).ok_or(Errno::EINVAL)?)
            .ok_or(Errno::EOVERFLOW)?;
        // mkapfs does not include the five format-time blocks in these counters.
        set64(&mut volume, 88, allocated);
        set64(&mut volume, 128, base + 3);
        set64(&mut volume, 144, extents);
        set64(&mut volume, 152, snapshots);
        set64(&mut volume, 176, self.next_cnid);
        set64(&mut volume, 184, self.files);
        set64(&mut volume, 192, self.dirs);
        set64(&mut volume, 200, self.symlinks);
        set64(&mut volume, 208, self.other);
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

    /// Rebuild the spaceman and its directly addressed CIBs. The currently valid and preceding
    /// internal-pool bitmaps stay out of the free ring.
    fn spaceman(&mut self, sm: &mut [u8]) -> KResult<()> {
        let layout = &self.layout;
        let xid = layout.xid;
        let mut bitmap = vec![0; B * layout.chunks as usize];
        mark(&mut bitmap, 0, CHECKPOINT_END);
        mark(&mut bitmap, IP_BITMAP, IP_BASE + layout.pool_blocks);
        mark(&mut bitmap, layout.meta_start, self.next);
        for extent in self.data.iter().flat_map(|f| &f.extents) {
            let start = extent.physical_block;
            mark(&mut bitmap, start, start + (extent.len / B) as u64);
        }
        let mut ip = vec![0; B];
        let mut cibs = vec![vec![0; B]; layout.cibs as usize];
        let mut available = 0;
        for (i, bits) in bitmap.chunks_exact(B).enumerate() {
            let start = i as u64 * BLOCKS_PER_CHUNK;
            let count = (layout.blocks - start).min(BLOCKS_PER_CHUNK);
            let used = bits.iter().map(|b| b.count_ones()).sum::<u32>();
            let cib = &mut cibs[i / CHUNKS_PER_CIB as usize];
            let pos = 40 + (i % CHUNKS_PER_CIB as usize) * 32;
            set64(cib, pos, xid);
            set64(cib, pos + 8, start);
            set32(cib, pos + 16, count as u32);
            set32(cib, pos + 20, count as u32 - used);
            available += count - used as u64;
            if used != 0 {
                let addr = layout.ip_start + i as u64;
                set64(cib, pos + 24, addr);
                self.metadata.push((addr, bits.to_vec()));
                mark(&mut ip, addr - IP_BASE, addr - IP_BASE + 1);
            }
        }
        for (i, mut cib) in cibs.into_iter().enumerate() {
            let addr = layout.ip_start + layout.chunks + i as u64;
            let left = layout.chunks - i as u64 * CHUNKS_PER_CIB;
            set32(&mut cib, 24, 0x4000_0007);
            set32(&mut cib, 32, i as u32);
            set32(&mut cib, 36, left.min(CHUNKS_PER_CIB) as u32);
            seal(&mut cib, addr, xid)?;
            self.metadata.push((addr, cib));
            mark(&mut ip, addr - IP_BASE, addr - IP_BASE + 1);
            set64(sm, 384 + 8 * i, addr);
        }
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
        Ok(())
    }
}

fn mark(bits: &mut [u8], start: u64, end: u64) {
    let mut pos = start as usize;
    let end = end as usize;
    while pos < end && pos % 8 != 0 {
        bits[pos / 8] |= 1 << (pos % 8);
        pos += 1;
    }
    if pos < end {
        bits[pos / 8..end / 8].fill(0xff);
        if end % 8 != 0 {
            bits[end / 8] |= (1 << (end % 8)) - 1;
        }
    }
}

/// Derive candidate free runs from *all* extents in the published catalog.
/// The caller also verifies the corresponding spaceman bits before using
/// any run. Never infer free space from the post-replay namespace.
fn allocations(
    old: &Layout,
    base: u64,
    allocated: u64,
    map: &FsMap,
    expected: &mut [u8],
) -> KResult<FreeSpace> {
    let data_blocks = map.committed_data_blocks as u64;
    let metadata = allocated.checked_sub(data_blocks).ok_or(Errno::EINVAL)?;
    check(metadata >= 5 && allocated <= old.blocks)?;
    let mut used = Vec::new();
    let mut bounds = old.data_start()..old.blocks;
    if old.xid == 1 {
        check(base == NX_OMAP && map.file_extent_map.is_empty())?;
        mark(expected, base, base + 8);
    } else if base == old.meta_start {
        let end = base + 3 + metadata;
        check(end <= old.meta_end)?;
        mark(expected, base, end);
    } else if base == old.legacy_bank().start {
        // A legacy bank has four header objects, then contiguous file
        // data, then tree nodes. Pin both metadata runs during migration.
        let bank = old.legacy_bank();
        let end = base + 3 + allocated;
        check(end <= bank.end)?;
        bounds = base + 4..base + 4 + data_blocks;
        used.push(base..bounds.start);
        used.push(bounds.end..end);
    } else {
        // An oversized checkpoint occupies one contiguous run, including
        // the three objects excluded from the volume allocation count.
        // Pin it alongside the file extents and verify every spaceman bit.
        let span = 3 + metadata;
        check(
            span > SLOT_BLOCKS
                && base >= old.data_start()
                && base.checked_add(span).is_some_and(|end| end <= old.blocks),
        )?;
        used.push(base..base + span);
    }

    let mut count = 0;
    for (key, value) in &map.file_extent_map {
        let blocks = value.block_len() as u64;
        let start = value.phys_block_num;
        check(
            key.logical_addr % B as u64 == 0
                && value.crypto_id == 0
                && blocks > 0
                && value.len_and_flags == blocks * B as u64
                && start >= bounds.start
                && start
                    .checked_add(blocks)
                    .is_some_and(|end| end <= bounds.end),
        )?;
        count += blocks;
        used.push(start..start + blocks);
    }
    check(count == data_blocks)?;
    used.sort_unstable_by_key(|r| r.start);
    let mut cursor = old.data_start();
    let mut runs = Vec::new();
    for run in used {
        check(cursor <= run.start)?;
        if cursor < run.start {
            runs.push(cursor..run.start);
        }
        mark(expected, run.start, run.end);
        cursor = run.end;
    }
    if cursor < old.blocks {
        runs.push(cursor..old.blocks);
    }
    runs.reverse();
    Ok(FreeSpace(runs))
}

/// Layout validation is deliberately narrow. Never treat unaccounted
/// blocks on another volume, a shared extent or a snapshot as free.
fn validate(
    fs: &AppleFileSystem,
    nx: &[u8],
    sm: &[u8],
    vol: &[u8],
    old: &Layout,
    map: &FsMap,
) -> KResult<FreeSpace> {
    let xid = old.xid;
    let fresh = xid == 1;
    let base = u64_at(nx, 160);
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
            && u64_at(vol, 56) == meta::APFS_INCOMPAT_CASE_INSENSITIVE
            && u64_at(vol, 72) == 0
            && u64_at(vol, 80) == 0
            && u64_at(vol, 128) == base + 3
            && u64_at(vol, 136) == ROOT_TREE
            && u64_at(vol, 160) == 0
            && u64_at(vol, 168) == 0
            && u64_at(vol, 216) == 0
            && u64_at(vol, 264) == 1
            && vol[272..].starts_with(b"mkapfs by eafer ")
            && if fresh {
                u64_at(vol, 88) == 5
                    && u64_at(vol, 176) == 16
                    && u64_at(vol, 184) == 0
                    && u64_at(vol, 192) == 0
                    && u64_at(vol, 200) == 0
                    && u64_at(vol, 208) == 0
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
            && u32_at(sm, 40) as u64 == CHUNKS_PER_CIB
            && u64_at(sm, 64) == old.cibs
            && u32_at(sm, 80) == 384
            && u32_at(sm, 128) as u64 == 384 + 8 * old.cibs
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
    let first_cib = if fresh {
        IP_BASE + 1
    } else {
        old.ip_start + old.chunks
    };
    let mut cibs = Vec::new();
    for index in 0..old.cibs {
        let addr = u64_at(sm, 384 + 8 * index as usize);
        check(addr == first_cib + index)?;
        let cib = read_object(&fs.device, addr)?;
        let left = old.chunks - index * CHUNKS_PER_CIB;
        check(
            u64_at(&cib, 8) == addr
                && u64_at(&cib, 16) == xid
                && u32_at(&cib, 24) == 0x4000_0007
                && u32_at(&cib, 32) as u64 == index
                && u32_at(&cib, 36) as u64 == left.min(CHUNKS_PER_CIB),
        )?;
        cibs.push(cib);
    }
    let mut expected = vec![0; old.chunks as usize * B];
    mark(&mut expected, 0, CHECKPOINT_END);
    mark(&mut expected, IP_BITMAP, IP_BASE + old.pool_blocks);
    let space = allocations(old, base, u64_at(vol, 88), map, &mut expected)?;
    if base >= old.data_start() && base != old.legacy_bank().start {
        let end = base + 3 + u64_at(vol, 88) - map.committed_data_blocks as u64;
        check(u64_at(vol, 152) == end - 1 && (base + 4..end - 1).contains(&u64_at(vol, 144)))?;
    }
    let mut ip = vec![0; B];
    mark(&mut ip, first_cib - IP_BASE, first_cib - IP_BASE + old.cibs);
    let mut free = 0;
    for (i, bits) in expected.chunks_exact(B).enumerate() {
        let start = i as u64 * BLOCKS_PER_CHUNK;
        let count = (old.blocks - start).min(BLOCKS_PER_CHUNK) as u32;
        let available = count - bits.iter().map(|b| b.count_ones()).sum::<u32>();
        let cib = &cibs[i / CHUNKS_PER_CIB as usize];
        let off = 40 + (i % CHUNKS_PER_CIB as usize) * 32;
        check(
            u64_at(cib, off) == xid
                && u64_at(cib, off + 8) == start
                && u32_at(cib, off + 16) == count
                && u32_at(cib, off + 20) == available,
        )?;
        free += available as u64;
        let addr = u64_at(cib, off + 24);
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
    )?;
    Ok(space)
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
        // Checkpoint construction reads the mapped ranges directly from
        // disk. Publish the whole suffix first, even if a later step fails.
        log.flush(&*self.device)?;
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
        let base = u64_at(&nx, 160);
        check(if xid == 1 {
            base == NX_OMAP
        } else {
            base == old.meta_start || (old.data_start()..=old.blocks - 4).contains(&base)
        })?;
        let vol = read_object(&self.device, base + 2)?;
        let mut sm = read_object(&self.device, 65 + data + 3)?;
        let free = validate(self, &nx, &sm, &vol, &old, &map)?;
        check(
            !map.unsupported_records && map.dir_stat_map.is_empty() && map.phys_ext_map.is_empty(),
        )?;
        let mut occupied = volume.occupied_inode_numbers.write();
        let next_cnid = (occupied.last().copied().unwrap_or(0) + 1).max(u64_at(&vol, 176));
        check((16..=OBJ_ID_MASK).contains(&next_cnid))?;
        let xid = xid + 1;
        let mut image = Image::new(Layout::new(blocks, xid)?, free, u64_at(&nx, 88), next_cnid);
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
        set64(&mut nx, 160, image.layout.meta_start);
        seal(&mut nx, 1, xid)?;

        // No writes until every extent and tree has fit and all source
        // metadata has been checked. A crash here leaves the old NXSB.
        let dev = &*self.device;
        image.stage(dev)?;
        dev.sync()?;
        // The publication write might have reached storage even on a
        // short write or failed barrier. Require remount before appending.
        if write_blocks(dev, 2 + next_desc, &nx)
            .and_then(|()| dev.sync())
            .is_err()
        {
            log.fail();
            return Err(Errno::EIO);
        }
        map.file_extent_map = image.extents;
        map.committed_data_blocks = image.data.iter().map(|fork| fork.blocks as usize).sum();
        for fork in image.data {
            fork.data.write().rebase(fork.extents);
        }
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
            image.next - image.layout.meta_start + map.committed_data_blocks as u64
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_insensitive_directory_keys() {
        let key = |name| {
            let mut bytes = Vec::new();
            let hash = names::hash_into(name, true, &mut bytes);
            (hash << meta::J_DREC_HASH_SHIFT, bytes)
        };
        assert_eq!(key("root").0, 0xb671_e400);
        assert_eq!(key("private-dir").0, 0xaca6_8c00);
        assert_eq!(key("ROOT"), key("root"));
        assert_eq!(key("É"), key("e\u{301}"));
        assert_eq!(key("Straße"), key("STRASSE"));
        assert_eq!(key("ﬃ"), key("ffi"));
        assert_ne!(key("目录"), key("文件"));
    }

    #[test]
    fn fixed_metadata_slots_stay_outside_the_data_pool() {
        assert!(Layout::new(32767, 1).is_err());
        assert!(Layout::new((MAX_CONTAINER / B) as u64 + 1, 1).is_err());
        for blocks in [
            32768,
            102400,
            126 * BLOCKS_PER_CHUNK + 1,
            (MAX_CONTAINER / B) as u64,
        ] {
            let odd = Layout::new(blocks, 3).unwrap();
            let even = Layout::new(blocks, 4).unwrap();
            assert!(odd.ip_start + odd.chunks + odd.cibs <= even.ip_start);
            assert!(even.ip_start + even.chunks + even.cibs <= IP_BASE + odd.pool_blocks);
            assert!(CHECKPOINT_END <= odd.meta_start);
            assert!(odd.meta_end <= even.meta_start);
            assert!(even.meta_end <= NX_OMAP);
            assert_eq!(odd.data_start(), even.data_start());
            assert!(even.data_start() < blocks);
        }
    }

    #[test]
    fn overflow_uses_only_contiguous_free_blocks_and_pins_the_published_run() {
        let layout = Layout::new(102400, 4).unwrap();
        let legacy = layout.legacy_bank().start;
        let needed = SLOT_BLOCKS + 1;
        let mut space = FreeSpace(vec![legacy..legacy + needed, 40000..40020]);
        assert!(matches!(
            space.take_metadata(needed, legacy),
            Err(Errno::ENOSPC)
        ));
        space.0[0].start -= 1;
        let run = space.take_metadata(needed, legacy).unwrap();
        assert_eq!(run, legacy - 1..legacy - 1 + needed);
        assert_eq!(space.0, vec![40000..40020]);

        let mut bitmap = vec![0; B * layout.chunks as usize];
        let map = FsMap::default();
        let free = allocations(&layout, run.start, needed - 3, &map, &mut bitmap).unwrap();
        assert_eq!(
            free.0,
            vec![run.end..layout.blocks, layout.data_start()..run.start]
        );
        assert!(allocations(
            &layout,
            layout.blocks - needed + 1,
            needed - 3,
            &map,
            &mut bitmap
        )
        .is_err());
        assert!(allocations(&layout, run.start, SLOT_BLOCKS - 3, &map, &mut bitmap).is_err());
    }

    #[test]
    fn one_contiguous_run_per_write_and_no_reuse_of_live_blocks() {
        let layout = Layout::new((MAX_CONTAINER / B) as u64, 3).unwrap();
        let start = layout.data_start();
        let size = 11usize << 30;
        let file = Arc::new(RwLock::new(FileData::new(size, vec![]).unwrap()));
        let mut free = FreeSpace(vec![start..layout.blocks]);
        let initial = Fork::plan(file.clone(), &mut free).unwrap();
        assert!(initial.blocks > layout.legacy_bank().end - layout.legacy_bank().start);
        assert_eq!(initial.writes.len(), 1);
        file.write().rebase(initial.extents);

        // A 64 KiB patch in the middle of the large file must CoW only
        // sixteen blocks. Failure to fit must leave the original map intact.
        let offset = 5usize << 30;
        let len = 16 * B;
        file.write().map_range(offset, MAX_CONTAINER, len).unwrap();
        let first_free = start + initial.blocks;
        let mut short = FreeSpace(vec![first_free..first_free + 15]);
        assert!(matches!(
            Fork::plan(file.clone(), &mut short),
            Err(Errno::ENOSPC)
        ));
        let patch = Fork::plan(file, &mut free).unwrap();
        assert_eq!(
            patch.writes,
            [Extent {
                logical: offset,
                physical_block: first_free,
                len
            }]
        );
        assert_eq!(patch.extents.len(), 3);
        assert_eq!(patch.extents[0].physical_block, start);
        assert_eq!(
            patch.extents[2].physical_block,
            start + ((offset + len) / B) as u64
        );
    }

    #[test]
    fn partial_last_chunk_in_second_cib() {
        let boundary = CHUNKS_PER_CIB * BLOCKS_PER_CHUNK;
        let layout = Layout::new(boundary + 128, 2).unwrap();
        assert_eq!(layout.cibs, 2);
        let mut image = Image::new(layout, FreeSpace(vec![boundary..boundary + 128]), 0x464, 16);
        let data = Arc::new(RwLock::new(FileData::new(3 * B, vec![]).unwrap()));
        image.data.push(Fork::plan(data, &mut image.free).unwrap());
        let mut sm = vec![0; B];
        image.spaceman(&mut sm).unwrap();
        let get = |id| {
            &image
                .metadata
                .iter()
                .find(|(addr, _)| *addr == id)
                .unwrap()
                .1
        };
        let first = get(u64_at(&sm, 384));
        let second = get(u64_at(&sm, 392));
        assert_eq!(u32_at(first, 36) as u64, CHUNKS_PER_CIB);
        assert_eq!(u32_at(second, 32), 1);
        assert_eq!(u32_at(second, 36), 1);
        assert_eq!(u64_at(second, 48), boundary);
        assert_eq!(u32_at(second, 56), 128);
        assert_eq!(u32_at(second, 60), 125);
        assert_eq!(get(u64_at(second, 64))[0], 0b111);
        assert_eq!(u64_at(second, 0), calc_fletcher64(&second[8..]).unwrap());
    }

    #[test]
    fn spaceman_uses_only_current_generation_after_ring_wrap() {
        let mut image = Image::new(
            Layout::new(102400, 17).unwrap(),
            FreeSpace(Vec::new()),
            0x464,
            16,
        );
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
        assert!(allocated(image.layout.meta_start));
        assert!(!allocated(image.next));
        assert_eq!(u64_at(cib, 64 + 32), 0);
        assert_eq!(u64_at(cib, 64 + 64), 0);
        assert_eq!(u64_at(cib, 64 + 96), 0);
    }
}
