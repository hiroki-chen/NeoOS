use core::fmt::{Debug, Error, Formatter};

use crate::{
    error::{Errno, KResult},
    vfs::{self, Create, DirEntry, Inode},
};
use alloc::{
    collections::BTreeMap,
    string::String,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
mod device;
pub use device::Device;
use device::Dirty;
use spin::RwLock;

pub mod structs;
pub use structs::*;

use bitvec::{order::Lsb0, vec::BitVec};

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use crate::{function, ktrace};
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
use log::trace as ktrace;

trait DeviceExt: Device {
    fn read_block(&self, id: BlockId, offset: usize, buf: &mut [u8]) -> KResult<()> {
        debug_assert!(offset + buf.len() <= BLKSIZE);
        match self.read_at(id * BLKSIZE + offset, buf) {
            Ok(len) if len == buf.len() => Ok(()),
            _ => Err(Errno::EIO),
        }
    }

    fn write_block(&self, id: BlockId, offset: usize, buf: &[u8]) -> KResult<()> {
        debug_assert!(offset + buf.len() <= BLKSIZE);
        match self.write_at(id * BLKSIZE + offset, buf) {
            Ok(len) if len == buf.len() => Ok(()),
            _ => Err(Errno::EIO),
        }
    }

    /// Load struct `T` from given block in device
    fn load_struct<T: AsBuf>(&self, id: BlockId) -> KResult<T> {
        // AsBuf guarantees all byte patterns are valid, including zeros.
        let mut s: T = unsafe { core::mem::zeroed() };
        self.read_block(id, 0, s.as_buf_mut())?;
        Ok(s)
    }
}

impl DeviceExt for dyn Device {}

pub struct SimpleFileSystem {
    /// on-disk superblock
    super_block: RwLock<Dirty<SuperBlock>>,
    /// blocks in use are mared 0
    free_map: RwLock<Dirty<BitVec<u8, Lsb0>>>,
    /// inode list
    inodes: RwLock<BTreeMap<INodeId, Weak<INodeImpl>>>,
    /// device
    device: Arc<dyn Device>,
    /// Pointer to self, used by INodes
    self_ptr: Weak<SimpleFileSystem>,
}

impl vfs::FileSystem for SimpleFileSystem {
    /// Write back super block if dirty
    fn sync(&self) -> KResult<()> {
        // order is important, see issue #18
        let mut free_map = self.free_map.write();
        let mut super_block = self.super_block.write();
        if super_block.dirty() {
            self.device
                .write_at(BLKSIZE * BLKN_SUPER, super_block.as_buf())?;
            super_block.sync();
        }
        if free_map.dirty() {
            let data = free_map.as_raw_slice();
            for i in 0..super_block.freemap_blocks as usize {
                self.device.write_at(
                    BLKSIZE * (BLKN_FREEMAP + i),
                    &data[i * BLKSIZE..(i + 1) * BLKSIZE],
                )?;
            }
            free_map.sync();
        }
        drop(super_block);
        drop(free_map);
        self.flush_weak_inodes();
        for inode in self.inodes.read().values() {
            if let Some(inode) = inode.upgrade() {
                inode.sync()?;
            }
        }
        self.device.sync()?;
        Ok(())
    }

    fn root_inode(&self) -> Arc<dyn vfs::Inode> {
        self.get_inode(BLKN_ROOT)
    }

    fn info(&self) -> vfs::FsInfo {
        let sb = self.super_block.read();
        vfs::FsInfo {
            magic: MAGIC,
            bsize: BLKSIZE,
            frsize: BLKSIZE,
            blocks: sb.blocks as usize,
            bfree: sb.unused_blocks as usize,
            bavail: sb.unused_blocks as usize,
            files: sb.blocks as usize,        // inaccurate
            ffree: sb.unused_blocks as usize, // inaccurate
            namemax: MAX_FNAME_LEN,
        }
    }
}

impl SimpleFileSystem {
    /// Load SFS from device
    pub fn open(device: Arc<dyn Device>) -> KResult<Arc<Self>> {
        let super_block = device.load_struct::<SuperBlock>(BLKN_SUPER)?;
        if !super_block.check() {
            return Err(Errno::EINVAL);
        }
        let mut freemap_disk = vec![0u8; BLKSIZE * super_block.freemap_blocks as usize];
        for i in 0..super_block.freemap_blocks as usize {
            device.read_block(
                BLKN_FREEMAP + i,
                0,
                &mut freemap_disk[i * BLKSIZE..(i + 1) * BLKSIZE],
            )?;
        }

        Ok(SimpleFileSystem {
            super_block: RwLock::new(Dirty::new(super_block)),
            free_map: RwLock::new(Dirty::new(BitVec::from_vec(freemap_disk))),
            inodes: RwLock::new(BTreeMap::new()),
            device,
            self_ptr: Weak::default(),
        }
        .wrap())
    }
    /// Create a new SFS on blank disk
    pub fn create(device: Arc<dyn Device>, space: usize) -> KResult<Arc<Self>> {
        let blocks = space.div_ceil(BLKSIZE);
        let freemap_blocks = blocks.div_ceil(BLKBITS);
        assert!(blocks >= 16, "space too small");

        let super_block = SuperBlock {
            magic: MAGIC,
            blocks: blocks as u32,
            unused_blocks: (blocks - BLKN_FREEMAP - freemap_blocks) as u32,
            info: Str32::from(DEFAULT_INFO),
            freemap_blocks: freemap_blocks as u32,
        };
        let free_map = {
            let mut bitset = BitVec::repeat(false, freemap_blocks * BLKBITS);
            bitset[BLKN_FREEMAP + freemap_blocks..blocks].fill(true);
            bitset
        };

        let sfs = SimpleFileSystem {
            super_block: RwLock::new(Dirty::new_dirty(super_block)),
            free_map: RwLock::new(Dirty::new_dirty(free_map)),
            inodes: RwLock::new(BTreeMap::new()),
            device,
            self_ptr: Weak::default(),
        }
        .wrap();

        // Init root Inode
        let root = sfs._new_inode(BLKN_ROOT, Dirty::new_dirty(DiskINode::new(FileType::DIR)));
        root.init_direntry(BLKN_ROOT)?;
        root.nlinks_inc(); //for .
        root.nlinks_inc(); //for ..(root's parent is itself)
        root.sync()?;

        Ok(sfs)
    }
    /// Wrap pure SimpleFileSystem with Arc
    /// Used in constructors
    fn wrap(self) -> Arc<Self> {
        Arc::new_cyclic(|this| Self {
            self_ptr: this.clone(),
            ..self
        })
    }

    /// Allocate a block, return block id
    fn alloc_block(&self) -> Option<usize> {
        let mut free_map = self.free_map.write();
        let id = free_map.alloc();
        if let Some(block_id) = id {
            let mut super_block = self.super_block.write();
            if super_block.unused_blocks == 0 {
                free_map.set(block_id, true);
                return None;
            }
            super_block.unused_blocks -= 1; // will not underflow
            ktrace!("alloc block {:#x}", block_id);
        }
        id
    }
    /// Free a block
    fn free_block(&self, block_id: usize) {
        let mut free_map = self.free_map.write();
        assert!(!free_map[block_id]);
        free_map.set(block_id, true);
        self.super_block.write().unused_blocks += 1;
        ktrace!("free block {:#x}", block_id);
    }

    // Concurrent misses must agree on one lock for the inode.
    fn _new_inode(&self, id: INodeId, disk_inode: Dirty<DiskINode>) -> Arc<INodeImpl> {
        let mut inodes = self.inodes.write();
        if let Some(cached) = inodes.get(&id).and_then(Weak::upgrade) {
            return cached;
        }
        let device_inode_id = disk_inode.device_inode_id;
        let inode = Arc::new(INodeImpl {
            id,
            disk_inode: RwLock::new(disk_inode),
            fs: self.self_ptr.upgrade().unwrap(),
            device_inode_id,
        });
        inodes.insert(id, Arc::downgrade(&inode));
        inode
    }

    /// Get inode by id. Load if not in memory.
    /// ** Must ensure it's a valid Inode **
    fn get_inode(&self, id: INodeId) -> Arc<INodeImpl> {
        assert!(!self.free_map.read()[id]);

        // In the BTreeSet and not weak.
        if let Some(inode) = self.inodes.read().get(&id) {
            if let Some(inode) = inode.upgrade() {
                return inode;
            }
        }
        // Load if not in set, or is weak ref.
        let disk_inode = Dirty::new(self.device.load_struct::<DiskINode>(id).unwrap());
        self._new_inode(id, disk_inode)
    }
    fn flush_weak_inodes(&self) {
        let mut inodes = self.inodes.write();
        let remove_ids: Vec<_> = inodes
            .iter()
            .filter(|(_, inode)| inode.upgrade().is_none())
            .map(|(&id, _)| id)
            .collect();
        for id in remove_ids.iter() {
            inodes.remove(id);
        }
    }
}

/// Inode for SFS
pub struct INodeImpl {
    /// Inode number
    id: INodeId,
    /// On-disk Inode
    disk_inode: RwLock<Dirty<DiskINode>>,
    /// Reference to SFS, used by almost all operations
    fs: Arc<SimpleFileSystem>,
    /// Char/block device id (major, minor)
    /// e.g. crw-rw-rw- 1 root wheel 3, 2 May 13 16:40 /dev/null
    device_inode_id: usize,
}

impl INodeImpl {
    /// Map file block id to disk block id
    fn get_disk_block_id(&self, file_block_id: BlockId) -> KResult<BlockId> {
        let disk_inode = self.disk_inode.read();
        match file_block_id {
            id if id >= disk_inode.blocks as BlockId => Err(Errno::EINVAL),
            id if id < MAX_NBLOCK_DIRECT => Ok(disk_inode.direct[id] as BlockId),
            id if id < MAX_NBLOCK_INDIRECT => {
                let mut disk_block_id: u32 = 0;
                self.fs.device.read_block(
                    disk_inode.indirect as usize,
                    ENTRY_SIZE * (id - NDIRECT),
                    disk_block_id.as_buf_mut(),
                )?;
                Ok(disk_block_id as BlockId)
            }
            id if id < MAX_NBLOCK_DOUBLE_INDIRECT => {
                // double indirect
                let indirect_id = id - MAX_NBLOCK_INDIRECT;
                let mut indirect_block_id: u32 = 0;
                self.fs.device.read_block(
                    disk_inode.db_indirect as usize,
                    ENTRY_SIZE * (indirect_id / BLK_NENTRY),
                    indirect_block_id.as_buf_mut(),
                )?;
                assert!(indirect_block_id > 0);
                let mut disk_block_id: u32 = 0;
                self.fs.device.read_block(
                    indirect_block_id as usize,
                    ENTRY_SIZE * (indirect_id % BLK_NENTRY),
                    disk_block_id.as_buf_mut(),
                )?;
                assert!(disk_block_id > 0);
                Ok(disk_block_id as BlockId)
            }
            _ => unimplemented!("triple indirect blocks is not supported"),
        }
    }
    fn set_disk_block_id(&self, file_block_id: BlockId, disk_block_id: BlockId) -> KResult<()> {
        match file_block_id {
            id if id >= self.disk_inode.read().blocks as BlockId => Err(Errno::EINVAL),
            id if id < MAX_NBLOCK_DIRECT => {
                self.disk_inode.write().direct[id] = disk_block_id as u32;
                Ok(())
            }
            id if id < MAX_NBLOCK_INDIRECT => {
                let disk_block_id = disk_block_id as u32;
                self.fs.device.write_block(
                    self.disk_inode.read().indirect as usize,
                    ENTRY_SIZE * (id - NDIRECT),
                    disk_block_id.as_buf(),
                )?;
                Ok(())
            }
            id if id < MAX_NBLOCK_DOUBLE_INDIRECT => {
                // double indirect
                let indirect_id = id - MAX_NBLOCK_INDIRECT;
                let mut indirect_block_id: u32 = 0;
                self.fs.device.read_block(
                    self.disk_inode.read().db_indirect as usize,
                    ENTRY_SIZE * (indirect_id / BLK_NENTRY),
                    indirect_block_id.as_buf_mut(),
                )?;
                assert!(indirect_block_id > 0);
                let disk_block_id = disk_block_id as u32;
                self.fs.device.write_block(
                    indirect_block_id as usize,
                    ENTRY_SIZE * (indirect_id % BLK_NENTRY),
                    disk_block_id.as_buf(),
                )?;
                Ok(())
            }
            _ => unimplemented!("triple indirect blocks is not supported"),
        }
    }
    /// Only for Dir
    fn get_file_inode_and_entry_id(&self, name: &str) -> Option<(INodeId, usize)> {
        (0..self.disk_inode.read().size as usize / DIRENT_SIZE)
            .map(|i| (self.read_direntry(i).unwrap(), i))
            .find(|(entry, _)| entry.name.as_ref() == name)
            .map(|(entry, id)| (entry.id as INodeId, id))
    }
    fn get_file_inode_id(&self, name: &str) -> Option<INodeId> {
        self.get_file_inode_and_entry_id(name)
            .map(|(inode_id, _)| inode_id)
    }
    /// Init dir content. Insert 2 init entries.
    /// This do not init nlinks, please modify the nlinks in the invoker.
    fn init_direntry(&self, parent: INodeId) -> KResult<()> {
        // Insert entries: '.' '..'
        self._resize(DIRENT_SIZE * 2)?;
        self.write_direntry(
            0,
            &DiskEntry {
                id: self.id as u32,
                name: Str256::from("."),
            },
        )?;
        self.write_direntry(
            1,
            &DiskEntry {
                id: parent as u32,
                name: Str256::from(".."),
            },
        )?;
        Ok(())
    }
    fn read_direntry(&self, id: usize) -> KResult<DiskEntry> {
        let mut direntry = DiskEntry {
            id: 0,
            name: Str256([0; 256]),
        };
        self._read_at(DIRENT_SIZE * id, direntry.as_buf_mut())?;
        Ok(direntry)
    }
    fn write_direntry(&self, id: usize, direntry: &DiskEntry) -> KResult<()> {
        self._write_at(DIRENT_SIZE * id, direntry.as_buf())?;
        Ok(())
    }
    fn append_direntry(&self, direntry: &DiskEntry) -> KResult<()> {
        let size = self.disk_inode.read().size as usize;
        let dirent_count = size / DIRENT_SIZE;
        self._resize(size + DIRENT_SIZE)?;
        self.write_direntry(dirent_count, direntry)?;
        Ok(())
    }
    /// remove a direntry in middle of file and insert the last one here, useful for direntry remove
    /// should be only used in unlink
    fn remove_direntry(&self, id: usize) -> KResult<()> {
        let size = self.disk_inode.read().size as usize;
        let dirent_count = size / DIRENT_SIZE;
        debug_assert!(id < dirent_count);
        let last_dirent = self.read_direntry(dirent_count - 1)?;
        self.write_direntry(id, &last_dirent)?;
        self._resize(size - DIRENT_SIZE)?;
        Ok(())
    }
    /// Resize content size, no matter what type it is.
    fn _resize(&self, len: usize) -> KResult<()> {
        if len > MAX_FILE_SIZE {
            return Err(Errno::EINVAL);
        }
        let blocks = len.div_ceil(BLKSIZE) as u32;
        if blocks > MAX_NBLOCK_DOUBLE_INDIRECT as u32 {
            return Err(Errno::EINVAL);
        }
        use core::cmp::Ordering;
        let old_blocks = self.disk_inode.read().blocks;
        match blocks.cmp(&old_blocks) {
            Ordering::Equal => {
                self.disk_inode.write().size = len as u32;
            }
            Ordering::Greater => {
                let mut disk_inode = self.disk_inode.write();
                disk_inode.blocks = blocks;
                // allocate indirect block if needed
                if old_blocks < MAX_NBLOCK_DIRECT as u32 && blocks >= MAX_NBLOCK_DIRECT as u32 {
                    disk_inode.indirect = self.fs.alloc_block().expect("no space") as u32;
                }
                // allocate double indirect block if needed
                if blocks >= MAX_NBLOCK_INDIRECT as u32 {
                    if disk_inode.db_indirect == 0 {
                        disk_inode.db_indirect = self.fs.alloc_block().expect("no space") as u32;
                    }
                    let indirect_begin = {
                        if (old_blocks as usize) < MAX_NBLOCK_INDIRECT {
                            0
                        } else {
                            (old_blocks as usize - MAX_NBLOCK_INDIRECT) / BLK_NENTRY + 1
                        }
                    };
                    let indirect_end = (blocks as usize - MAX_NBLOCK_INDIRECT) / BLK_NENTRY + 1;
                    for i in indirect_begin..indirect_end {
                        let indirect = self.fs.alloc_block().expect("no space") as u32;
                        self.fs.device.write_block(
                            disk_inode.db_indirect as usize,
                            ENTRY_SIZE * i,
                            indirect.as_buf(),
                        )?;
                    }
                }
                drop(disk_inode);
                // allocate extra blocks
                for i in old_blocks..blocks {
                    let disk_block_id = self.fs.alloc_block().expect("no space");
                    self.set_disk_block_id(i as usize, disk_block_id)?;
                }
                // clean up
                let mut disk_inode = self.disk_inode.write();
                let old_size = disk_inode.size as usize;
                disk_inode.size = len as u32;
                drop(disk_inode);
                self._clean_at(old_size, len)?;
            }
            Ordering::Less => {
                // free extra blocks
                for i in blocks..old_blocks {
                    let disk_block_id = self.get_disk_block_id(i as usize)?;
                    self.fs.free_block(disk_block_id);
                }
                let mut disk_inode = self.disk_inode.write();
                // free indirect block if needed
                if blocks < MAX_NBLOCK_DIRECT as u32
                    && disk_inode.blocks >= MAX_NBLOCK_DIRECT as u32
                {
                    self.fs.free_block(disk_inode.indirect as usize);
                    disk_inode.indirect = 0;
                }
                // free double indirect block if needed
                if disk_inode.blocks >= MAX_NBLOCK_INDIRECT as u32 {
                    let indirect_begin = {
                        if (blocks as usize) < MAX_NBLOCK_INDIRECT {
                            0
                        } else {
                            (blocks as usize - MAX_NBLOCK_INDIRECT) / BLK_NENTRY + 1
                        }
                    };
                    let indirect_end =
                        (disk_inode.blocks as usize - MAX_NBLOCK_INDIRECT) / BLK_NENTRY + 1;
                    for i in indirect_begin..indirect_end {
                        let mut indirect: u32 = 0;
                        self.fs.device.read_block(
                            disk_inode.db_indirect as usize,
                            ENTRY_SIZE * i,
                            indirect.as_buf_mut(),
                        )?;
                        assert!(indirect > 0);
                        self.fs.free_block(indirect as usize);
                    }
                    if blocks < MAX_NBLOCK_INDIRECT as u32 {
                        assert!(disk_inode.db_indirect > 0);
                        self.fs.free_block(disk_inode.db_indirect as usize);
                        disk_inode.db_indirect = 0;
                    }
                }
                disk_inode.blocks = blocks;
                disk_inode.size = len as u32;
            }
        }
        Ok(())
    }
    fn io_at(
        &self,
        begin: usize,
        end: usize,
        mut transfer: impl FnMut(BlockId, usize, core::ops::Range<usize>) -> KResult<()>,
    ) -> KResult<usize> {
        let end = end.min(self.disk_inode.read().size as usize);
        let mut done = 0;
        while begin + done < end {
            let pos = begin + done;
            let block = self.get_disk_block_id(pos / BLKSIZE)?;
            let offset = pos % BLKSIZE;
            let n = (BLKSIZE - offset).min(end - pos);
            transfer(block, offset, done..done + n)?;
            done += n;
        }
        Ok(done)
    }

    fn _read_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        self.io_at(offset, offset.saturating_add(buf.len()), |id, at, range| {
            self.fs.device.read_block(id, at, &mut buf[range])
        })
    }

    fn _write_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        self.io_at(offset, offset.saturating_add(buf.len()), |id, at, range| {
            self.fs.device.write_block(id, at, &buf[range])
        })
    }

    fn _clean_at(&self, begin: usize, end: usize) -> KResult<usize> {
        static ZEROS: [u8; BLKSIZE] = [0; BLKSIZE];
        self.io_at(begin, end, |id, at, range| {
            self.fs.device.write_block(id, at, &ZEROS[..range.len()])
        })
    }

    fn nlinks_inc(&self) {
        self.disk_inode.write().nlinks += 1;
    }
    fn nlinks_dec(&self) {
        let mut disk_inode = self.disk_inode.write();
        assert!(disk_inode.nlinks > 0);
        disk_inode.nlinks -= 1;
    }
}

impl vfs::Inode for INodeImpl {
    fn read(&self, offset: usize, buf: &mut [u8], _direct: bool) -> KResult<usize> {
        let kind = self.disk_inode.read().type_;
        match kind {
            FileType::FILE | FileType::SYMLINK => self._read_at(offset, buf),
            FileType::CHAR => Err(Errno::EIO),
            _ => Err(Errno::EISDIR),
        }
    }
    fn write(&self, offset: usize, buf: &[u8], _direct: bool) -> KResult<usize> {
        let DiskINode { type_, size, .. } = **self.disk_inode.read();
        match type_ {
            FileType::FILE | FileType::SYMLINK => {
                let end_offset = offset.checked_add(buf.len()).ok_or(Errno::EFBIG)?;
                if (size as usize) < end_offset {
                    self._resize(end_offset)?;
                }
                self._write_at(offset, buf)
            }
            FileType::CHAR => Err(Errno::EIO),
            _ => Err(Errno::EISDIR),
        }
    }
    fn identity(&self) -> Option<usize> {
        Some(self as *const Self as usize)
    }

    fn read_link(&self) -> KResult<vfs::Link<'_>> {
        let disk = self.disk_inode.read();
        if disk.type_ != FileType::SYMLINK {
            return Err(Errno::EINVAL);
        }
        let size = disk.size as usize;
        drop(disk);
        if size > 4096 {
            return Err(Errno::ENAMETOOLONG);
        }
        let mut bytes = vec![0; size];
        let len = self._read_at(0, &mut bytes)?;
        bytes.truncate(len);
        Ok(vfs::Link::Path(
            String::from_utf8(bytes).map_err(|_| Errno::EINVAL)?.into(),
        ))
    }

    /// the size returned here is logical size(entry num for directory), not the disk space used.
    fn metadata(&self) -> KResult<vfs::Metadata> {
        let disk_inode = self.disk_inode.read();
        let tagged = disk_inode.attr_magic == DiskINode::ATTR_MAGIC;
        Ok(vfs::Metadata {
            dev: 0,
            inode: self.id,
            size: match disk_inode.type_ {
                FileType::FILE | FileType::SYMLINK => disk_inode.size as usize,
                FileType::DIR => disk_inode.size as usize,
                FileType::CHAR => 0,
                FileType::BLOCK | FileType::FIFO => 0,
                _ => return Err(Errno::EIO),
            },
            mode: if tagged { disk_inode.mode } else { 0o755 },
            type_: disk_inode.type_.try_into()?,
            blocks: disk_inode.blocks as usize,
            atime: disk_inode.atime.into(),
            mtime: disk_inode.mtime.into(),
            ctime: disk_inode.ctime.into(),
            nlinks: disk_inode.nlinks as usize,
            uid: if tagged { disk_inode.uid } else { 0 },
            gid: if tagged { disk_inode.gid } else { 0 },
            blk_size: BLKSIZE,
            rdev: self.device_inode_id,
        })
    }
    fn update(&self, change: vfs::Change<'_>) -> KResult<()> {
        let mut disk = self.disk_inode.write();
        if let vfs::Change::Accessed(time) = change {
            if time.sec != vfs::Timestamp::from(disk.atime).sec {
                disk.atime = time.whole_seconds().into();
            }
            return Ok(());
        }
        let tagged = disk.attr_magic == DiskINode::ATTR_MAGIC;
        let current = vfs::Permissions {
            uid: if tagged { disk.uid } else { 0 },
            gid: if tagged { disk.gid } else { 0 },
            mode: if tagged { disk.mode } else { 0o755 },
            kind: disk.type_.try_into()?,
        };
        let patch = change.resolve(current)?;
        if !tagged || patch.mode.is_some() || patch.uid.is_some() || patch.gid.is_some() {
            disk.attr_magic = DiskINode::ATTR_MAGIC;
            disk.mode = patch.mode.unwrap_or(current.mode);
            disk.uid = patch.uid.unwrap_or(current.uid);
            disk.gid = patch.gid.unwrap_or(current.gid);
        }
        if let Some(time) = patch.atime {
            if time != disk.atime.into() {
                disk.atime = time.into();
            }
        }
        if let Some(time) = patch.mtime {
            disk.mtime = time.into();
        }
        if patch.ctime.is_some() {
            disk.ctime = patch.change_time(disk.ctime.into()).into();
        }
        Ok(())
    }
    fn sync(&self) -> KResult<()> {
        let mut disk_inode = self.disk_inode.write();
        if disk_inode.dirty() {
            self.fs
                .device
                .write_block(self.id, 0, disk_inode.as_buf())?;
            disk_inode.sync();
        }
        Ok(())
    }
    fn resize(&self, len: usize) -> KResult<()> {
        if self.disk_inode.read().type_ != FileType::FILE
            && self.disk_inode.read().type_ != FileType::SYMLINK
        {
            return Err(Errno::EISDIR);
        }
        self._resize(len)
    }
    fn create(&self, name: &str, attrs: Create<'_>) -> KResult<Arc<dyn Inode>> {
        let info = self.metadata()?;
        if info.type_ != vfs::FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        attrs.validate()?;
        if name.len() > MAX_FNAME_LEN {
            return Err(Errno::ENAMETOOLONG);
        }
        if info.nlinks == 0 {
            return Err(Errno::ENOENT);
        }

        // Ensure the name is not exist
        if self.get_file_inode_id(name).is_some() {
            return Err(Errno::EEXIST);
        }

        let kind = match attrs.kind {
            vfs::FileType::File => FileType::FILE,
            vfs::FileType::NamedPipe => FileType::FIFO,
            vfs::FileType::SymLink => FileType::SYMLINK,
            vfs::FileType::Dir => FileType::DIR,
            _ => return Err(Errno::EINVAL),
        };
        let id = self.fs.alloc_block().ok_or(Errno::ENOSPC)?;
        let mut disk = DiskINode::new(kind);
        disk.mode = attrs.mode & 0o7777;
        disk.uid = attrs.uid;
        disk.gid = attrs.gid;
        let initial = attrs.time.map(vfs::Timestamp::whole_seconds);
        if let Some(time) = initial {
            disk.atime = time.into();
            disk.mtime = time.into();
            disk.ctime = time.into();
        }
        let inode = self.fs._new_inode(id, Dirty::new_dirty(disk));
        if kind == FileType::DIR {
            inode.init_direntry(self.id)?;
        }
        if let Some(target) = attrs.target {
            inode.write(0, target.as_bytes(), false)?;
        }
        // Write new entry
        self.append_direntry(&DiskEntry {
            id: inode.id as u32,
            name: Str256::from(name),
        })?;
        if let Some(time) = initial {
            let mut parent = self.disk_inode.write();
            parent.atime = time.into();
            parent.mtime = time.into();
            parent.ctime = time.max(parent.ctime.into()).into();
        }
        inode.nlinks_inc();
        if kind == FileType::DIR {
            inode.nlinks_inc(); //for .
            self.nlinks_inc(); //for ..
        }

        Ok(inode)
    }

    fn link(&self, name: &str, other: &Arc<dyn Inode>) -> KResult<()> {
        let info = self.metadata()?;
        if info.type_ != vfs::FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        if info.nlinks == 0 {
            return Err(Errno::ENOENT);
        }
        if self.get_file_inode_id(name).is_some() {
            return Err(Errno::EEXIST);
        }
        if name.len() > MAX_FNAME_LEN {
            return Err(Errno::ENAMETOOLONG);
        }
        let child = other.downcast_ref::<INodeImpl>().ok_or(Errno::EXDEV)?;
        if !Arc::ptr_eq(&self.fs, &child.fs) {
            return Err(Errno::EXDEV);
        }
        if child.metadata()?.type_ == vfs::FileType::Dir {
            return Err(Errno::EISDIR);
        }
        self.append_direntry(&DiskEntry {
            id: child.id as u32,
            name: Str256::from(name),
        })?;
        child.nlinks_inc();
        Ok(())
    }
    fn unlink(&self, name: &str) -> KResult<()> {
        let info = self.metadata()?;
        if info.type_ != vfs::FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        if info.nlinks == 0 {
            return Err(Errno::ENOENT);
        }
        if name == "." {
            return Err(Errno::EISDIR);
        }
        if name == ".." {
            return Err(Errno::EISDIR);
        }

        let (inode_id, entry_id) = self
            .get_file_inode_and_entry_id(name)
            .ok_or(Errno::ENOENT)?;
        let inode = self.fs.get_inode(inode_id);

        let type_ = inode.disk_inode.read().type_;
        if type_ == FileType::DIR {
            // only . and ..
            if inode.disk_inode.read().size as usize / DIRENT_SIZE > 2 {
                return Err(Errno::ENOTEMPTY);
            }
        }
        inode.nlinks_dec();
        if type_ == FileType::DIR {
            inode.nlinks_dec(); //for .
            self.nlinks_dec(); //for ..
        }
        self.remove_direntry(entry_id)?;

        Ok(())
    }
    fn rename(&self, old_name: &str, target: &Arc<dyn Inode>, new_name: &str) -> KResult<()> {
        let info = self.metadata()?;
        if info.type_ != vfs::FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        if info.nlinks == 0 {
            return Err(Errno::ENOENT);
        }
        if new_name.len() > MAX_FNAME_LEN {
            return Err(Errno::ENAMETOOLONG);
        }
        if old_name == "." {
            return Err(Errno::EISDIR);
        }
        if old_name == ".." {
            return Err(Errno::EISDIR);
        }

        let dest = target.downcast_ref::<INodeImpl>().ok_or(Errno::EXDEV)?;
        let dest_info = dest.metadata()?;
        if !Arc::ptr_eq(&self.fs, &dest.fs) {
            return Err(Errno::EXDEV);
        }
        if dest_info.type_ != vfs::FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        if dest_info.nlinks == 0 {
            return Err(Errno::ENOENT);
        }
        if let Some((_, id)) = dest.get_file_inode_and_entry_id(new_name) {
            dest.remove_direntry(id)?;
        }

        let (inode_id, entry_id) = self
            .get_file_inode_and_entry_id(old_name)
            .ok_or(Errno::ENOENT)?;
        if info.inode == dest_info.inode {
            // rename: in place modify name
            self.write_direntry(
                entry_id,
                &DiskEntry {
                    id: inode_id as u32,
                    name: Str256::from(new_name),
                },
            )?;
        } else {
            // move
            dest.append_direntry(&DiskEntry {
                id: inode_id as u32,
                name: Str256::from(new_name),
            })?;
            self.remove_direntry(entry_id)?;

            let inode = self.fs.get_inode(inode_id);
            if inode.metadata()?.type_ == vfs::FileType::Dir {
                self.nlinks_dec();
                dest.nlinks_inc();
            }
        }
        Ok(())
    }
    fn find(&self, name: &str) -> KResult<Arc<dyn vfs::Inode>> {
        let info = self.metadata()?;
        if info.type_ != vfs::FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        let inode_id = self.get_file_inode_id(name).ok_or(Errno::ENOENT)?;
        Ok(self.fs.get_inode(inode_id))
    }
    fn list(&self) -> KResult<Vec<DirEntry>> {
        let info = self.metadata()?;
        if info.type_ != vfs::FileType::Dir {
            return Err(Errno::ENOTDIR);
        }
        (0..info.size / DIRENT_SIZE)
            .map(|i| {
                let entry = self.read_direntry(i)?;
                let inode = entry.id as usize;
                let kind = self.fs.get_inode(inode).metadata()?.type_;
                Ok(DirEntry {
                    inode,
                    kind,
                    name: String::from(entry.name.as_ref()),
                })
            })
            .collect()
    }

    fn fs(&self) -> Option<Arc<dyn vfs::FileSystem>> {
        Some(self.fs.clone())
    }
}

impl Debug for INodeImpl {
    fn fmt(&self, f: &mut Formatter) -> Result<(), Error> {
        write!(
            f,
            "Inode {{ id: {}, disk: {:?} }}",
            self.id, self.disk_inode
        )
    }
}

impl Drop for INodeImpl {
    /// Auto sync when drop
    fn drop(&mut self) {
        self.sync()
            .expect("Failed to sync when dropping the SimpleFileSystem Inode");
        if self.disk_inode.read().nlinks == 0 {
            self._resize(0).unwrap();
            self.disk_inode.write().sync();
            self.fs.free_block(self.id);
        }
    }
}

trait BitsetAlloc {
    fn alloc(&mut self) -> Option<usize>;
}

impl BitsetAlloc for BitVec<u8, Lsb0> {
    fn alloc(&mut self) -> Option<usize> {
        let id = self.first_one();
        if let Some(id) = id {
            self.set(id, false);
        }
        id
    }
}

impl TryFrom<FileType> for vfs::FileType {
    type Error = Errno;
    fn try_from(t: FileType) -> KResult<Self> {
        Ok(match t {
            FileType::FILE => vfs::FileType::File,
            FileType::FIFO => vfs::FileType::NamedPipe,
            FileType::SYMLINK => vfs::FileType::SymLink,
            FileType::DIR => vfs::FileType::Dir,
            FileType::CHAR => vfs::FileType::CharDevice,
            FileType::BLOCK => vfs::FileType::BlockDevice,
            _ => return Err(Errno::EIO),
        })
    }
}
