//! Implements the Apple File System (APFS).
//!
//! An Apple File System partition has a single container, which provides space management and crash protection. A container
//! can contain multiple volumes (also known as file systems), each of which contains a directory structure for files and
//! folders. Although thereʼs only one container, there are several copies of the container superblock (an instance of
//! nx_superblock_t) stored on disk. These copies hold the state of the container at past points in time.
//!
//! Many types are prefixed with nx_ or j_, which indicates that theyʼre part of the container layer or the file-system
//! layer, respectively.
//!
//! Most implementations are directly taken from Apple's Developer Manual for APFS.

use crate::vfs::{
    Change, Create, DirEntry, FileSystem, FileType, FsInfo, Inode, Link, Metadata, Permissions,
};
use alloc::{
    string::ToString,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::{
    ffi::CStr,
    fmt::Debug,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use spin::RwLock;

use crate::{
    arch::QWORD_LEN,
    error::{Errno, KResult},
    fs::apfs::meta::{ApfsVolumn, BTreeInfo, SpacemanPhysical, BLOCK_SIZE},
    function, kdebug, kerror, kinfo,
    time::realtime,
    utils::calc_fletcher64,
};

use self::meta::{
    get_timespec, get_timestamp, ApfsSuperblock, BTreeNodeFlags, BTreeNodePhysical,
    CheckpointMapPhysical, DrecFlags, FsMap, JDrecHashedKey, JDrecVal, JFileExtentKey, JInodeKey,
    JInodeVal, JKey, NxSuperBlock, ObjectMap, ObjectMapKey, ObjectMapPhysical, ObjectPhysical,
    ObjectTypes, Oid, Omap, APFS_TYPE_FILE_EXTENT, OBJ_TYPE_SHIFT, ROOT_DIR_RECORD_ID,
};

mod checkpoint;
#[cfg(feature = "apfs_write")]
pub(crate) use checkpoint::MAX_CONTAINER;
mod data;
mod directory;
mod journal;
#[cfg(feature = "apfs_write")]
pub(crate) use journal::journal_start;
pub mod meta;
mod names;
mod pack;
mod unicode9;

#[cfg(test)]
mod btree_tests;

use data::{DataError, Extent, FileData};

fn data_error(error: DataError) -> Errno {
    match error {
        DataError::Device => Errno::EIO,
        DataError::Invalid => Errno::EINVAL,
        DataError::NoSpace => Errno::ENOSPC,
    }
}

/// Size reserved by xtask beyond the base image.
pub const JOURNAL_SIZE: usize = 1 << 30;

pub trait Device: Send + Sync {
    #[cfg(target_os = "none")]
    fn cached_page(&self, _offset: usize) -> Option<Arc<crate::drivers::block::CachedPage>> {
        None
    }

    fn supports_checkpoints(&self) -> bool {
        false
    }

    /// Maximum aligned transfer for the checkpoint buffers.
    fn checkpoint_transfer_size(&self) -> usize {
        64 * 1024
    }

    /// Staging reads target kernel-owned buffers and may bypass the page cache.
    fn read_checkpoint_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        self.read_buf_at(offset, buf)
    }

    /// Opt in to 4 KiB aligned native APFS writes. Journal writes use the
    /// separate, tail-only write_buf_at interface.
    fn write_checkpoint_at(&self, _offset: usize, _buf: &[u8]) -> KResult<usize> {
        Err(Errno::EROFS)
    }

    fn capacity(&self) -> Option<usize> {
        None
    }

    /// Reads a buffer at a given offset of the disk and returns the size successfully read.
    fn read_buf_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize>;

    /// Devices with read caching override this to bypass cache population.
    fn read_direct_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        self.read_buf_at(offset, buf)
    }

    /// Writes a buffer at a given offset of the disk and returns the size successfully written.
    fn write_buf_at(&self, offset: usize, buf: &[u8]) -> KResult<usize>;

    /// Gather kernel-owned journal fragments in order. A DMA backend may call
    /// fill once per transfer under its lock, for exactly len bytes in total.
    fn write_gather_at(
        &self,
        offset: usize,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]),
    ) -> KResult<usize> {
        let mut buf = Vec::new();
        let limit = len.min(journal::MAX_RECORD);
        buf.try_reserve_exact(limit).map_err(|_| Errno::ENOSPC)?;
        buf.resize(limit, 0);
        let mut done = 0;
        while done < len {
            let n = (len - done).min(limit);
            fill(&mut buf[..n]);
            let written = self.write_buf_at(offset + done, &buf[..n])?;
            done += written;
            if written != n {
                break;
            }
        }
        Ok(done)
    }

    /// Synchronizes the memory and the disk content.
    fn sync(&self) -> KResult<()>;
}

/// Allows us to access the disk in a block-like way.
pub trait BlockLike: Device {
    /// Use this function unless you know what you are accessing.
    fn load_struct<T>(&self, id: Oid) -> KResult<T>
    where
        T: Clone + Sized + 'static,
    {
        unsafe {
            let mut buf = vec![0u8; BLOCK_SIZE];
            // Read the block.
            self.read_block(id, 0, &mut buf)?;
            let object = &*(buf.as_ptr() as *const T);

            // Do the checksum.
            let header = &*(buf.as_ptr() as *const ObjectPhysical);
            let checksum = calc_fletcher64(&buf[QWORD_LEN..])?;
            match checksum.to_le_bytes() == header.o_cksum {
                true => Ok(object.clone()),
                false => {
                    kerror!(
                        "checksum mismatch. Expecting: {:x?}, got: {:x}",
                        header.o_cksum,
                        checksum
                    );
                    Err(Errno::EINVAL)
                }
            }
        }
    }

    fn read_block(&self, id: Oid, offset: usize, buf: &mut [u8]) -> KResult<()> {
        if offset > BLOCK_SIZE || buf.len() > BLOCK_SIZE - offset {
            kerror!("offset + buf.len() exceeds the block size (4KB).");
            return Err(Errno::EINVAL);
        }

        let addr = (id as usize)
            .checked_mul(BLOCK_SIZE)
            .and_then(|base| base.checked_add(offset))
            .ok_or(Errno::EINVAL)?;
        match self.read_buf_at(addr, buf) {
            Ok(len) => {
                if len == buf.len() {
                    Ok(())
                } else {
                    Err(Errno::EINVAL)
                }
            }
            Err(errno) => {
                kerror!("failed to read buffer. Errno: {:?}", errno);
                Err(errno)
            }
        }
    }

    fn write_block(&self, id: Oid, offset: usize, buf: &[u8]) -> KResult<()> {
        if offset > BLOCK_SIZE || buf.len() > BLOCK_SIZE - offset {
            kerror!("offset + buf.len() exceeds the block size (4KB).");
            return Err(Errno::EINVAL);
        }

        let addr = (id as usize)
            .checked_mul(BLOCK_SIZE)
            .and_then(|base| base.checked_add(offset))
            .ok_or(Errno::EINVAL)?;
        match self.write_buf_at(addr, buf) {
            Ok(len) => {
                if len == buf.len() {
                    Ok(())
                } else {
                    Err(Errno::EINVAL)
                }
            }
            Err(errno) => {
                kerror!("failed to write buffer. Errno: {:?}", errno);
                Err(errno)
            }
        }
    }
}

impl BlockLike for dyn Device {}

/// Represents the instance of the APFS.
///
/// The inode is a unique identifier that identifies a file system object — a file or a folder.
///
/// # Current goals (~3 months)
///
/// * Implement basic reading / BTree manipulations
/// * Add more unit test suites.
/// * Add support for concurrency.
///
/// All members should be guarded with a wrapper like [`Arc`] or [`RwLock`] to prevent self mutablility issues.
pub struct AppleFileSystem {
    /// A pointer to self.
    self_ptr: Weak<AppleFileSystem>,
    /// The container's superblock.
    superblock: RwLock<NxSuperBlock>,
    /// The block driver (e.g., AHCI controller).
    device: Arc<dyn Device>,
    /// Read-only volumn list. Should be a list of root node?
    volumn_lists: RwLock<Vec<Arc<ApfsVolumn>>>,
    /// The root node of the object map.
    nx_omap_root: RwLock<Option<(BTreeNodePhysical, BTreeInfo)>>,
    /// The object map (in-memory).
    nx_omap: RwLock<Option<ObjectMap>>,
    journal: RwLock<Option<journal::Journal>>,
    native: AtomicBool,
    transaction: RwLock<()>,
    defer_checkpoint: AtomicBool,
    checkpoint_writer: RwLock<()>,
    changed_inodes: RwLock<alloc::collections::BTreeSet<u64>>,
    published: RwLock<Option<checkpoint::Published>>,
    checkpoint_queued: AtomicBool,
    checkpoint_delay: AtomicUsize,
    /// On unlabelled media modifications remain volatile.
    modified: AtomicBool,
    /// The spaceman instance. TODO: make it a high-level struct.
    spaceman: RwLock<SpacemanPhysical>,
}

/// The space manager allocates and frees blocks where objects and file data can be stored. Thereʼs exactly one
/// instance of this structure in a container.
///
/// This is very useful when we want to write something onto the disk.
pub struct SpaceManager {
    // Its members are yet to be determined.
}

impl SpaceManager {
    /// Parses a space manager instance from the disk content.
    pub fn from_raw() -> KResult<Self> {
        Err(Errno::EOPNOTSUPP)
    }
}

impl AppleFileSystem {
    /// A committed NeoOS volume supersedes the boot archive.
    pub fn has_native_checkpoint(&self) -> bool {
        self.native.load(Ordering::Acquire)
    }

    /// Mounts the APFS container via a device driver (AHCI SATA) and returns a arc-ed instance. One may need to call
    /// `self.mount_volumns` to make other volumns present.
    pub fn mount_container(device: Arc<dyn Device>) -> KResult<Arc<Self>> {
        // Step 1: Read block zero of the partition. This block contains a copy of the container superblock
        // (an instance of `nx_superblock_t`). It might be a copy of the latest version or an old version,
        // depending on whether the drive was unmounted cleanly.
        let mut nx_superblock = device.load_struct::<NxSuperBlock>(0)?;

        // Verify the block.
        if !nx_superblock.verify() || nx_superblock.nx_block_size as usize != BLOCK_SIZE {
            kerror!("the superblock is corrupted.");
            return Err(Errno::EINVAL);
        }

        // Step 2: Use the block-zero copy of the container superblock to locate the checkpoint descriptor area
        // by reading the `nx_xp_desc_base` field.
        let nx_xp_desc_base = nx_superblock.nx_xp_desc_base;
        let mut highest_bit = nx_superblock.nx_xp_desc_blocks & (1 << 31);
        if highest_bit != 0 {
            kerror!("currently we do not support non-contiguous checkpoint descriptor area");
            return Err(Errno::EACCES);
        }
        let nx_xp_data_base = nx_superblock.nx_xp_data_base;
        highest_bit = nx_superblock.nx_xp_data_blocks & (1 << 31);
        if highest_bit != 0 {
            kerror!("currently we do not support non-contiguous checkpoint data area");
            return Err(Errno::EACCES);
        }

        // Step 3: Read the entries in the checkpoint descriptor area, which are instances of `checkpoint_map_phys_t`.
        // or `nx_superblock_t`.
        let mut best_superblock_xid = 0;
        for idx in 0..nx_superblock.nx_xp_desc_blocks {
            // Should check whether this object is a checkpoint mapping or another superblock.
            // This can be done by reading the header of the target block.
            let addr = nx_xp_desc_base + idx as u64;
            let object = match read_object(&device, addr) {
                Ok(object) => object,
                // Not a valid block (maybe continuguous to the previous one).
                Err(_) => continue,
            };

            // Check the type.
            let hdr = unsafe { &*(object.as_ptr() as *const ObjectPhysical) };
            let object_type = ObjectTypes::from_bits_truncate((hdr.o_type & 0xff) as _);
            match object_type {
                // Find the container superblock that has the largest transaction identifier and isnʼt malformed.
                ObjectTypes::OBJECT_TYPE_NX_SUPERBLOCK => {
                    let cur_superblock = unsafe { &*(object.as_ptr() as *const NxSuperBlock) };
                    // A partially replaced descriptor pair must not attach a new
                    // transaction id to the preceding, older NX superblock.
                    if !cur_superblock.verify()
                        || cur_superblock.uuid != nx_superblock.uuid
                        || cur_superblock.nx_xp_desc_base != nx_xp_desc_base
                        || cur_superblock.nx_xp_desc_blocks != nx_superblock.nx_xp_desc_blocks
                        || cur_superblock.nx_block_size != nx_superblock.nx_block_size
                        || cur_superblock.nx_block_count != nx_superblock.nx_block_count
                        || cur_superblock.nx_xp_data_base != nx_xp_data_base
                        || cur_superblock.nx_xp_data_blocks != nx_superblock.nx_xp_data_blocks
                    {
                        continue;
                    }
                    let map_addr = nx_xp_desc_base
                        + ((idx + cur_superblock.nx_xp_desc_blocks - 1)
                            % cur_superblock.nx_xp_desc_blocks) as u64;
                    let Ok(map_buf) = read_object(&device, map_addr) else {
                        continue;
                    };
                    let map_object =
                        unsafe { &*(map_buf.as_ptr() as *const CheckpointMapPhysical) };
                    if map_object.cpm_o.o_xid != cur_superblock.nx_o.o_xid
                        || map_object.cpm_o.o_type & 0xffff != 12
                    {
                        continue;
                    }

                    // Find the latest superblock.
                    if map_object.cpm_o.o_xid > best_superblock_xid {
                        best_superblock_xid = map_object.cpm_o.o_xid;
                        nx_superblock = cur_superblock.clone();
                    }
                }

                _ => continue,
            }
        }

        // Step 4: Only inspect the selected checkpoint's data ring span.
        // The remaining slots can hold staged objects from a failed commit.
        if nx_superblock.nx_xp_data_index >= nx_superblock.nx_xp_data_blocks
            || nx_superblock.nx_xp_data_len > nx_superblock.nx_xp_data_blocks
        {
            return Err(Errno::EINVAL);
        }
        let mut best_spaceman_xid = 0;
        let mut spaceman = None;
        for idx in 0..nx_superblock.nx_xp_data_len {
            let addr = nx_xp_data_base
                + ((nx_superblock.nx_xp_data_index + idx) % nx_superblock.nx_xp_data_blocks) as u64;
            let object = match read_object(&device, addr) {
                Ok(object) => object,
                Err(_) => continue,
            };

            let hdr = unsafe { &*(object.as_ptr() as *const ObjectPhysical) };
            let ty = ObjectTypes::from_bits_truncate((hdr.o_type & 0xff) as _);
            match ty {
                ObjectTypes::OBJECT_TYPE_SPACEMAN => {
                    // Always get the latest one.
                    if best_spaceman_xid < hdr.o_xid
                        && hdr.o_xid <= nx_superblock.nx_o.o_xid
                        && hdr.o_oid == nx_superblock.nx_spaceman_oid
                    {
                        best_spaceman_xid = hdr.o_xid;
                        let object = unsafe { &*(object.as_ptr() as *const SpacemanPhysical) };
                        spaceman = Some(object.clone());
                    }
                }
                _ => (),
            }
        }

        let spaceman = spaceman.ok_or(Errno::EINVAL)?;
        kdebug!("get spaceman {:x?}", spaceman);
        kdebug!("mounted the superblock: {:x?}", nx_superblock);
        Ok(Arc::new_cyclic(|this| Self {
            self_ptr: this.clone(),
            superblock: RwLock::new(nx_superblock),
            device: device.clone(),
            volumn_lists: RwLock::new(Vec::new()),
            nx_omap_root: RwLock::new(None),
            nx_omap: RwLock::new(None),
            journal: RwLock::new(None),
            native: AtomicBool::new(false),
            transaction: RwLock::new(()),
            defer_checkpoint: AtomicBool::new(false),
            checkpoint_writer: RwLock::new(()),
            changed_inodes: RwLock::new(alloc::collections::BTreeSet::new()),
            published: RwLock::new(None),
            checkpoint_queued: AtomicBool::new(false),
            checkpoint_delay: AtomicUsize::new(0),
            modified: AtomicBool::new(false),
            spaceman: RwLock::new(spaceman),
        }))
    }

    /// Mounts all volumns
    pub fn mount_volumns_all(&self) -> KResult<()> {
        // Read from the nx_fs_oid.
        let nx_fs_oid = self.superblock.read().nx_fs_oid;

        // For each volume, look up the specified virtual object identifier in the container object map to locate the
        // volume superblock. Since oid must not be zero, we can skip zeros.
        let valid_fs_oids = nx_fs_oid
            .into_iter()
            .filter(|&oid| oid != 0)
            .collect::<Vec<_>>();

        for oid in valid_fs_oids {
            let key = ObjectMapKey {
                ok_oid: oid,
                ok_xid: self.superblock.read().nx_o.o_xid,
            };

            kdebug!("mounting {:x?}", key);
            self.mount_volumn(&key)?;
        }

        Ok(())
    }

    /// Mounts other volumn.
    pub fn mount_volumn(&self, omap_key: &ObjectMapKey) -> KResult<()> {
        let omap = self.nx_omap.read();
        let omap_root = self.nx_omap_root.read();

        if omap.is_none() || omap_root.is_none() {
            kerror!("cannot mount other volumns if we have not mounted the container!");
            return Err(Errno::ENODEV);
        }

        let entry =
            match meta::lookup_object(omap.as_ref().unwrap(), omap_key.ok_oid, omap_key.ok_xid) {
                Some(entry) => entry,
                None => {
                    kerror!("the requested volumn does not exist.");
                    return Err(Errno::ENOENT);
                }
            };
        if entry.ov_size as usize % BLOCK_SIZE != 0 {
            kerror!("not aligned to block size.");
            return Err(Errno::EINVAL);
        }

        let object = read_object(&self.device, entry.ov_paddr)?;
        // Parse it as apfs_superblock_t.
        let apfs_superblock = unsafe { &*(object.as_ptr() as *const ApfsSuperblock) }.clone();

        if !ObjectTypes::from_bits_truncate((apfs_superblock.apfs_o.o_type & 0xff) as _)
            .contains(ObjectTypes::OBJECT_TYPE_FS)
        {
            kerror!("this apfs header is corrupted.");
            return Err(Errno::EINVAL);
        }

        let volume = ApfsVolumn::from_raw(&self.device, apfs_superblock)?;
        if volume.superblock.apfs_o.o_xid > 1
            && volume.superblock.apfs_modified_by[0]
                .id
                .starts_with(b"NeoOS\0")
        {
            self.native.store(true, Ordering::Release);
        }
        kinfo!("mounted APFS volume {}", volume.name);
        self.volumn_lists.write().push(volume);

        Ok(())
    }

    /// Loads the object map of the nx_superblock into the filesystem.
    pub fn load_nx_object_map(&self) -> KResult<()> {
        let omap_phys_oid = self.superblock.read().nx_omap_oid;
        let omap = read_omap(&self.device, omap_phys_oid)?;

        self.nx_omap_root
            .write()
            .replace((omap.root_node.clone(), omap.btree_info.clone()));
        self.nx_omap.write().replace(omap.omap);

        Ok(())
    }

    /// Get the directory record from a directory record id. The APFS manages all the objects at the same level
    /// with a same id.
    pub fn get_drec(&self, drec_id: u64, dir_name: &str, volumn_name: &str) -> KResult<JDrecVal> {
        if dir_name.len() >= 255 || dir_name.contains('\0') {
            return Err(Errno::EINVAL);
        }
        let key = JDrecHashedKey::new(drec_id, dir_name);
        let volumes = self.volumn_lists.read();
        let volume = volumes
            .iter()
            .find(|v| v.name == volumn_name)
            .ok_or(Errno::ENODEV)?;
        let map = volume.fs_map.read();
        map.dir_record_map.get(&key).cloned().ok_or(Errno::ENOENT)
    }

    /// Reads an Inode from the disk and converts to `Arc<AppleFileSystemInode>`.
    ///
    /// If there does not exist such Inodes indicated by `inode_id`, an error `ENOENT` will be reported.
    pub fn get_inode(
        &self,
        drec: &JDrecVal,
        volumn_name: &str,
    ) -> KResult<Arc<AppleFileSystemInode>> {
        let volume = self
            .volumn_lists
            .read()
            .iter()
            .find(|v| v.name == volumn_name)
            .cloned()
            .ok_or(Errno::ENODEV)?;
        let mut map = volume.fs_map.write();
        AppleFileSystemInode::initialize(
            self.self_ptr.upgrade().ok_or(Errno::ENODEV)?,
            volume.clone(),
            &mut map,
            drec.file_id,
            DrecFlags::from_bits_truncate(drec.flags),
            drec.date_added,
        )
    }

    pub fn get_root_inode(&self, volumn_name: &str) -> Arc<dyn Inode> {
        // Before we locate the real root, we need to walk the JDirRecordMap to find 'root' inode because
        // APFS always creates two 'virtual' directories, namely, 'private-dir\0' and 'root\0'.
        let drec = self
            .get_drec(ROOT_DIR_RECORD_ID, "root", volumn_name)
            .expect("No root directory record. APFS is mounted incorrectly");

        self.get_inode(&drec, volumn_name)
            .expect("No root inode found") as _
    }
}

impl FsMap {
    /// Names are validated on insertion. Include synthetic dot entries
    /// in the same order as persistent directory entries.
    /// A directory handle can outlive rmdir or a rename that replaced it.
    /// Validate it under the same map lock as the namespace mutation.
    fn require_linked(&self, id: u64) -> KResult<()> {
        self.inode_map
            .contains_key(&JInodeKey::new(id))
            .then_some(())
            .ok_or(Errno::ENOENT)
    }

    fn drop_empty_dir(&mut self, id: u64) {
        for name in [".", ".."] {
            self.dir_record_map.remove(&JDrecHashedKey::new(id, name));
        }
        self.inode_map.remove(&JInodeKey::new(id));
    }

    /// Open descriptors hold their own Arc. Free the cache when the final
    /// name disappears, without recycling the id used in earlier records.
    fn drop_file_link(&mut self, id: u64, inode: &mut JInodeVal) {
        inode.nchildren_or_link -= 1;
        if inode.nchildren_or_link == 0 {
            self.symlinks.remove(&id);
            // Open descriptors can still read from the old checkpoint and
            // journal. The checkpoint writer protects their backing blocks
            // via weak references so final close releases them automatically.
            if let Some(data) = self.file_data.remove(&id) {
                data.write().unlink();
                self.unlinked.retain(|weak| weak.strong_count() > 0);
                self.unlinked.push(Arc::downgrade(&data));
            } else {
                // Rename-over and journal replay need not open the victim.
                self.linked_blocks.replace(self.disk_blocks(id), 0);
            }
            self.inode_map.remove(&JInodeKey::new(id));
        }
    }

    /// Clones can share a private_id but need separate pages after a write.
    fn data_for(&mut self, id: u64, inode: &JInodeVal) -> KResult<Arc<RwLock<FileData>>> {
        if let Some(data) = self.file_data.get(&id) {
            return Ok(data.clone());
        }
        let size = match inode.get_dstream() {
            Ok(stream) => stream.size as usize,
            Err(Errno::ENOENT) => 0,
            Err(err) => return Err(err),
        };
        let mut fork = self.load_data(inode.private_id, size)?;
        let on_disk = if id == inode.private_id {
            fork.native_blocks()
        } else {
            self.disk_blocks(id)
        };
        fork.attach(self.linked_blocks.clone(), on_disk);
        let data = Arc::new(RwLock::new(fork));
        self.file_data.insert(id, data.clone());
        Ok(data)
    }

    fn disk_blocks(&self, id: u64) -> usize {
        self.extents_for(id).map(|(_, v)| v.block_len()).sum()
    }

    fn extents_for(
        &self,
        id: u64,
    ) -> impl Iterator<Item = (&JFileExtentKey, &meta::JFileExtentVal)> {
        let key = |logical_addr| JFileExtentKey {
            hdr: JKey {
                obj_id_and_type: ((APFS_TYPE_FILE_EXTENT as u64) << OBJ_TYPE_SHIFT) | id,
            },
            logical_addr,
        };
        self.file_extent_map.range(key(0)..=key(u64::MAX))
    }

    fn load_data(&self, id: u64, size: usize) -> KResult<FileData> {
        let extents = self
            .extents_for(id)
            .map(|(key, value)| Extent {
                logical: key.logical_addr as usize,
                physical_block: value.phys_block_num,
                len: value.len(),
            })
            .collect();
        FileData::new(size, extents).map_err(|_| Errno::EINVAL)
    }
}

impl FileSystem for AppleFileSystem {
    fn sync(&self) -> KResult<()> {
        let result = self.sync_checkpoint();
        #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
        self.report_io_stats();
        result
    }

    fn root_inode(&self) -> Arc<dyn Inode> {
        let volume = {
            let volumes = self.volumn_lists.read();
            volumes
                .iter()
                .find(|v| v.name == "untitled")
                .or_else(|| volumes.first())
                .cloned()
                .expect("APFS has no mounted volume")
        };
        self.get_root_inode(&volume.name)
    }

    fn info(&self) -> FsInfo {
        let _transaction = self.transaction.read();
        let (blocks, omap) = {
            let nx = self.superblock.read();
            (nx.nx_block_count as usize, nx.nx_omap_oid)
        };
        let mut bfree = (self.spaceman.read().sm_dev[0].sm_free_count as usize).min(blocks);
        let volumes = self.volumn_lists.read();
        let files = volumes
            .iter()
            .map(|v| v.fs_map.read().inode_map.len())
            .sum::<usize>();
        let mut bavail = bfree;
        if self.device.supports_checkpoints() && volumes.len() == 1 {
            let volume = &volumes[0];
            // Keep the last checkpoint's metadata footprint but account for
            // newer file contents, including the boot archive and redo log.
            let map = volume.fs_map.read();
            // Count physical reservations, including packed journal
            // fragments. Several patches can share one backing block.
            let mut pins = Vec::new();
            for handle in map.unlinked.iter().filter_map(|d| d.upgrade()) {
                handle.read().pin_orphan(blocks as u64, &mut pins);
            }
            pins.sort_unstable_by_key(|pin| pin.start);
            let mut counted = 0;
            let unlinked = pins.into_iter().map(|pin| {
                let n = pin.end.saturating_sub(counted.max(pin.start));
                counted = counted.max(pin.end);
                n as usize
            });
            let live = unlinked.fold(map.linked_blocks.total(), usize::saturating_add);
            bfree = bfree
                .saturating_add(map.committed_data_blocks)
                .min(blocks)
                .saturating_sub(live);
            bavail = checkpoint::available_blocks(blocks, bfree, live, omap);
        }
        // APFS has no fixed inode table. Use one available block per new
        // inode as a conservative estimate and report the actual live count.
        FsInfo {
            magic: u32::from_le_bytes(*meta::APFS_MAGIC),
            bsize: BLOCK_SIZE,
            frsize: BLOCK_SIZE,
            blocks,
            bfree,
            bavail,
            files: files.saturating_add(bavail),
            ffree: bavail,
            namemax: 254,
        }
    }
}

pub struct AppleFileSystemInode {
    /// The Inode Id.
    id: u64,
    /// The volumn to which this inode belongs.
    volumn: Arc<ApfsVolumn>,
    /// Reference to the filesystem wrapper by an atomic reference counter.
    ///
    /// This is needed because Inode depends on the existence of the filesystem so we must prevent the
    /// filesystem from dropping accidentally..
    apfs: Arc<AppleFileSystem>,
    /// The raw Inode.
    inode_inner: Arc<RwLock<JInodeVal>>,
    /// The catalog owns the extended fields. A handle only needs the type.
    kind: DrecFlags,
    /// Shared with all opens of the same inode for the lifetime of this mount.
    data: Option<Arc<RwLock<FileData>>>,
    target: Option<Arc<[u8]>>,
}

fn needs_atime(inode: &JInodeVal, now: core::time::Duration) -> bool {
    const DAY: i64 = 86_400_000_000_000;
    let now = now.as_nanos().min(i64::MAX as u128) as i64;
    let last = inode.access_time as i64;
    last < inode.mod_time as i64 || now.saturating_sub(last) >= DAY
}

impl AppleFileSystemInode {
    pub(crate) fn creation_time(&self) -> crate::vfs::Timestamp {
        get_timespec(self.inode_inner.read().create_time)
    }

    /// A last-unlinked regular file can never acquire another name. Its
    /// timestamps are private to its remaining handles. For a linked
    /// inode return mtime and ctime from the same lock acquisition.
    pub(crate) fn touch_unlinked(
        &self,
        write: bool,
        clock: impl FnOnce() -> Option<core::time::Duration>,
    ) -> Option<(u64, u64)> {
        {
            let inode = self.inode_inner.read();
            if self.kind != DrecFlags::DT_REG || inode.nchildren_or_link != 0 {
                return Some((inode.mod_time, inode.change_time));
            }
        }
        let mut inode = self.inode_inner.write();
        let now = clock()?;
        if write {
            let time = now.as_secs().saturating_mul(1_000_000_000);
            inode.mod_time = time;
            inode.change_time = (inode.change_time as i64).max(time as i64) as u64;
        } else if needs_atime(&inode, now) {
            inode.access_time = now.as_nanos().min(i64::MAX as u128) as u64;
        }
        None
    }

    /// Whether a read at this time has to update the access time.
    pub fn access_due(&self, now: core::time::Duration) -> bool {
        needs_atime(&self.inode_inner.read(), now)
    }

    /// Implicit read timestamps are advisory. Never allocate a journal
    /// record, initiate a checkpoint or dirty a clean volume for a read.
    pub fn access_at(&self, now: core::time::Duration) {
        let _transaction = self.apfs.transaction.read();
        let inode = self.inode_inner.upgradeable_read();
        if needs_atime(&inode, now) {
            inode.upgrade().access_time = now.as_nanos().min(i64::MAX as u128) as u64;
            self.apfs.changed_inodes.write().insert(self.id);
        }
    }

    pub(crate) fn map_disk_range(
        inode: &Arc<dyn Inode>,
        offset: usize,
        physical: usize,
        len: usize,
    ) -> KResult<()> {
        let inode = inode.downcast_ref::<Self>().ok_or(Errno::EXDEV)?;
        inode
            .data
            .as_ref()
            .ok_or(Errno::EISDIR)?
            .write()
            .map_range(offset, physical, len)
            .map_err(data_error)
    }

    fn check_name(&self, name: &str) -> KResult<()> {
        if self.kind != DrecFlags::DT_DIR {
            return Err(Errno::ENOTDIR);
        }
        if !cfg!(feature = "apfs_write") {
            return Err(Errno::EOPNOTSUPP);
        }
        if matches!(name, "" | "." | "..") || name.len() >= 255 || name.contains(['/', '\0']) {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    /// Populate the file data or synthetic directory links on first use.
    /// The caller holds the catalog write lock throughout initialization.
    fn initialize(
        apfs: Arc<AppleFileSystem>,
        volumn: Arc<ApfsVolumn>,
        map: &mut FsMap,
        id: u64,
        kind: DrecFlags,
        date_added: u64,
    ) -> KResult<Arc<Self>> {
        let inode_inner = map
            .inode_map
            .get(&JInodeKey::new(id))
            .cloned()
            .ok_or(Errno::ENOENT)?;
        let data = match kind {
            DrecFlags::DT_REG => Some(map.data_for(id, &inode_inner.read())?),
            DrecFlags::DT_DIR => {
                let parent = inode_inner.read().parent_id;
                let parent = if parent == ROOT_DIR_RECORD_ID {
                    id
                } else {
                    parent
                };
                for (name, target) in [(".", id), ("..", parent)] {
                    map.dir_record_map
                        .ensure_dot(JDrecHashedKey::new(id, name), || {
                            JDrecVal::new(target, date_added, DrecFlags::DT_DIR.bits())
                        });
                }
                None
            }
            _ => None,
        };
        Ok(Arc::new(Self {
            id,
            kind,
            inode_inner,
            data,
            target: if kind == DrecFlags::DT_LNK {
                map.symlinks.get(&id).cloned()
            } else {
                None
            },
            volumn,
            apfs,
        }))
    }

    /// Pin both the filesystem generation and the file contents until
    /// the cache returns an immutable snapshot of the physical block.
    #[cfg(target_os = "none")]
    pub(crate) fn cached_page(
        &self,
        offset: usize,
    ) -> Option<Arc<crate::drivers::block::CachedPage>> {
        let _transaction = self.apfs.transaction.read();
        let data = self.data.as_ref()?.read();
        self.apfs.device.cached_page(data.clean_block(offset)?)
    }

    fn read_device(&self, offset: usize, buf: &mut [u8]) -> Result<(), DataError> {
        self.read_source(offset, buf, false)
    }

    fn read_source(&self, offset: usize, buf: &mut [u8], direct: bool) -> Result<(), DataError> {
        if self.apfs.read_pending(offset, buf) {
            return Ok(());
        }
        let read = if direct {
            self.apfs.device.read_direct_at(offset, buf)
        } else {
            self.apfs.device.read_buf_at(offset, buf)
        };
        match read {
            Ok(n) if n == buf.len() => Ok(()),
            _ => Err(DataError::Device),
        }
    }

    pub fn read_direct_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        let _transaction = self.apfs.transaction.read();
        let data = self.data.as_ref().ok_or(Errno::EISDIR)?;
        data.read()
            .read_at(offset, buf, |pos, bytes| self.read_source(pos, bytes, true))
            .map_err(data_error)
    }
}

impl Debug for AppleFileSystemInode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AppleFileSystemInode")
            .field("id", &self.id)
            .field("inode_inner", &self.inode_inner.read())
            .field("kind", &self.kind)
            .finish()
    }
}

impl Inode for AppleFileSystemInode {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    fn open(&self, _ctx: &mut crate::fs::file::OpenContext) -> KResult<crate::fs::file::OpenFile> {
        Ok(crate::fs::file::OpenFile::regular(
            true,
            cfg!(feature = "apfs_write") && self.data.is_some(),
        ))
    }

    /// All handles of a file share its data fork.
    fn identity(&self) -> Option<usize> {
        Some(Arc::as_ptr(self.data.as_ref()?) as *const () as usize)
    }

    fn read_link(&self) -> KResult<Link<'_>> {
        let target = self.target.as_deref().ok_or(Errno::EINVAL)?;
        Ok(Link::Path(
            core::str::from_utf8(target)
                .map_err(|_| Errno::EINVAL)?
                .into(),
        ))
    }

    fn update(&self, change: Change<'_>) -> KResult<()> {
        // Reads rarely need a timestamp update. Avoid taking a transaction
        // lock for them or for writes to an already unlinked file.
        match change {
            Change::Accessed(time) => {
                let now = core::time::Duration::new(time.sec as u64, time.nsec);
                if self.access_due(now) && self.touch_unlinked(false, || Some(now)).is_some() {
                    self.access_at(now);
                }
                return Ok(());
            }
            Change::Modified(time) => {
                let Some((mtime, ctime)) = self.touch_unlinked(true, || {
                    Some(core::time::Duration::new(time.sec as u64, time.nsec))
                }) else {
                    return Ok(());
                };
                // Most writes in a burst share a timestamp. Do not enter
                // checkpoint or journal code for an unchanged record.
                let stamp = get_timestamp(time)?;
                if mtime == stamp && ctime as i64 >= stamp as i64 {
                    return Ok(());
                }
            }
            _ => (),
        }
        let _transaction = self.apfs.mutation()?;
        if !cfg!(feature = "apfs_write") {
            return Err(Errno::EOPNOTSUPP);
        }
        let ty = self.kind;
        let directory = (ty == DrecFlags::DT_DIR).then(|| self.volumn.fs_map.read());
        if let Some(map) = &directory {
            map.require_linked(self.id)?;
        }
        let mut inode_inner = self.inode_inner.write();
        let patch = change.resolve(Permissions {
            uid: inode_inner.owner,
            gid: inode_inner.group,
            mode: inode_inner.mode,
            kind: ty.try_into()?,
        })?;
        let atime = patch
            .atime
            .map(get_timestamp)
            .transpose()?
            .unwrap_or(inode_inner.access_time);
        let mtime = patch
            .mtime
            .map(get_timestamp)
            .transpose()?
            .unwrap_or(inode_inner.mod_time);
        let ctime = get_timestamp(patch.change_time(get_timespec(inode_inner.change_time)))?;
        let uid = patch.uid.unwrap_or(inode_inner.owner);
        let gid = patch.gid.unwrap_or(inode_inner.group);
        let mode = patch.mode.unwrap_or(inode_inner.mode);
        if inode_inner.access_time != atime
            || inode_inner.mod_time != mtime
            || inode_inner.change_time != ctime
            || inode_inner.mode != mode
            || inode_inner.owner != uid
            || inode_inner.group != gid
        {
            let attrs = journal::attributes(uid, gid, mtime, ctime, atime);
            let op = match ty {
                DrecFlags::DT_DIR => journal::DIR_ATTR,
                DrecFlags::DT_FIFO => journal::FIFO_ATTR,
                DrecFlags::DT_SOCK => journal::SOCKET_ATTR,
                DrecFlags::DT_LNK => journal::SYMLINK_ATTR,
                _ => journal::FILE_ATTR,
            };
            if directory.is_some() || inode_inner.nchildren_or_link > 0 {
                self.apfs.record(op, self.id, u64::from(mode), &attrs)?;
            }
            inode_inner.mode = mode;
            inode_inner.owner = uid;
            inode_inner.group = gid;
            self.apfs.changed(&[self.id]);
        }
        inode_inner.mod_time = mtime;
        inode_inner.access_time = atime;
        inode_inner.change_time = ctime;

        Ok(())
    }

    fn sync(&self) -> KResult<()> {
        if self.sync_is_complete() {
            return Ok(());
        }
        self.apfs.sync_journal()
    }

    fn find(&self, name: &str) -> KResult<Arc<dyn Inode>> {
        if self.kind != DrecFlags::DT_DIR {
            return Err(Errno::ENOTDIR);
        }
        if name.len() >= 255 || name.contains('\0') {
            return Err(Errno::EINVAL);
        }
        // Resolve the name and pin the current inode under the same read
        // lock. Renames and unlinks cannot interleave the two lookups.
        let key = JDrecHashedKey::new(self.id, name);
        let map = self.volumn.fs_map.read();
        let record = map.dir_record_map.get(&key).ok_or(Errno::ENOENT)?;
        let id = record.file_id;
        let kind = DrecFlags::from_bits_truncate(record.flags);
        let data = match kind {
            DrecFlags::DT_REG => map.file_data.get(&id).cloned(),
            _ => None,
        };
        // The first open initializes the data fork or the synthetic pair
        // of directory links. Neither requires a write lock on later hits.
        let cold = match kind {
            DrecFlags::DT_REG => data.is_none(),
            DrecFlags::DT_DIR => !map
                .dir_record_map
                .contains_key(&JDrecHashedKey::new(id, ".")),
            _ => false,
        };
        if cold {
            drop(map);
            let mut map = self.volumn.fs_map.write();
            // A rename may have replaced the name while changing locks.
            let record = map.dir_record_map.get(&key).ok_or(Errno::ENOENT)?;
            let (id, flags, date_added) = (record.file_id, record.flags, record.date_added);
            let inode = Self::initialize(
                self.apfs.clone(),
                self.volumn.clone(),
                &mut map,
                id,
                DrecFlags::from_bits_truncate(flags),
                date_added,
            )
            .map_err(|err| match err {
                Errno::ENOENT => Errno::ENOENT,
                _ => Errno::EIO,
            })?;
            return Ok(inode);
        }
        let inode_inner = map
            .inode_map
            .get(&JInodeKey::new(id))
            .cloned()
            .ok_or(Errno::ENOENT)?;
        let target = if kind == DrecFlags::DT_LNK {
            map.symlinks.get(&id).cloned()
        } else {
            None
        };
        drop(map);
        Ok(Arc::new(Self {
            id,
            kind,
            inode_inner,
            data,
            target,
            volumn: self.volumn.clone(),
            apfs: self.apfs.clone(),
        }))
    }

    fn read(&self, offset: usize, buf: &mut [u8], direct: bool) -> KResult<usize> {
        if direct {
            return self.read_direct_at(offset, buf);
        }
        if let Some(target) = &self.target {
            let bytes = target.get(offset..).unwrap_or_default();
            let n = bytes.len().min(buf.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            return Ok(n);
        }
        // As with mutations, pin the generation before taking a FileData
        // lock. Checkpoint rebasing holds the journal lock before FileData.
        let _transaction = self.apfs.transaction.read();
        let data = self.data.as_ref().ok_or(Errno::EISDIR)?;
        data.read()
            .read_at(offset, buf, |pos, bytes| self.read_device(pos, bytes))
            .map_err(data_error)
    }

    fn write(&self, offset: usize, buf: &[u8], direct: bool) -> KResult<usize> {
        if direct {
            return self.write_direct_at(offset, buf);
        }
        let data = self.data.as_ref().ok_or(Errno::EISDIR)?;
        if !cfg!(feature = "apfs_write") {
            return Err(Errno::EOPNOTSUPP);
        }
        // A caller can write from a lazy file mapping, including this file.
        // Fault in and copy the bounded input before taking FileData or
        // journal locks. The fault handler can re-enter both through read_at.
        let buf = &buf[..buf.len().min(journal::MAX_RECORD)];
        if buf.is_empty() {
            return Ok(0);
        }
        offset.checked_add(buf.len()).ok_or(Errno::EINVAL)?;
        // Most writes fit in one page. Keep the fault-safe copy off the
        // shared heap in that case, including unaligned two-page writes.
        let mut page;
        let mut large = Vec::new();
        let input = if buf.len() <= BLOCK_SIZE {
            page = [0u8; BLOCK_SIZE];
            page[..buf.len()].copy_from_slice(buf);
            &page[..buf.len()]
        } else {
            large
                .try_reserve_exact(buf.len())
                .map_err(|_| Errno::ENOSPC)?;
            large.extend_from_slice(buf);
            large.as_slice()
        };
        // Final unlink cancels the file's writeback reservation and records
        // the namespace change. Later writes cannot affect the catalog.
        // Pin the backing generation while filling partial pages.
        if self.inode_inner.read().nchildren_or_link == 0 {
            let _transaction = self.apfs.transaction.read();
            return data
                .write()
                .write_at(offset, input, |pos, bytes| self.read_device(pos, bytes))
                .map_err(data_error);
        }
        loop {
            let transaction = self.apfs.mutation()?;
            let inode = self.inode_inner.read();
            let mut contents = data.write();
            let mut guard = self.apfs.journal.write();
            let buffered = guard.as_mut().filter(|_| inode.nchildren_or_link > 0);
            if let Some(log) = buffered {
                if !log.reserve_write(self.id, data, &contents, offset, input.len())? {
                    // Cache pressure. Drain under an exclusive transaction
                    // so another writer cannot race our journal mappings.
                    drop(guard);
                    drop(contents);
                    drop(inode);
                    drop(transaction);
                    self.apfs.stage_dirty_pages()?;
                    continue;
                }
            }
            // Filling a partial page can read the pending journal.
            drop(guard);
            let result =
                contents.write_at(offset, input, |pos, bytes| self.read_device(pos, bytes));
            if result != Ok(input.len()) {
                self.apfs.reconcile_pages(self.id, &contents);
            }
            let n = result.map_err(data_error)?;
            if n != 0 {
                self.apfs.changed(&[self.id]);
            }
            return Ok(n);
        }
    }

    fn resize(&self, len: usize) -> KResult<()> {
        let _transaction = self.apfs.mutation()?;
        let data = self.data.as_ref().ok_or(Errno::EISDIR)?;
        if !cfg!(feature = "apfs_write") {
            return Err(Errno::EOPNOTSUPP);
        }
        let inode = self.inode_inner.read();
        let mut data = data.write();
        if data.size != len {
            if inode.nchildren_or_link > 0 {
                self.apfs
                    .record(journal::RESIZE, self.id, len as u64, &[])?;
            }
            if len < data.size {
                self.apfs.defer_checkpoint.store(false, Ordering::Release);
            }
            let shrinking = len < data.size;
            data.resize(len);
            if shrinking {
                self.apfs.reconcile_pages(self.id, &data);
            }
            self.apfs.changed(&[self.id]);
        }
        Ok(())
    }

    fn list(&self) -> KResult<Vec<DirEntry>> {
        if self.kind != DrecFlags::DT_DIR {
            return Err(Errno::ENOTDIR);
        }
        let map = self.volumn.fs_map.read();
        // Keep the open-time snapshot compact. Do not clone the packed
        // keys or extended fields just to enumerate a directory.
        map.dir_record_map
            .range(JDrecHashedKey::new(self.id, "")..)
            .take_while(|(key, _)| key.hdr.get_oid() == self.id)
            .map(|(key, value)| {
                let name = CStr::from_bytes_until_nul(&key.name)
                    .map_err(|_| Errno::EIO)?
                    .to_str()
                    .map_err(|_| Errno::EINVAL)?;
                Ok(DirEntry {
                    inode: value.file_id as usize,
                    kind: DrecFlags::from_bits_truncate(value.flags).try_into()?,
                    name: name.to_string(),
                })
            })
            .collect()
    }

    fn metadata(&self) -> KResult<Metadata> {
        let inode_inner = self.inode_inner.read();
        let ty = self.kind;
        let (size, blocks) = match ty {
            DrecFlags::DT_REG => {
                let size = self.data.as_ref().ok_or(Errno::EISDIR)?.read().size;
                (
                    size,
                    size / BLOCK_SIZE + usize::from(size % BLOCK_SIZE != 0),
                )
            }
            // The size of a directory is the number of its directory entries.
            DrecFlags::DT_DIR => (inode_inner.nchildren_or_link as _, 1),
            DrecFlags::DT_FIFO | DrecFlags::DT_SOCK => (0, 0),
            DrecFlags::DT_LNK => (self.target.as_ref().ok_or(Errno::EOPNOTSUPP)?.len(), 0),
            _ => return Err(Errno::EOPNOTSUPP),
        };

        Ok(Metadata {
            dev: 0,
            inode: self.id as _,
            size,
            blk_size: BLOCK_SIZE,
            blocks,
            atime: get_timespec(inode_inner.access_time),
            mtime: get_timespec(inode_inner.mod_time),
            ctime: get_timespec(inode_inner.change_time),
            type_: ty.try_into()?,
            // R/W/X
            mode: inode_inner.mode,
            // Meaningless for non-file objects (e.g., directories).
            nlinks: if ty == DrecFlags::DT_DIR {
                1
            } else {
                inode_inner.nchildren_or_link as _
            },
            uid: inode_inner.owner,
            gid: inode_inner.group,
            // to be set.
            rdev: 0,
        })
    }

    fn fs(&self) -> Option<Arc<dyn FileSystem>> {
        Some(self.apfs.clone())
    }

    fn unlink(&self, name: &str) -> KResult<()> {
        self.check_name(name)?;
        let _transaction = self.apfs.mutation()?;
        let key = JDrecHashedKey::new(self.id, name);
        let mut map = self.volumn.fs_map.write();
        let drec = map.dir_record_map.get(&key).ok_or(Errno::ENOENT)?;
        let id = drec.file_id;
        let is_dir = DrecFlags::from_bits_truncate(drec.flags) == DrecFlags::DT_DIR;
        let node = map
            .inode_map
            .get(&JInodeKey::new(drec.file_id))
            .cloned()
            .ok_or(Errno::EIO)?;
        let mut child = node.write();
        if is_dir && child.nchildren_or_link != 0 {
            return Err(Errno::ENOTEMPTY);
        }
        self.apfs
            .record(journal::UNLINK, self.id, 0, name.as_bytes())?;
        map.dir_record_map.remove(&key);
        if is_dir {
            map.drop_empty_dir(id);
        } else {
            map.drop_file_link(id, &mut child);
            if child.nchildren_or_link == 0 {
                self.apfs.forget_pages(id);
            }
        }
        self.inode_inner.write().nchildren_or_link -= 1;
        self.apfs.defer_checkpoint.store(false, Ordering::Release);
        self.apfs.changed(&[self.id, id]);
        Ok(())
    }

    fn rename(&self, old: &str, target: &Arc<dyn Inode>, new: &str) -> KResult<()> {
        self.check_name(old)?;
        let _transaction = self.apfs.mutation()?;
        let target = target.downcast_ref::<Self>().ok_or(Errno::EXDEV)?;
        target.check_name(new)?;
        if !Arc::ptr_eq(&self.volumn, &target.volumn) {
            return Err(Errno::EXDEV);
        }
        let from = JDrecHashedKey::new(self.id, old);
        let to = JDrecHashedKey::new(target.id, new);
        let mut map = self.volumn.fs_map.write();
        map.require_linked(target.id)?;
        let entry = map
            .dir_record_map
            .get(&from)
            .cloned()
            .ok_or(Errno::ENOENT)?;
        let directory = DrecFlags::from_bits_truncate(entry.flags) == DrecFlags::DT_DIR;
        let lookup = |id| {
            map.inode_map
                .get(&JInodeKey::new(id))
                .cloned()
                .ok_or(Errno::EIO)
        };
        let source = lookup(entry.file_id)?;
        if directory {
            let mut parent = target.id;
            // Reject moving a directory into its own subtree.
            for _ in 0..=map.inode_map.len() {
                if parent == entry.file_id {
                    return Err(Errno::EINVAL);
                }
                if parent == ROOT_DIR_RECORD_ID {
                    break;
                }
                let next = lookup(parent)?.read().parent_id;
                if next == parent {
                    break;
                }
                parent = next;
            }
        }
        let replaced = if let Some(dest) = map.dir_record_map.get(&to) {
            if dest.file_id == entry.file_id {
                return Ok(());
            }
            let dest_dir = DrecFlags::from_bits_truncate(dest.flags) == DrecFlags::DT_DIR;
            if dest_dir != directory {
                return Err(if dest_dir {
                    Errno::EISDIR
                } else {
                    Errno::ENOTDIR
                });
            }
            let node = lookup(dest.file_id)?;
            if directory && node.read().nchildren_or_link != 0 {
                return Err(Errno::ENOTEMPTY);
            }
            Some((dest.file_id, node))
        } else {
            None
        };
        // Serialize writes, resizes and attribute changes on the victim
        // with the MOVE record that drops its final persistent name.
        let victim = replaced.as_ref().map(|(id, node)| (*id, node.write()));
        let names = alloc::format!("{old}\0{new}");
        self.apfs
            .record(journal::MOVE, self.id, target.id, names.as_bytes())?;
        let source_id = entry.file_id;
        if let Some((id, mut node)) = victim {
            self.apfs.changed(&[id]);
            if directory {
                map.drop_empty_dir(id);
            } else {
                map.drop_file_link(id, &mut node);
                if node.nchildren_or_link == 0 {
                    self.apfs.forget_pages(id);
                }
            }
            self.inode_inner.write().nchildren_or_link -= 1;
        } else if self.id != target.id {
            target.inode_inner.write().nchildren_or_link += 1;
            self.inode_inner.write().nchildren_or_link -= 1;
        }
        if self.id != target.id {
            source.write().parent_id = target.id;
            if directory {
                map.dir_record_map.insert(
                    JDrecHashedKey::new(entry.file_id, ".."),
                    JDrecVal::new(target.id, entry.date_added, DrecFlags::DT_DIR.bits()),
                );
            }
        }
        map.dir_record_map.remove(&from);
        map.dir_record_map.insert(to, entry);
        self.apfs.defer_checkpoint.store(false, Ordering::Release);
        self.apfs.changed(&[self.id, target.id, source_id]);
        Ok(())
    }

    // Hard links share the same file data, including subsequent log replay.
    fn link(&self, name: &str, other: &Arc<dyn Inode>) -> KResult<()> {
        self.check_name(name)?;
        let _transaction = self.apfs.mutation()?;
        let inode = other.downcast_ref::<Self>().ok_or(Errno::EXDEV)?;
        if !Arc::ptr_eq(&self.volumn, &inode.volumn) {
            return Err(Errno::EXDEV);
        }
        if !matches!(inode.kind, DrecFlags::DT_REG | DrecFlags::DT_LNK) {
            return Err(Errno::EISDIR);
        }
        let now = realtime().map_err(|_| Errno::EIO)?.as_nanos() as u64;
        let mut map = self.volumn.fs_map.write();
        map.require_linked(self.id)?;
        let key = JDrecHashedKey::new(self.id, name);
        if map.dir_record_map.contains_key(&key) {
            return Err(Errno::EEXIST);
        }
        let mut parent = self.inode_inner.write();
        let mut child = inode.inode_inner.write();
        let entries = parent
            .nchildren_or_link
            .checked_add(1)
            .ok_or(Errno::ENOSPC)?;
        if child.nchildren_or_link == 0 {
            return Err(Errno::ENOENT);
        }
        let links = child
            .nchildren_or_link
            .checked_add(1)
            .ok_or(Errno::ENOSPC)?;
        self.apfs
            .record(journal::LINK, self.id, inode.id, name.as_bytes())?;
        child.nchildren_or_link = links;
        child.change_time = (child.change_time as i64).max(now as i64) as u64;
        parent.nchildren_or_link = entries;
        parent.mod_time = now;
        parent.change_time = (parent.change_time as i64).max(now as i64) as u64;
        map.dir_record_map
            .insert(key, JDrecVal::new(inode.id, now, inode.kind.bits()));
        self.apfs.changed(&[self.id, inode.id]);
        Ok(())
    }

    fn create(&self, name: &str, attrs: Create<'_>) -> KResult<Arc<dyn Inode>> {
        self.check_name(name)?;
        attrs.validate()?;
        if attrs
            .target
            .is_some_and(|target| target.len() > meta::MAX_SYMLINK_TARGET)
        {
            return Err(Errno::ENAMETOOLONG);
        }
        let ty = attrs.kind;
        let _transaction = self.apfs.mutation()?;
        let op = match ty {
            FileType::File => journal::CREATE,
            FileType::Dir => journal::MKDIR,
            FileType::NamedPipe => journal::MKFIFO,
            FileType::Socket => journal::MKSOCK,
            FileType::SymLink => journal::SYMLINK,
            _ => return Err(Errno::EOPNOTSUPP),
        };
        // The birth time, directory record and symlinks retain nanoseconds.
        let created = match attrs.time {
            Some(time) => get_timestamp(time)?,
            None => realtime().map_err(|_| Errno::EIO)?.as_nanos() as u64,
        };
        let now = match attrs.time {
            Some(time) if attrs.target.is_none() => get_timestamp(time.whole_seconds())?,
            _ => created,
        };
        let key = JDrecHashedKey::new(self.id, name);
        let mut map = self.volumn.fs_map.write();
        map.require_linked(self.id)?;
        if map.dir_record_map.contains_key(&key) {
            return Err(Errno::EEXIST);
        }
        let entries = self
            .inode_inner
            .read()
            .nchildren_or_link
            .checked_add(1)
            .ok_or(Errno::ENOSPC)?;
        let id = self.volumn.get_free_inode_id().map_err(|_| Errno::ENOSPC)?;
        let record = JDrecVal::new(id, created, DrecFlags::from(ty).bits());
        let mut inode = JInodeVal::new(self.id, id, now, 0, attrs.uid, attrs.gid, attrs.mode);
        inode.create_time = created;
        if ty != FileType::Dir {
            inode.nchildren_or_link = 1;
        }
        {
            let mut parent = self.inode_inner.write();
            if let Err(error) = self.apfs.record_create(op, self.id, id, name, attrs, now) {
                self.volumn.occupied_inode_numbers.write().remove(&id);
                return Err(error);
            }
            parent.nchildren_or_link = entries;
            parent.mod_time = now;
            if attrs.time.is_some() && attrs.target.is_none() {
                parent.access_time = now;
            }
            parent.change_time = (parent.change_time as i64).max(now as i64) as u64;
        }
        if let Some(target) = attrs.target {
            map.symlinks.insert(id, Arc::from(target.as_bytes()));
        }
        map.dir_record_map.insert(key, record.clone());
        map.inode_map
            .insert(JInodeKey::new(id), Arc::new(RwLock::new(inode)));
        self.apfs.changed(&[self.id, id]);
        Ok(Self::initialize(
            self.apfs.clone(),
            self.volumn.clone(),
            &mut map,
            id,
            ty.into(),
            created,
        )?)
    }
}

impl ApfsVolumn {
    /// Gets a free Inode id.
    pub fn get_free_inode_id(&self) -> KResult<u64> {
        // Allocation order is replayed under the volume map lock.
        let mut set = self.occupied_inode_numbers.write();
        let next = set
            .last()
            .copied()
            .unwrap_or_default()
            .checked_add(1)
            .map(|id| id.max(self.superblock.apfs_next_obj_id))
            .filter(|&id| id <= meta::OBJ_ID_MASK)
            .ok_or(Errno::ENOSPC)?;
        set.insert(next);
        Ok(next)
    }
}

fn do_read_btree(device: &Arc<dyn Device>, oid: Oid) -> KResult<(BTreeInfo, BTreeNodePhysical)> {
    let buf = read_object(device, oid)?;
    let omap_phys = unsafe { &*(buf.as_ptr() as *const ObjectMapPhysical) };

    // Read the root node.
    let root_node_oid = omap_phys.om_tree_oid;
    let buf = read_object(device, root_node_oid)?;
    let root_node = unsafe { &*(buf.as_ptr() as *const BTreeNodePhysical) }.clone();

    // Check if root node is correct.
    let btree_node_flags = BTreeNodeFlags::from_bits_truncate(root_node.btn_flags);
    if !btree_node_flags.contains(BTreeNodeFlags::BTNODE_ROOT) {
        kerror!("trying to parse a non-root node; abort.");
        return Err(Errno::EINVAL);
    } else if !btree_node_flags.contains(BTreeNodeFlags::BTNODE_FIXED_KV_SIZE) {
        kerror!("non-fixed k-v pairs are not supported; abort.");
        return Err(Errno::EINVAL);
    }

    // If this is the root node, then the end of the block contains the B-Tree node information, and we
    // should parse this information so that we know how the tree is organized.
    let btree_info = root_node
        .btn_data
        .iter()
        .copied()
        .rev()
        .take(core::mem::size_of::<BTreeInfo>())
        .rev() // Note the endianess.
        .collect::<Vec<_>>();

    // Parse the information.
    let btree_info = unsafe { &*(btree_info.as_ptr() as *const BTreeInfo) }.clone();

    Ok((btree_info, root_node))
}

/// Reads the object map for a given container/volumn into the memory.
pub fn read_omap(device: &Arc<dyn Device>, oid: Oid) -> KResult<Omap> {
    let (btree_info, root_node) = do_read_btree(device, oid)?;
    kdebug!("loaded BTree information: {:x?}", btree_info);

    let omap = root_node.parse_as_object_map(device)?;

    Ok(Omap {
        omap,
        root_node,
        btree_info,
    })
}

/// Read the catalog using the directory hash rules of its owning volume.
pub fn read_fs_tree(
    device: &Arc<dyn Device>,
    oid: Oid,
    omap: &ObjectMap,
    volume: &ApfsSuperblock,
) -> KResult<FsMap> {
    let buf = read_object(device, oid)?;
    let fs_tree = unsafe { &*(buf.as_ptr() as *const BTreeNodePhysical) }.clone();
    fs_tree.parse_as_fs_tree(device, omap, volume)
}

/// Reads a file object from the disk at a given address.
pub fn read_object(device: &Arc<dyn Device>, addr: u64) -> KResult<Vec<u8>> {
    let mut buf = vec![0u8; BLOCK_SIZE];
    device.read_block(addr, 0, &mut buf)?;

    let hdr = unsafe { &*(buf.as_ptr() as *const ObjectPhysical) };
    let cs = calc_fletcher64(&buf[QWORD_LEN..])?.to_le_bytes();

    if cs != hdr.o_cksum {
        Err(Errno::EINVAL)
    } else {
        Ok(buf)
    }
}

pub fn read_object_unchecked(device: &Arc<dyn Device>, addr: u64) -> KResult<Vec<u8>> {
    let mut buf = vec![0u8; BLOCK_SIZE];
    device.read_block(addr, 0, &mut buf)?;
    Ok(buf)
}
