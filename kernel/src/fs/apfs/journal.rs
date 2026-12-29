//! NeoOS redo log in the extra GiB allocated by xtask, outside APFS.
//! Append and flush the record, then publish the new committed length
//! through the other checksummed header. Unpublished tail data is ignored.
//! The native checkpoint XID determines which headers still need replay.
//! Old records can be reused once the new APFS checkpoint is durable.
use super::{AppleFileSystem, AppleFileSystemInode, Device, DrecFlags, JDrecVal, JOURNAL_SIZE};
use crate::error::{Errno, KResult};
use crate::{function, kinfo};
use alloc::{sync::Arc, vec};
use crc::{Crc, CRC_32_ISO_HDLC};
use rcore_fs::vfs::{FileSystem, FileType, FsError, INode, Result as FsResult};

const SECTOR: usize = 512;
const START: usize = 2 * SECTOR;
pub(super) const MAX_RECORD: usize = 1024 * 1024;
const HEADER: usize = 40;
const CRC: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);
// Version 1 is the original archive-based log, before native checkpoints.
const LEGACY_MAGIC: &[u8; 8] = b"NEOCMT01";
const MAGIC: &[u8; 8] = b"NEOCMT02";

pub(super) const CREATE: u8 = 1;
pub(super) const MKDIR: u8 = 2;
pub(super) const WRITE: u8 = 3;
pub(super) const RESIZE: u8 = 4;
pub(super) const LINK: u8 = 5;
pub(super) const UNLINK: u8 = 6;
pub(super) const MOVE: u8 = 7;
pub(super) const FILE_ATTR: u8 = 8;
pub(super) const DIR_ATTR: u8 = 9;

pub(super) struct Journal {
    start: usize,
    end: usize,
    next_slot: usize,
    xid: u64,
    pub(super) failed: bool,
}

fn read(dev: &dyn Device, offset: usize, bytes: &mut [u8]) -> KResult<()> {
    if dev.read_buf_at(offset, bytes)? != bytes.len() {
        return Err(Errno::EIO);
    }
    Ok(())
}

fn write(dev: &dyn Device, offset: usize, bytes: &[u8]) -> KResult<()> {
    if dev.write_buf_at(offset, bytes)? != bytes.len() {
        return Err(Errno::EIO);
    }
    dev.sync()
}

fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn checksum(bytes: &[u8]) -> u32 {
    CRC.checksum(&bytes[4..])
}

fn seal(bytes: &mut [u8]) {
    let crc = checksum(bytes);
    bytes[..4].copy_from_slice(&crc.to_le_bytes());
}

fn valid(bytes: &[u8]) -> bool {
    bytes[..4] == checksum(bytes).to_le_bytes()
}

/// Only xtask disks explicitly reserve their tail for a redo log. Older
/// Linux images have no label, but have an exact NEOTAR01 + ustar layout.
pub(crate) fn journal_start(dev: &dyn Device, container_end: usize) -> KResult<Option<usize>> {
    let Some(start) = dev.capacity().and_then(|n| n.checked_sub(JOURNAL_SIZE)) else {
        return Ok(None);
    };
    if start % SECTOR != 0 || start.saturating_sub(container_end) < SECTOR {
        return Ok(None);
    }
    let mut block = [0; SECTOR];
    read(dev, start - SECTOR, &mut block)?;
    if &block[..8] != b"NEOLOG01" {
        read(dev, container_end, &mut block)?;
        let len = word(&block, 8) as usize;
        if &block[..8] != b"NEOTAR01"
            || !(2 * SECTOR..=64 << 20).contains(&len)
            || len % SECTOR != 0
            || start - container_end != SECTOR + len
        {
            return Ok(None);
        }
        read(dev, container_end + SECTOR, &mut block)?;
        if &block[257..262] != b"ustar" {
            return Ok(None);
        }
    }
    Ok(Some(start))
}

impl Journal {
    fn open(dev: &dyn Device, container_end: usize, xid: u64) -> KResult<Option<Self>> {
        let Some(start) = journal_start(dev, container_end)? else {
            return Ok(None);
        };
        let mut block = [0; SECTOR];
        let mut best = None;
        let mut previous = false;
        let mut virgin = false;
        for slot in 0..2 {
            read(dev, start + SECTOR * slot, &mut block)?;
            if block == [0; SECTOR] {
                // The very first append writes slot 0. A torn first write
                // leaves the initial empty state in slot 1.
                virgin |= slot == 1;
                continue;
            }
            if !valid(&block) {
                continue;
            }
            let base = match &block[8..16] {
                b"NEOCMT01" => 0,
                b"NEOCMT02" => word(&block, 24),
                _ => return Err(Errno::EIO),
            };
            let end = word(&block, 16) as usize;
            if !(START..=JOURNAL_SIZE).contains(&end) || end % SECTOR != 0 || base > xid {
                // A newer commit may already have reused sectors from this
                // generation. Never apply it to an older APFS snapshot.
                return Err(Errno::EIO);
            }
            if base < xid {
                // The APFS commit reached disk before the journal reset.
                previous = true;
            } else if best.is_none_or(|(prev, _)| end > prev) {
                best = Some((end, 1 - slot));
            }
        }
        let (end, next_slot) = match best {
            Some(best) => best,
            None if virgin || previous => (START, 0),
            None => return Err(Errno::EIO),
        };
        Ok(Some(Self {
            start,
            end,
            next_slot,
            xid,
            failed: false,
        }))
    }

    fn publish(&mut self, dev: &dyn Device, end: usize) -> KResult<()> {
        let mut commit = [0u8; SECTOR];
        let magic = if self.xid == 0 { LEGACY_MAGIC } else { MAGIC };
        commit[8..16].copy_from_slice(magic);
        commit[16..24].copy_from_slice(&(end as u64).to_le_bytes());
        commit[24..32].copy_from_slice(&self.xid.to_le_bytes());
        seal(&mut commit);
        write(dev, self.start + self.next_slot * SECTOR, &commit)?;
        self.next_slot ^= 1;
        self.end = end;
        Ok(())
    }

    /// Keep enough headroom to finish the caller's write and metadata.
    pub(super) fn needs_checkpoint(&self) -> bool {
        !self.failed && self.end >= JOURNAL_SIZE * 3 / 4
    }

    pub(super) fn dirty(&self) -> bool {
        self.end != START
    }

    /// Only call after flushing the new native checkpoint and switching all
    /// references off the retired log. Never erase the tail to reclaim it.
    pub(super) fn checkpointed(&mut self, dev: &dyn Device, xid: u64) -> FsResult<()> {
        if self.failed || xid <= self.xid {
            return Err(FsError::DeviceError);
        }
        self.xid = xid;
        // With both headers reset we can reuse the first record without
        // leaving a fallback header pointing at overwritten data.
        for _ in 0..2 {
            if self.publish(dev, START).is_err() {
                self.failed = true;
                return Err(FsError::DeviceError);
            }
        }
        Ok(())
    }

    fn append(
        &mut self,
        dev: &dyn Device,
        op: u8,
        id: u64,
        arg: u64,
        payload: &[u8],
    ) -> FsResult<()> {
        if self.failed {
            return Err(FsError::DeviceError);
        }
        if payload.len() > MAX_RECORD {
            return Err(FsError::InvalidParam);
        }
        let len = (HEADER + payload.len()).next_multiple_of(SECTOR);
        let end = self.end + len;
        if end > JOURNAL_SIZE {
            return Err(FsError::NoDeviceSpace);
        }
        let mut record = vec![0; len];
        record[4] = op;
        record[8..16].copy_from_slice(&id.to_le_bytes());
        record[16..24].copy_from_slice(&arg.to_le_bytes());
        record[24..32].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        record[32..40].copy_from_slice(&(self.end as u64).to_le_bytes());
        record[HEADER..HEADER + payload.len()].copy_from_slice(payload);
        seal(&mut record);
        if write(dev, self.start + self.end, &record)
            .and_then(|()| self.publish(dev, end))
            .is_err()
        {
            // The last flush may have reached disk. Never reuse this tail
            // before remounting and inspecting the committed headers.
            self.failed = true;
            return Err(FsError::DeviceError);
        }
        Ok(())
    }

    fn replay(
        &self,
        dev: &dyn Device,
        mut apply: impl FnMut(u8, u64, u64, usize, &[u8]) -> FsResult<()>,
    ) -> KResult<()> {
        let mut pos = START;
        let mut record = vec![0; SECTOR];
        while pos < self.end {
            read(dev, self.start + pos, &mut record[..SECTOR])?;
            let size = word(&record, 24) as usize;
            if size > MAX_RECORD || word(&record, 32) != pos as u64 {
                return Err(Errno::EIO);
            }
            let len = (HEADER + size).next_multiple_of(SECTOR);
            if len > self.end - pos {
                return Err(Errno::EIO);
            }
            record.resize(len, 0);
            if len > SECTOR {
                read(dev, self.start + pos + SECTOR, &mut record[SECTOR..])?;
            }
            if !valid(&record) {
                return Err(Errno::EIO);
            }
            apply(
                record[4],
                word(&record, 8),
                word(&record, 16),
                self.start + pos + HEADER,
                &record[HEADER..HEADER + size],
            )
            .map_err(|_| Errno::EIO)?;
            pos += len;
        }
        Ok(())
    }
}

impl AppleFileSystem {
    pub fn recover(&self, container_end: usize) -> KResult<()> {
        if !cfg!(feature = "apfs_write") {
            return Ok(());
        }
        let xid = if self.has_native_checkpoint() {
            self.superblock.read().nx_o.o_xid
        } else {
            0
        };
        let Some(journal) = Journal::open(&*self.device, container_end, xid)? else {
            kinfo!("No NeoOS journal region. Changes are volatile.");
            return Ok(());
        };
        let root = self.root_inode();
        let volume = &root
            .as_any_ref()
            .downcast_ref::<AppleFileSystemInode>()
            .ok_or(Errno::EINVAL)?
            .volumn;
        let inode = |id, ty: DrecFlags| -> FsResult<Arc<dyn INode>> {
            Ok(self
                .get_inode(&JDrecVal::new(id, 0, ty.bits()), &volume.name)
                .map_err(|_| FsError::DeviceError)?)
        };
        // Attach only after replay, so importing the base image and applying
        // committed records cannot recursively append to the log.
        journal.replay(&*self.device, |op, id, arg, physical, data| {
            let file = || inode(id, DrecFlags::DT_REG);
            let dir = || inode(id, DrecFlags::DT_DIR);
            let name = || core::str::from_utf8(data).map_err(|_| FsError::InvalidParam);
            match op {
                CREATE | MKDIR => {
                    let ty = if op == CREATE {
                        FileType::File
                    } else {
                        FileType::Dir
                    };
                    dir()?.create(name()?, ty, arg as u32)?;
                }
                WRITE => AppleFileSystemInode::map_disk_range(
                    &file()?,
                    arg as usize,
                    physical,
                    data.len(),
                )?,
                FILE_ATTR | DIR_ATTR if data.len() == 24 => {
                    let node = if op == FILE_ATTR { file()? } else { dir()? };
                    let mut meta = node.metadata()?;
                    meta.mode = arg as u16;
                    meta.uid = word(data, 0) as u32 as usize;
                    meta.gid = (word(data, 0) >> 32) as usize;
                    meta.mtime = super::get_timespec(word(data, 8));
                    meta.ctime = super::get_timespec(word(data, 16));
                    node.set_metadata(&meta)?;
                }
                RESIZE => file()?.resize(arg as usize)?,
                LINK => dir()?.link(name()?, &inode(arg, DrecFlags::DT_REG)?)?,
                UNLINK => dir()?.unlink(name()?)?,
                MOVE => {
                    let (from, to) = name()?.split_once('\0').ok_or(FsError::InvalidParam)?;
                    dir()?.move_(from, &inode(arg, DrecFlags::DT_DIR)?, to)?;
                }
                _ => return Err(FsError::InvalidParam),
            }
            Ok(())
        })?;
        kinfo!(
            "NeoOS journal replayed {} bytes on checkpoint {}",
            journal.end - START,
            xid
        );
        *self.journal.write() = Some(journal);
        Ok(())
    }

    pub(super) fn record(&self, op: u8, id: u64, arg: u64, data: &[u8]) -> FsResult<Option<usize>> {
        if let Some(log) = self.journal.write().as_mut() {
            let physical = log.start + log.end + HEADER;
            log.append(&*self.device, op, id, arg, data)?;
            return Ok(Some(physical));
        }
        Ok(None)
    }
}

#[cfg(test)]
#[path = "journal_tests.rs"]
mod tests;
