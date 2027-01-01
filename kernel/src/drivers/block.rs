//! This module implements block-like drivers.

use alloc::sync::Arc;
use rcore_fs::dev::{self, BlockDevice, DevError};

use super::{isomorphic_drivers::block::sequential, Driver};
#[cfg(feature = "apfs")]
use {
    super::isomorphic_drivers::block::ahci::BLOCK_SIZE,
    crate::{
        error::{Errno, KResult},
        fs::apfs::Device,
        sync::mutex::SpinLock as Mutex,
    },
};
#[cfg(feature = "apfs")]
pub(super) mod cache;
#[cfg(feature = "apfs")]
pub use cache::CachedPage;

/// Count status polls (PxCI, PxIS and, for NCQ, PxSACT), not host VM exits.
#[cfg(feature = "apfs_io_stats")]
pub(crate) static STATUS_POLLS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

#[derive(Clone, Copy, Default)]
pub struct DiskStats {
    pub reads: u64,
    pub read_sectors: u64,
    pub writes: u64,
    pub written_sectors: u64,
}

pub trait BlockDriver: Driver {
    fn statistics(&self) -> DiskStats;
    fn sectors(&self) -> usize;
    fn transfer_size(&self) -> usize;
    fn flush(&self) -> bool;
    /// Read block.
    fn read_block(&self, _bid: usize, _buf: &mut [u8]) -> bool {
        panic!("read_block(): Not a driver");
    }

    /// Write block.
    fn write_block(&self, bid: usize, buf: &[u8]) -> bool {
        self.write_block_with(bid, buf.len(), &mut sequential(buf))
    }

    /// Fill consecutive transfers from resident kernel memory under the
    /// device lock. The producer must not block, fault or re-enter the disk.
    fn write_block_with(&self, bid: usize, len: usize, fill: &mut dyn FnMut(&mut [u8])) -> bool;
}

pub struct BlockDriverWrapper {
    driver: Arc<dyn BlockDriver>,
    #[cfg(feature = "apfs")]
    checkpoint_limit: usize,
    #[cfg(feature = "apfs")]
    cache: Mutex<cache::ReadCache>,
}

impl BlockDriverWrapper {
    pub fn new(driver: Arc<dyn BlockDriver>) -> Self {
        let wrapper = Self {
            driver,
            #[cfg(feature = "apfs")]
            checkpoint_limit: 0,
            #[cfg(feature = "apfs")]
            cache: Mutex::new(cache::ReadCache::new()),
        };
        #[cfg(all(feature = "apfs", feature = "mount_apfs", feature = "apfs_write"))]
        let wrapper = Self {
            checkpoint_limit: wrapper.checkpoint_limit().unwrap_or(0),
            ..wrapper
        };
        wrapper
    }

    #[cfg(feature = "apfs")]
    fn write_sectors(
        &self,
        offset: usize,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]),
    ) -> KResult<()> {
        let mut cache = self.cache.lock();
        cache.invalidate(offset, offset + len);
        if !self.driver.write_block_with(offset / BLOCK_SIZE, len, fill) {
            return Err(Errno::EIO);
        }
        Ok(())
    }

    /// Require both the Linux xtask container geometry and a recognized
    /// journal reservation. The APFS writer also validates allocation maps.
    #[cfg(all(feature = "apfs", feature = "mount_apfs", feature = "apfs_write"))]
    fn checkpoint_limit(&self) -> Option<usize> {
        let driver = &self.driver;
        let mut sector = [0u8; BLOCK_SIZE];
        if !driver.read_block(0, &mut sector) || &sector[32..36] != b"NXSB" {
            return None;
        }
        let block_size = u32::from_le_bytes(sector[36..40].try_into().ok()?) as usize;
        let count = u64::from_le_bytes(sector[40..48].try_into().ok()?) as usize;
        let end = block_size.checked_mul(count)?;
        if block_size != cache::PAGE
            || !(400 * 1024 * 1024..=crate::fs::apfs::MAX_CONTAINER).contains(&end)
        {
            return None;
        }
        crate::fs::apfs::journal_start(self, end).ok()??;
        Some(end)
    }
}

#[cfg(feature = "sfs")]
impl BlockDevice for BlockDriverWrapper {
    const BLOCK_SIZE_LOG2: u8 = 9; // 512
    fn read_at(&self, block_id: usize, buf: &mut [u8]) -> dev::Result<()> {
        match self.driver.read_block(block_id, buf) {
            true => Ok(()),
            false => Err(DevError),
        }
    }

    fn write_at(&self, block_id: usize, buf: &[u8]) -> dev::Result<()> {
        match self.driver.write_block(block_id, buf) {
            true => Ok(()),
            false => Err(DevError),
        }
    }

    fn sync(&self) -> dev::Result<()> {
        self.driver.flush().then_some(()).ok_or(DevError)
    }
}

#[cfg(feature = "apfs")]
impl Device for BlockDriverWrapper {
    fn cached_page(&self, offset: usize) -> Option<Arc<CachedPage>> {
        // Never map the journal or a partial final page into userspace.
        let end = self.checkpoint_limit;
        if !offset.is_multiple_of(cache::PAGE) || offset.checked_add(cache::PAGE)? > end {
            return None;
        }
        self.cache.lock().mapped_page(offset, end, |base, data| {
            self.driver.read_block(base / BLOCK_SIZE, data)
        })
    }

    fn supports_checkpoints(&self) -> bool {
        self.checkpoint_limit > 0
    }

    fn checkpoint_transfer_size(&self) -> usize {
        self.driver.transfer_size()
    }

    fn read_checkpoint_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        let capacity = self.capacity().ok_or(Errno::EIO)?;
        if offset % cache::PAGE != 0
            || buf.is_empty()
            || buf.len() > self.checkpoint_transfer_size()
            || buf.len() % cache::PAGE != 0
            || offset
                .checked_add(buf.len())
                .is_none_or(|end| end > capacity)
            || !self.driver.read_block(offset / BLOCK_SIZE, buf)
        {
            return Err(Errno::EIO);
        }
        Ok(buf.len())
    }

    fn write_checkpoint_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        // Keep the recovery locator at block zero and the boot archive immutable.
        if offset == 0
            || offset % cache::PAGE != 0
            || buf.is_empty()
            || buf.len() > self.checkpoint_transfer_size()
            || buf.len() % cache::PAGE != 0
            || offset
                .checked_add(buf.len())
                .is_none_or(|end| end > self.checkpoint_limit)
        {
            return Err(Errno::EROFS);
        }
        self.write_sectors(offset, buf.len(), &mut sequential(buf))?;
        Ok(buf.len())
    }

    fn read_buf_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        let capacity = self.capacity().ok_or(Errno::EIO)?;
        if offset.checked_add(buf.len()).ok_or(Errno::EOVERFLOW)? > capacity {
            return Err(Errno::EIO);
        }
        let mut done = 0;
        while done < buf.len() {
            let pos = offset + done;
            let within = pos % cache::PAGE;
            let base = pos - within;
            let page = self
                .cache
                .lock()
                .page(base, capacity, |data| {
                    self.driver.read_block(base / BLOCK_SIZE, data)
                })
                .ok_or(Errno::EIO)?;
            let n = (buf.len() - done).min(page.len() - within);
            buf[done..done + n].copy_from_slice(&page[within..within + n]);
            done += n;
        }
        Ok(done)
    }

    fn capacity(&self) -> Option<usize> {
        self.driver.sectors().checked_mul(BLOCK_SIZE)
    }

    fn read_direct_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        let size = self.capacity().ok_or(Errno::EIO)?;
        if offset.checked_add(buf.len()).is_none_or(|end| end > size) {
            return Err(Errno::EIO);
        }
        // A redo record starts with a 40-byte header. Read whole sectors
        // into kernel memory, then copy after releasing the device lock.
        // A fault in the caller's mapping may need this same AHCI device.
        let limit = self.driver.transfer_size();
        let span = (offset % BLOCK_SIZE + buf.len()).min(limit);
        let mut bounce = alloc::vec::Vec::new();
        let size = span.next_multiple_of(BLOCK_SIZE);
        bounce.try_reserve_exact(size).map_err(|_| Errno::ENOMEM)?;
        bounce.resize(size, 0);
        let mut done = 0;
        while done < buf.len() {
            let pos = offset + done;
            let head = pos % BLOCK_SIZE;
            let n = (buf.len() - done).min(limit - head);
            let size = (head + n).next_multiple_of(BLOCK_SIZE);
            if !self
                .driver
                .read_block(pos / BLOCK_SIZE, &mut bounce[..size])
            {
                return Err(Errno::EIO);
            }
            buf[done..done + n].copy_from_slice(&bounce[head..head + n]);
            done += n;
        }
        Ok(done)
    }

    fn write_buf_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        self.write_gather_at(offset, buf.len(), &mut sequential(buf))
    }

    fn write_gather_at(
        &self,
        offset: usize,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]),
    ) -> KResult<usize> {
        // This backend accepts only journal sectors in the reserved tail.
        let size = self.capacity().ok_or(Errno::EIO)?;
        if offset
            < size
                .checked_sub(crate::fs::apfs::JOURNAL_SIZE)
                .ok_or(Errno::EROFS)?
            || offset % BLOCK_SIZE != 0
            || len % BLOCK_SIZE != 0
            || offset.checked_add(len).is_none_or(|end| end > size)
        {
            return Err(Errno::EINVAL);
        }
        if len != 0 {
            self.write_sectors(offset, len, fill)?;
        }
        Ok(len)
    }

    fn sync(&self) -> KResult<()> {
        self.driver.flush().then_some(()).ok_or(Errno::EIO)
    }
}
