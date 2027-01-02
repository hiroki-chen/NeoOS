//! This module implements block-like drivers.

use alloc::sync::Arc;
use log::debug;

use crate::{
    error::{Errno, KResult},
    memory::{allocate_frame_contiguous, deallocate_frame, phys_to_virt, virt_to_phys},
    sync::mutex::SpinLock as Mutex,
};

use super::isomorphic_drivers::block::ahci::BLOCK_SIZE;
#[cfg(feature = "apfs")]
use crate::fs::apfs::Device;
#[cfg(feature = "apfs")]
mod cache;
#[cfg(feature = "apfs")]
pub use cache::CachedPage;
#[cfg(feature = "apfs")]
const _: () = assert!(cache::READ_AHEAD <= AHCI::<AhciProvider>::MIN_TRANSFER);

use super::{
    isomorphic_drivers::{
        block::{ahci::AHCI, sequential},
        provider::Provider,
    },
    Driver, Type, AHCI_UUID, BLOCK_DRIVERS, DRIVERS,
};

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

struct AhciProvider;

impl Provider for AhciProvider {
    const PAGE_SIZE: usize = 0x1000;

    fn alloc_dma(size: usize) -> (usize, usize) {
        Self::try_alloc_dma(size).expect("cannot allocate AHCI DMA buffer")
    }

    fn try_alloc_dma(size: usize) -> Option<(usize, usize)> {
        let page_num = size / Self::PAGE_SIZE;
        // Power-of-two alignment also keeps a transfer from crossing a
        // 4 GiB physical boundary. Try a smaller buffer on fragmentation.
        let align = page_num.trailing_zeros() as usize;
        let phys_addr = allocate_frame_contiguous(page_num, align).ok()?.as_u64();
        Some((phys_to_virt(phys_addr) as usize, phys_addr as usize))
    }

    fn dealloc_dma(vaddr: usize, size: usize) {
        let phys_addr = virt_to_phys(vaddr as u64);
        let page_num = size / Self::PAGE_SIZE;

        for i in 0..page_num {
            if let Err(errno) = deallocate_frame(phys_addr + (i * Self::PAGE_SIZE) as u64) {
                panic!(
                    "failed to deallocate memory at {:#x}. Errno: {:?}",
                    vaddr, errno
                );
            }
        }
    }
}

pub struct AhciDriver {
    inner: Mutex<AHCI<AhciProvider>>,
    stats: Mutex<DiskStats>,
}

impl Driver for AhciDriver {
    fn dispatch(&self, _irq: Option<u64>) -> bool {
        false
    }

    fn ty(&self) -> Type {
        Type::Block
    }

    fn uuid(&self) -> &'static str {
        AHCI_UUID
    }
}

impl BlockDriver for AhciDriver {
    fn statistics(&self) -> DiskStats {
        *self.stats.lock()
    }
    fn transfer_size(&self) -> usize {
        self.inner.lock().transfer_size()
    }
    fn sectors(&self) -> usize {
        self.inner.lock().sectors
    }
    fn flush(&self) -> bool {
        self.inner.lock().flush()
    }
    fn read_block(&self, bid: usize, buf: &mut [u8]) -> bool {
        let bytes = self.inner.lock().read_block(bid, buf);
        if bytes != 0 {
            crate::process::usage::disk_read(bytes);
            let mut stats = self.stats.lock();
            stats.reads += 1;
            stats.read_sectors += (bytes / BLOCK_SIZE) as u64;
        }
        bytes != 0
    }

    fn write_block_with(&self, bid: usize, len: usize, fill: &mut dyn FnMut(&mut [u8])) -> bool {
        if !self.inner.lock().write_block_with(bid, len, fill) {
            return false;
        }
        crate::process::usage::disk_write(len);
        let mut stats = self.stats.lock();
        stats.writes += 1;
        stats.written_sectors += (len / BLOCK_SIZE) as u64;
        true
    }
}

pub fn init_ahci(header: usize, size: usize) -> KResult<Arc<AhciDriver>> {
    debug!(
        "init_ahci(): initializing AHCI at {:#x} with size {:#x}",
        header, size
    );

    match AHCI::new(header, size) {
        Some(ahci) => {
            let ahci = Arc::new(AhciDriver {
                inner: Mutex::new(ahci),
                stats: Mutex::new(DiskStats::default()),
            });
            DRIVERS.write().push(ahci.clone());
            BLOCK_DRIVERS.write().push(ahci.clone());

            Ok(ahci)
        }
        // No device!
        None => Err(Errno::EACCES),
    }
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
        if block_size != AhciProvider::PAGE_SIZE
            || !(400 * 1024 * 1024..=crate::fs::apfs::MAX_CONTAINER).contains(&end)
        {
            return None;
        }
        crate::fs::apfs::journal_start(self, end).ok()??;
        Some(end)
    }
}

#[cfg(feature = "sfs")]
impl crate::fs::sfs::Device for BlockDriverWrapper {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        let mut scratch = [0; BLOCK_SIZE];
        let mut done = 0;
        while done < buf.len() {
            let pos = offset + done;
            let at = pos % BLOCK_SIZE;
            let n = (buf.len() - done).min(BLOCK_SIZE - at);
            let dst = &mut buf[done..done + n];
            let sector = if n == BLOCK_SIZE {
                &mut *dst
            } else {
                &mut scratch[..]
            };
            if !self.driver.read_block(pos / BLOCK_SIZE, sector) {
                return Err(Errno::EIO);
            }
            if n != BLOCK_SIZE {
                dst.copy_from_slice(&scratch[at..at + n]);
            }
            done += n;
        }
        Ok(done)
    }

    fn write_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        let mut scratch = [0; BLOCK_SIZE];
        let mut done = 0;
        while done < buf.len() {
            let pos = offset + done;
            let at = pos % BLOCK_SIZE;
            let n = (buf.len() - done).min(BLOCK_SIZE - at);
            let src = &buf[done..done + n];
            let sector = if n == BLOCK_SIZE {
                src
            } else {
                if !self.driver.read_block(pos / BLOCK_SIZE, &mut scratch) {
                    return Err(Errno::EIO);
                }
                scratch[at..at + n].copy_from_slice(src);
                &scratch[..]
            };
            if !self.driver.write_block(pos / BLOCK_SIZE, sector) {
                return Err(Errno::EIO);
            }
            done += n;
        }
        Ok(done)
    }

    fn sync(&self) -> KResult<()> {
        self.driver.flush().then_some(()).ok_or(Errno::EIO)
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
        if offset % AhciProvider::PAGE_SIZE != 0
            || buf.is_empty()
            || buf.len() > self.checkpoint_transfer_size()
            || buf.len() % AhciProvider::PAGE_SIZE != 0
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
            || offset % AhciProvider::PAGE_SIZE != 0
            || buf.is_empty()
            || buf.len() > self.checkpoint_transfer_size()
            || buf.len() % AhciProvider::PAGE_SIZE != 0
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
