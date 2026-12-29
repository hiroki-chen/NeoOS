//! This module implements block-like drivers.

use alloc::sync::Arc;
use log::debug;
use rcore_fs::dev::{self, BlockDevice, DevError};

use crate::{
    error::{Errno, KResult},
    memory::{allocate_frame_contiguous, deallocate_frame, phys_to_virt, virt_to_phys},
    sync::mutex::SpinLock as Mutex,
};

#[cfg(feature = "apfs")]
use crate::fs::apfs::Device;

use super::{
    isomorphic_drivers::{
        block::ahci::{AHCI, BLOCK_SIZE},
        provider::Provider,
    },
    Driver, Type, AHCI_UUID, BLOCK_DRIVERS, DRIVERS,
};

pub trait BlockDriver: Driver {
    fn sectors(&self) -> usize;
    fn flush(&self) -> bool;
    /// Read block.
    fn read_block(&self, _bid: usize, _buf: &mut [u8]) -> bool {
        panic!("read_block(): Not a driver");
    }

    /// Write block.
    fn write_block(&self, _bid: usize, _buf: &[u8]) -> bool {
        panic!("write_block(): Not a driver");
    }
}

struct AhciProvider;

impl Provider for AhciProvider {
    const PAGE_SIZE: usize = 0x1000;

    fn alloc_dma(size: usize) -> (usize, usize) {
        let page_num = size / Self::PAGE_SIZE;
        let phys_addr = match allocate_frame_contiguous(page_num, 0) {
            Ok(addr) => addr,
            Err(errno) => panic!(" cannot allocate dma. Errno: {:?}", errno),
        }
        .as_u64();

        (phys_to_virt(phys_addr) as usize, phys_addr as usize)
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
    fn sectors(&self) -> usize {
        self.inner.lock().sectors
    }
    fn flush(&self) -> bool {
        self.inner.lock().flush()
    }
    fn read_block(&self, bid: usize, buf: &mut [u8]) -> bool {
        let bytes = self.inner.lock().read_block(bid, buf);
        bytes != 0
    }

    fn write_block(&self, bid: usize, buf: &[u8]) -> bool {
        let bytes = match buf.len() {
            0..BLOCK_SIZE => 0,
            _ => self.inner.lock().write_block(bid, buf),
        };

        bytes != 0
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
}

impl BlockDriverWrapper {
    pub fn new(driver: Arc<dyn BlockDriver>) -> Self {
        let wrapper = Self {
            driver,
            #[cfg(feature = "apfs")]
            checkpoint_limit: 0,
        };
        #[cfg(all(feature = "apfs", feature = "mount_apfs", feature = "apfs_write"))]
        let wrapper = Self {
            checkpoint_limit: wrapper.checkpoint_limit().unwrap_or(0),
            ..wrapper
        };
        wrapper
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
        if block_size != AhciProvider::PAGE_SIZE || end != 400 * 1024 * 1024 {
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
    fn supports_checkpoints(&self) -> bool {
        self.checkpoint_limit > 0
    }

    fn write_checkpoint_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        // Keep the recovery locator at block zero and the boot archive immutable.
        if offset == 0
            || offset % AhciProvider::PAGE_SIZE != 0
            || buf.len() != AhciProvider::PAGE_SIZE
            || offset
                .checked_add(buf.len())
                .is_none_or(|end| end > self.checkpoint_limit)
        {
            return Err(Errno::EROFS);
        }
        if !self.driver.write_block(offset / BLOCK_SIZE, buf) {
            return Err(Errno::EIO);
        }
        Ok(buf.len())
    }

    fn read_buf_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        offset.checked_add(buf.len()).ok_or(Errno::EOVERFLOW)?;
        let mut done = 0;
        // One DMA page per command, including partial first and last sectors.
        let mut bounce =
            alloc::vec![0; buf.len().min(AhciProvider::PAGE_SIZE).next_multiple_of(BLOCK_SIZE)];
        while done < buf.len() {
            let pos = offset + done;
            let within = pos % BLOCK_SIZE;
            let n = (buf.len() - done).min(bounce.len() - within);
            let transfer = (within + n).next_multiple_of(BLOCK_SIZE);
            // Only touch the caller's pages after dropping the AHCI lock.
            // A page fault in a file-backed mapping can itself need this disk.
            if !self
                .driver
                .read_block(pos / BLOCK_SIZE, &mut bounce[..transfer])
            {
                return Err(Errno::EIO);
            }
            buf[done..done + n].copy_from_slice(&bounce[within..within + n]);
            done += n;
        }
        Ok(done)
    }

    fn capacity(&self) -> Option<usize> {
        self.driver.sectors().checked_mul(BLOCK_SIZE)
    }

    fn write_buf_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        // This backend accepts only journal sectors in the reserved tail.
        let size = self.capacity().ok_or(Errno::EIO)?;
        if offset
            < size
                .checked_sub(crate::fs::apfs::JOURNAL_SIZE)
                .ok_or(Errno::EROFS)?
            || offset % BLOCK_SIZE != 0
            || buf.len() % BLOCK_SIZE != 0
            || offset.checked_add(buf.len()).is_none_or(|end| end > size)
        {
            return Err(Errno::EINVAL);
        }
        let mut block = offset / BLOCK_SIZE;
        for data in buf.chunks(AhciProvider::PAGE_SIZE) {
            if !self.driver.write_block(block, data) {
                return Err(Errno::EIO);
            }
            block += data.len() / BLOCK_SIZE;
        }
        Ok(buf.len())
    }

    fn sync(&self) -> KResult<()> {
        self.driver.flush().then_some(()).ok_or(Errno::EIO)
    }
}
