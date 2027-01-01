//! SATA disks behind an AHCI controller.
use alloc::sync::Arc;
use log::debug;

use crate::{
    error::{Errno, KResult},
    memory::{allocate_frame_contiguous, deallocate_frame, phys_to_virt, virt_to_phys},
    sync::mutex::SpinLock as Mutex,
};

use super::{
    block::{BlockDriver, DiskStats},
    isomorphic_drivers::{
        block::ahci::{AHCI, BLOCK_SIZE},
        provider::Provider,
    },
    Driver, Type, AHCI_UUID, BLOCK_DRIVERS, DRIVERS,
};

#[cfg(feature = "apfs")]
const _: () = assert!(super::block::cache::READ_AHEAD <= AHCI::<AhciProvider>::MIN_TRANSFER);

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
