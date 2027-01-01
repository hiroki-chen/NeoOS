//! The read-only boot volume that the loader left in RAM.
use crate::{
    arch::mm,
    drivers::{
        block::{BlockDriver, DiskStats},
        Driver, Type, BLOCK_DRIVERS, DRIVERS,
    },
};
use alloc::sync::Arc;
use fdt::Fdt;

const SECTOR: usize = 512;

struct RamDisk(&'static [u8]);

pub fn probe(tree: &Fdt) -> Option<()> {
    let range = mm::initrd(tree)?;
    let disk = Arc::new(RamDisk(mm::loaded(range)?));
    kinfo!("RAM disk: {} KiB", disk.0.len() >> 10);
    DRIVERS.write().push(disk.clone());
    BLOCK_DRIVERS.write().push(disk);
    Some(())
}

impl Driver for RamDisk {
    fn dispatch(&self, _irq: Option<u64>) -> bool {
        false
    }

    fn ty(&self) -> Type {
        Type::Block
    }

    fn uuid(&self) -> &'static str {
        "caa66da5-6ec7-4adc-9a91-943eb9e89c03"
    }
}

impl BlockDriver for RamDisk {
    fn statistics(&self) -> DiskStats {
        DiskStats::default()
    }

    fn sectors(&self) -> usize {
        self.0.len() / SECTOR
    }

    fn transfer_size(&self) -> usize {
        128 << 10
    }

    fn flush(&self) -> bool {
        true
    }

    fn read_block(&self, sector: usize, buf: &mut [u8]) -> bool {
        let data = sector
            .checked_mul(SECTOR)
            .and_then(|start| self.0.get(start..start.checked_add(buf.len())?));
        data.map(|data| buf.copy_from_slice(data)).is_some()
    }

    fn write_block_with(&self, _: usize, _: usize, _: &mut dyn FnMut(&mut [u8])) -> bool {
        false
    }
}
