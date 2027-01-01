//! Read-only boot volume that the loader left in RAM.
use crate::arch::mm;
use fdt::Fdt;
use rcore_fs::dev::{DevError, Device, Result};

pub struct RamDisk(&'static [u8]);

impl RamDisk {
    /// The Linux boot protocol passes the range in /chosen.
    pub fn probe(tree: &Fdt) -> Option<Self> {
        let chosen = tree.find_node("/chosen")?;
        let number = |name| chosen.property(name)?.as_usize();
        let (start, end) = (number("linux,initrd-start")?, number("linux,initrd-end")?);
        (start < end).then_some(())?;
        mm::loaded(start..end).map(Self)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl Device for RamDisk {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> Result<usize> {
        let end = offset.checked_add(buf.len()).ok_or(DevError)?;
        buf.copy_from_slice(self.0.get(offset..end).ok_or(DevError)?);
        Ok(buf.len())
    }

    fn write_at(&self, _: usize, _: &[u8]) -> Result<usize> {
        Err(DevError)
    }

    fn sync(&self) -> Result<()> {
        Ok(())
    }
}
