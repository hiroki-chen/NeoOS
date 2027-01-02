//! /dev/ttyS*

use core::sync::atomic::Ordering;

use crate::error::KResult;
use crate::vfs::{make_dev, FileType, Inode, Metadata, Timestamp};
use alloc::{format, string::String, sync::Arc, vec::Vec};

use crate::{
    drivers::{serial::SerialDriver, SERIAL_DRIVERS},
    fs::INODE_COUNT,
};

pub struct SerialINode {
    id: u64,
    serial_driver: Arc<dyn SerialDriver>,
}

impl SerialINode {
    pub fn get_all_device_inodes() -> Vec<(String, Arc<dyn Inode>)> {
        SERIAL_DRIVERS
            .read()
            .iter()
            .cloned()
            .enumerate()
            .map(|(idx, driver)| {
                // Need an explicit type annotation.
                let inode: Arc<dyn Inode> = Arc::new(Self {
                    id: INODE_COUNT.fetch_add(1, Ordering::SeqCst),
                    serial_driver: driver,
                });

                (format!("ttyS{}", idx), inode)
            })
            .collect()
    }
}

impl Inode for SerialINode {
    fn read(&self, offset: usize, buf: &mut [u8], _direct: bool) -> KResult<usize> {
        let mut read_bytes = 0;
        buf.iter_mut().for_each(|b| {
            *b = self.serial_driver.read();
            read_bytes += 1;
        });

        Ok(read_bytes)
    }

    fn write(&self, offset: usize, buf: &[u8], _direct: bool) -> KResult<usize> {
        self.serial_driver.write(buf);
        Ok(buf.len())
    }

    fn metadata(&self) -> KResult<Metadata> {
        Ok(Metadata {
            dev: 1,
            inode: self.id as usize,
            size: 0,
            blk_size: 0,
            blocks: 0,
            atime: Timestamp { sec: 0, nsec: 0 },
            mtime: Timestamp { sec: 0, nsec: 0 },
            ctime: Timestamp { sec: 0, nsec: 0 },
            type_: FileType::CharDevice,
            mode: 0o600,
            nlinks: 1,
            uid: 0,
            gid: 0,
            rdev: make_dev(4, self.id as _),
        })
    }

    fn update(&self, change: crate::vfs::Change<'_>) -> KResult<()> {
        change.resolve(self.metadata()?.permissions())?;
        Ok(())
    }
}
