//! /dev/zero and /dev/full both read as a stream of zeroes.

use core::sync::atomic::Ordering;

use crate::error::{Errno, KResult};
use crate::vfs::{make_dev, FileType, Inode, Metadata, Timestamp};

use crate::fs::INODE_COUNT;

pub struct ZeroINode {
    pub id: u64,
    full: bool,
}

impl ZeroINode {
    pub fn new(full: bool) -> Self {
        Self {
            full,
            id: INODE_COUNT.fetch_add(1, Ordering::SeqCst),
        }
    }
}

impl Inode for ZeroINode {
    fn read(&self, offset: usize, buf: &mut [u8], _direct: bool) -> KResult<usize> {
        buf.fill(0);
        Ok(buf.len())
    }

    fn write(&self, offset: usize, buf: &[u8], _direct: bool) -> KResult<usize> {
        if self.full {
            Err(Errno::ENOSPC)
        } else {
            Ok(buf.len())
        }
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
            mode: 0o666,
            nlinks: 1,
            uid: 0,
            gid: 0,
            rdev: make_dev(1, if self.full { 7 } else { 5 }),
        })
    }

    fn update(&self, change: crate::vfs::Change<'_>) -> KResult<()> {
        change.resolve(self.metadata()?.permissions())?;
        Ok(())
    }
}
