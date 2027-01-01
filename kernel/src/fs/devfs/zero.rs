//! /dev/zero and /dev/full both read as a stream of zeroes.

use core::sync::atomic::Ordering;

use rcore_fs::vfs::{make_rdev, FileType, INode, Metadata, Timespec};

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

impl INode for ZeroINode {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> rcore_fs::vfs::Result<usize> {
        buf.fill(0);
        Ok(buf.len())
    }

    fn write_at(&self, offset: usize, buf: &[u8]) -> rcore_fs::vfs::Result<usize> {
        if self.full {
            Err(rcore_fs::vfs::FsError::NoDeviceSpace)
        } else {
            Ok(buf.len())
        }
    }

    fn poll(&self) -> rcore_fs::vfs::Result<rcore_fs::vfs::PollStatus> {
        Ok(rcore_fs::vfs::PollStatus {
            read: true,
            write: true,
            error: false,
        })
    }

    fn as_any_ref(&self) -> &dyn core::any::Any {
        self
    }

    fn metadata(&self) -> rcore_fs::vfs::Result<Metadata> {
        Ok(Metadata {
            dev: 1,
            inode: self.id as usize,
            size: 0,
            blk_size: 0,
            blocks: 0,
            atime: Timespec { sec: 0, nsec: 0 },
            mtime: Timespec { sec: 0, nsec: 0 },
            ctime: Timespec { sec: 0, nsec: 0 },
            type_: FileType::CharDevice,
            mode: 0o666,
            nlinks: 1,
            uid: 0,
            gid: 0,
            rdev: make_rdev(1, if self.full { 7 } else { 5 }),
        })
    }

    fn set_metadata(&self, _metadata: &Metadata) -> rcore_fs::vfs::Result<()> {
        Ok(())
    }
}
