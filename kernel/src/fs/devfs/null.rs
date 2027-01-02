//!  A sink like `/dev/null` is a destination for data that is discarded and not used. In programming, it's often
//! used to discard unwanted output or errors.

use core::sync::atomic::Ordering;

use crate::error::KResult;
use crate::vfs::{make_dev, FileType, Inode, Metadata, Timestamp};

use crate::fs::INODE_COUNT;

pub struct NullINode {
    /// The inode id.
    pub id: u64,
}

impl NullINode {
    pub fn new() -> Self {
        Self {
            id: INODE_COUNT.fetch_add(1, Ordering::SeqCst),
        }
    }
}

impl Inode for NullINode {
    fn read(&self, offset: usize, buf: &mut [u8], _direct: bool) -> KResult<usize> {
        Ok(0)
    }

    fn write(&self, offset: usize, buf: &[u8], _direct: bool) -> KResult<usize> {
        Ok(buf.len())
    }

    fn open(&self, _: &mut crate::fs::file::OpenContext) -> KResult<crate::fs::file::OpenFile> {
        Ok(crate::fs::file::OpenFile::regular(false, true))
    }

    fn metadata(&self) -> KResult<Metadata> {
        Ok(Metadata {
            dev: super::DEVICE_ID,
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
            rdev: make_dev(1, 3),
        })
    }

    fn update(&self, change: crate::vfs::Change<'_>) -> KResult<()> {
        change.resolve(self.metadata()?.permissions())?;
        Ok(())
    }
}
