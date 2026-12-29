//! Both device nodes use the boot-seeded kernel CSPRNG.
use core::{any::Any, sync::atomic::Ordering};

use rcore_fs::vfs::{make_rdev, FileType, INode, Metadata, PollStatus, Result, Timespec};

use crate::fs::INODE_COUNT;

pub struct Random {
    id: u64,
    minor: usize,
}

impl Random {
    pub fn new(minor: usize) -> Self {
        Self {
            id: INODE_COUNT.fetch_add(1, Ordering::SeqCst),
            minor,
        }
    }
}

impl INode for Random {
    fn read_at(&self, _offset: usize, buf: &mut [u8]) -> Result<usize> {
        crate::random::fill(buf);
        Ok(buf.len())
    }

    fn write_at(&self, _offset: usize, _buf: &[u8]) -> Result<usize> {
        Err(rcore_fs::vfs::FsError::NotSupported)
    }

    fn as_any_ref(&self) -> &dyn Any {
        self
    }

    fn poll(&self) -> Result<PollStatus> {
        Ok(PollStatus {
            read: true,
            write: false,
            error: false,
        })
    }

    /// stat /dev/random
    fn metadata(&self) -> Result<Metadata> {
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
            mode: 0o444,
            nlinks: 1,
            uid: 0,
            gid: 0,
            rdev: make_rdev(1, self.minor),
        })
    }

    fn set_metadata(&self, _metadata: &Metadata) -> Result<()> {
        Ok(())
    }
}
