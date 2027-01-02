//! Both device nodes use the boot-seeded kernel CSPRNG.
use core::sync::atomic::Ordering;

use crate::error::KResult;
use crate::vfs::{make_dev, FileType, Inode, Metadata, Timestamp};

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

impl Inode for Random {
    fn read(&self, _offset: usize, buf: &mut [u8], _direct: bool) -> KResult<usize> {
        crate::random::fill(buf);
        Ok(buf.len())
    }

    fn open(&self, _: &mut crate::fs::file::OpenContext) -> KResult<crate::fs::file::OpenFile> {
        Ok(crate::fs::file::OpenFile::regular(true, false))
    }

    /// stat /dev/random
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
            mode: 0o444,
            nlinks: 1,
            uid: 0,
            gid: 0,
            rdev: make_dev(1, self.minor),
        })
    }

    fn update(&self, change: crate::vfs::Change<'_>) -> KResult<()> {
        change.resolve(self.metadata()?.permissions())?;
        Ok(())
    }
}
