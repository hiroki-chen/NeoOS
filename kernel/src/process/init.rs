//! Immutable backing for the embedded user programs, including lazy faults.
use crate::error::KResult;
use crate::vfs::{FileType, Inode, Metadata, Timestamp};

#[derive(Clone, Copy)]
pub(crate) enum Embedded {
    Init,
    Auth,
    Launcher,
}

impl Embedded {
    fn bytes(&self) -> &'static [u8] {
        match self {
            Self::Init => include_bytes!(env!("CARGO_BIN_FILE_NEOOS_USERSPACE_init")),
            Self::Launcher => include_bytes!(env!("CARGO_BIN_FILE_NEOOS_USERSPACE_launcher")),
            Self::Auth => include_bytes!(env!("CARGO_BIN_FILE_NEOOS_USERSPACE_auth")),
        }
    }
}

impl Inode for Embedded {
    fn read(&self, offset: usize, buf: &mut [u8], _direct: bool) -> KResult<usize> {
        let data = self.bytes().get(offset..).unwrap_or_default();
        let n = buf.len().min(data.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }

    fn open(&self, _: &mut crate::fs::file::OpenContext) -> KResult<crate::fs::file::OpenFile> {
        Ok(crate::fs::file::OpenFile::regular(true, false))
    }

    fn metadata(&self) -> KResult<Metadata> {
        let time = Timestamp { sec: 0, nsec: 0 };
        Ok(Metadata {
            dev: crate::fs::proc::SYS_ID,
            inode: usize::MAX - *self as usize,
            size: self.bytes().len(),
            blk_size: crate::arch::PAGE_SIZE,
            blocks: self.bytes().len().div_ceil(512),
            atime: time,
            mtime: time,
            ctime: time,
            type_: FileType::File,
            mode: if matches!(self, Self::Auth) {
                0o4555
            } else {
                0o555
            },
            nlinks: 1,
            uid: 0,
            gid: 0,
            rdev: 0,
        })
    }
}
