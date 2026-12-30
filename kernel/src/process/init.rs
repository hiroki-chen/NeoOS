//! Immutable backing for the embedded user programs, including lazy faults.
use rcore_fs::vfs::{FileType, FsError, INode, Metadata, PollStatus, Result, Timespec};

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

impl INode for Embedded {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> Result<usize> {
        let data = self.bytes().get(offset..).unwrap_or_default();
        let n = buf.len().min(data.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }

    fn write_at(&self, _: usize, _: &[u8]) -> Result<usize> {
        Err(FsError::NotSupported)
    }

    fn poll(&self) -> Result<PollStatus> {
        Ok(PollStatus {
            read: true,
            write: false,
            error: false,
        })
    }

    fn as_any_ref(&self) -> &dyn core::any::Any {
        self
    }

    fn metadata(&self) -> Result<Metadata> {
        let time = Timespec { sec: 0, nsec: 0 };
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
