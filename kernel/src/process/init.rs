//! Read-only backing for the embedded user-mode init ELF, including lazy faults.
use rcore_fs::vfs::{FileType, FsError, INode, Metadata, PollStatus, Result, Timespec};

const ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/init"));

pub struct Init;

impl INode for Init {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> Result<usize> {
        let data = ELF.get(offset..).unwrap_or_default();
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
            dev: 0,
            inode: 0,
            size: ELF.len(),
            blk_size: crate::arch::PAGE_SIZE,
            blocks: ELF.len().div_ceil(512),
            atime: time,
            mtime: time,
            ctime: time,
            type_: FileType::File,
            mode: 0o555,
            nlinks: 1,
            uid: 0,
            gid: 0,
            rdev: 0,
        })
    }
}
