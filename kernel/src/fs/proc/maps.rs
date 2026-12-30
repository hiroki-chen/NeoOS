//! Prints the memory mapping information of a given thread.

use core::any::Any;

use rcore_fs::vfs::{make_rdev, FileType, FsError, INode, Metadata, PollStatus, Result, Timespec};

use crate::{process::Process, sync::mutex::SpinLockNoInterrupt as Mutex};
use alloc::sync::{Arc, Weak};

pub struct Maps {
    target: Weak<Mutex<Process>>,
    inode: u64,
}

impl Maps {
    pub fn new(target: Weak<Mutex<Process>>, inode: u64) -> Self {
        Self { target, inode }
    }

    pub fn is_self(&self, caller: &Arc<Mutex<Process>>) -> bool {
        self.target.as_ptr() == Arc::as_ptr(caller)
    }
}

impl INode for Maps {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> Result<usize> {
        // Do not retarget an open descriptor when a PID is recycled.
        let proc = self.target.upgrade().ok_or(FsError::NoDevice)?;
        let vm = proc.lock().vm.clone();
        let content = vm.lock().get_maps().map_err(|_| FsError::NoDevice)?;
        let bytes = content.as_bytes().get(offset..).unwrap_or_default();
        let n = bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn write_at(&self, offset: usize, buf: &[u8]) -> Result<usize> {
        Err(FsError::NotFile)
    }

    fn poll(&self) -> Result<PollStatus> {
        Ok(PollStatus {
            read: false,
            write: false,
            error: false,
        })
    }

    fn set_metadata(&self, _metadata: &Metadata) -> Result<()> {
        Ok(())
    }

    fn metadata(&self) -> Result<Metadata> {
        Ok(Metadata {
            dev: super::PROC_ID,
            inode: self.inode as _,
            size: 0,
            blk_size: 1024,
            blocks: 0,
            atime: Timespec { sec: 0, nsec: 0 },
            mtime: Timespec { sec: 0, nsec: 0 },
            ctime: Timespec { sec: 0, nsec: 0 },
            type_: FileType::File,
            // r--r--r--
            mode: 0o444,
            nlinks: 0,
            uid: 0,
            gid: 0,
            rdev: make_rdev(0x5, 0x5),
        })
    }

    fn as_any_ref(&self) -> &dyn Any {
        self
    }
}
