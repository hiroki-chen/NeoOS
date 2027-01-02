//! The N1 wireless chip. So far this only starts its PCIe port. That happens
//! on request, when root writes "up" to /dev/n1, so that a problem with it
//! cannot keep the system from booting.
use super::{
    delay,
    n1::{self, Block, BLOCKS},
    power,
    smc::Failure,
};
use crate::{
    arch::mmio,
    fs::{devfs::DEV_FS, INODE_COUNT},
    function, kerror, kinfo,
};
use alloc::sync::Arc;
use core::{
    fmt::Arguments,
    sync::atomic::{AtomicBool, Ordering},
};
use rcore_fs::vfs::{make_rdev, FileType, FsError, INode, Metadata, PollStatus, Result, Timespec};

/// The blocks of the PCIe port.
struct Registers([usize; BLOCKS]);

// SAFETY of all accesses: init() requires mapped registers.
impl n1::Host for Registers {
    fn read(&self, block: Block, offset: usize) -> u32 {
        unsafe { mmio::read(self.0[block as usize] + offset) }
    }

    fn write(&self, block: Block, offset: usize, value: u32) {
        unsafe { mmio::write(self.0[block as usize] + offset, value) }
    }

    fn delay(&self, microseconds: u64) {
        delay(microseconds);
    }

    fn log(&self, text: Arguments) {
        kinfo!("n1: {text}");
    }
}

/// The file /dev/n1.
struct Switch {
    id: usize,
    port: Registers,
    used: AtomicBool,
}

impl Switch {
    fn bring_up(&self) -> core::result::Result<(), Failure> {
        if self.used.swap(true, Ordering::Relaxed) {
            return Err("this only works once, restart the Mac".into());
        }
        kinfo!("n1: connecting to the SMC");
        n1::bring_up(&self.port, power::open_smc()?)
    }
}

impl INode for Switch {
    fn read_at(&self, _offset: usize, _buf: &mut [u8]) -> Result<usize> {
        Ok(0)
    }

    fn write_at(&self, _offset: usize, buf: &[u8]) -> Result<usize> {
        if buf.trim_ascii() != b"up" {
            return Err(FsError::InvalidParam);
        }
        self.bring_up().map_err(|failure| {
            kerror!("n1: {failure}");
            FsError::DeviceError
        })?;
        Ok(buf.len())
    }

    fn poll(&self) -> Result<PollStatus> {
        Ok(PollStatus {
            read: true,
            write: true,
            error: false,
        })
    }

    fn as_any_ref(&self) -> &dyn core::any::Any {
        self
    }

    fn metadata(&self) -> Result<Metadata> {
        let time = Timespec { sec: 0, nsec: 0 };
        Ok(Metadata {
            dev: 1,
            inode: self.id,
            size: 0,
            blk_size: 0,
            blocks: 0,
            atime: time,
            mtime: time,
            ctime: time,
            type_: FileType::CharDevice,
            mode: 0o600,
            nlinks: 1,
            uid: 0,
            gid: 0,
            // The range for local use.
            rdev: make_rdev(240, 0),
        })
    }

    fn set_metadata(&self, _metadata: &Metadata) -> Result<()> {
        Ok(())
    }

    // A file that is open with O_SYNC needs these.
    fn sync_all(&self) -> Result<()> {
        Ok(())
    }

    fn sync_data(&self) -> Result<()> {
        Ok(())
    }
}

/// Create /dev/n1.
///
/// # Safety
/// `port` must be the mapped blocks of the N1's PCIe port.
pub unsafe fn init(port: [usize; BLOCKS]) {
    let switch = Switch {
        id: INODE_COUNT.fetch_add(1, Ordering::SeqCst) as usize,
        port: Registers(port),
        used: AtomicBool::new(false),
    };
    DEV_FS
        .add_extension("n1".into(), Arc::new(switch))
        .expect("/dev/n1 exists");
}
