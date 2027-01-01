//! The N1 wireless chip. So far this only starts its PCIe port. That happens
//! on request, when root writes "up" to /dev/n1, so that a problem with it
//! cannot keep the system from booting.
use super::{
    asc::Asc,
    n1::{self, Block, BLOCKS},
    now,
    smc::{self, Failure, Smc},
};
use crate::{
    arch::{interrupt::timer, mm, mmio},
    fs::{devfs::DEV_FS, INODE_COUNT},
    function, kerror, kinfo,
    sync::mutex::SpinLockNoInterrupt as Mutex,
};
use alloc::sync::Arc;
use core::{
    fmt::Arguments,
    ops::Range,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use rcore_fs::vfs::{make_rdev, FileType, FsError, INode, Metadata, PollStatus, Result, Timespec};
use spin::Once;

/// Stays open once it was needed.
static SMC: Once<Mutex<Smc<Controller>>> = Once::new();

/// The power line of the N1. The SMC takes its level in bit 0.
const POWER_KEY: &[u8; 4] = b"gP13";
const POWER_OFF: u32 = 0x80_0000;

fn delay(microseconds: u64) {
    let end = timer::monotonic() + Duration::from_micros(microseconds);
    while timer::monotonic() < end {
        core::hint::spin_loop();
    }
}

/// The SMC and the physical range of its memory.
struct Controller {
    asc: Asc,
    memory: Range<usize>,
}

impl smc::Host for Controller {
    type Mailbox = Asc;

    fn mailbox(&self) -> &Asc {
        &self.asc
    }

    fn now(&self) -> u64 {
        now()
    }

    fn delay(&self, microseconds: u64) {
        delay(microseconds);
    }

    fn store(&self, address: u64, value: u32) -> bool {
        let address = address as usize;
        if address % 4 != 0 || address < self.memory.start || address >= self.memory.end {
            return false;
        }
        // SAFETY: init() requires that this range is mapped.
        unsafe { mmio::write(mm::phys_to_virt(address), value) };
        true
    }
}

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
    smc: [usize; 2],
    memory: Range<usize>,
    port: Registers,
    used: AtomicBool,
}

impl Switch {
    fn bring_up(&self) -> core::result::Result<(), Failure> {
        if self.used.swap(true, Ordering::Relaxed) {
            return Err("this only works once, restart the Mac".into());
        }
        kinfo!("n1: connecting to the SMC");
        let [cpu, mailbox] = self.smc;
        let controller = Controller {
            // SAFETY: init() requires this, and the flag above makes this
            // the only user.
            asc: unsafe { Asc::new(cpu, mailbox) },
            memory: self.memory.clone(),
        };
        let smc = Smc::open(controller)?;
        let smc = SMC.call_once(|| Mutex::new(smc));
        n1::bring_up(&self.port, |on| {
            smc.lock().write(POWER_KEY, POWER_OFF | on as u32)
        })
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
}

/// Create /dev/n1.
///
/// # Safety
/// `smc` must be the mapped CPU control and mailbox of the SMC, `memory` the
/// physical range of its memory, which is mapped as well, and `port` the
/// mapped blocks of the N1's PCIe port.
pub unsafe fn init(smc: [usize; 2], memory: Range<usize>, port: [usize; BLOCKS]) {
    let switch = Switch {
        id: INODE_COUNT.fetch_add(1, Ordering::SeqCst) as usize,
        smc,
        memory,
        port: Registers(port),
        used: AtomicBool::new(false),
    };
    DEV_FS
        .add_extension("n1".into(), Arc::new(switch))
        .expect("/dev/n1 exists");
}

/// Nobody waits for messages from the SMC between requests.
pub(super) fn poll() {
    if let Some(smc) = SMC.get() {
        smc.lock().idle();
    }
}
