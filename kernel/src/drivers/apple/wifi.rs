//! The N1 wireless chip. It starts on request, when root writes "up" to
//! /dev/n1, so that a problem with it cannot keep the system from booting. A
//! task then waits for its firmware and serves the radio.
use super::{
    delay,
    ipc::{self, Area},
    loader::{self, Progress},
    n1::{self, Block, Host, BLOCKS},
    now, power,
    radio::Radio,
    smc::Failure,
    wlan::Interface,
};
use crate::{
    arch::{cpu::cpu_id, interrupt::timer, mm, mmio, PAGE_SIZE},
    fs::{devfs::DEV_FS, INODE_COUNT, ROOT_INODE},
    function, kerror, kinfo, kwarn,
    memory::{allocate_frame_contiguous, deallocate_frame},
    process::{poller, scheduler::SCHEDULER},
    random,
};
use alloc::sync::Arc;
use core::{
    fmt::Arguments,
    future::Future,
    mem, slice,
    sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
    time::Duration,
};
use rcore_fs::vfs::{make_rdev, FileType, FsError, INode, Metadata, PollStatus, Result, Timespec};
use spin::Once;

/// The first register range that is not part of the Mac but of the N1.
pub const PCIE: usize = Block::Chip as usize;
/// The size of this range, which has the registers of three functions.
pub const SIZE: usize = 3 << 16;

/// cargo xtask firmware puts it there.
const FIRMWARE: &str = "/lib/firmware/apple/centauri/j716s-ftab.bin";

/// Milliseconds until the N1 must have its firmware.
const DOWNLOAD: u64 = 20_000;
/// Milliseconds between two looks at the rings of the radio.
const INTERVAL: u64 = 10;

static SWITCH: Once<Arc<Switch>> = Once::new();

/// Contiguous memory for the firmware and what the chip needs to find it.
struct Memory {
    physical: usize,
    pages: usize,
    /// The size of the file.
    size: usize,
}

impl Memory {
    /// Load the firmware, or nothing if the system does not have it.
    fn load() -> core::result::Result<Option<Self>, Failure> {
        let Ok(file) = ROOT_INODE.lookup(FIRMWARE) else {
            return Ok(None);
        };
        let size = file.metadata().map_err(|_| "no size of the firmware")?.size;
        let pages = loader::memory_size(size)? / PAGE_SIZE;
        let frame = allocate_frame_contiguous(pages, 0);
        let physical = frame.map_err(|_| "no memory for the firmware")?.as_u64() as usize;
        let mut memory = Self {
            physical,
            pages,
            size,
        };
        memory.words().fill(0);
        // SAFETY: The file lies within the words, which have no padding.
        let (_, bytes, _) = unsafe { memory.words().align_to_mut::<u8>() };
        let target = &mut bytes[loader::FILE..][..size];
        if file.read_at(0, target) != Ok(size) {
            return Err("cannot read the firmware".into());
        }
        loader::check_file(target)?;
        Ok(Some(memory))
    }

    fn words(&mut self) -> &mut [u64] {
        let start = mm::phys_to_virt(self.physical) as *mut u64;
        // SAFETY: These pages are ours, and they are in the direct map.
        unsafe { slice::from_raw_parts_mut(start, self.pages * PAGE_SIZE / 8) }
    }

    /// Give up this memory, because from now on the chip can use it.
    fn share(self) -> &'static [AtomicU16] {
        let start = mm::phys_to_virt(self.physical) as *const AtomicU16;
        let count = self.pages * PAGE_SIZE / 2;
        mem::forget(self);
        // SAFETY: Nobody else refers to these pages, and they stay allocated.
        unsafe { slice::from_raw_parts(start, count) }
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        for page in 0..self.pages {
            let _ = deallocate_frame((self.physical + page * PAGE_SIZE) as u64);
        }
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

    fn sleep(&self, milliseconds: u64) -> impl Future<Output = ()> + Send {
        let end = timer::monotonic() + Duration::from_millis(milliseconds);
        async move {
            poller::wait(Some(end), |_| None::<()>).await;
        }
    }

    fn sync(&self) {
        mmio::sync();
    }

    fn log(&self, text: Arguments) {
        kinfo!("n1: {text}");
    }
}

/// The file /dev/n1.
struct Switch {
    id: usize,
    port: Registers,
    /// The MAC address.
    address: [u8; 6],
    used: AtomicBool,
}

impl Switch {
    fn bring_up(&'static self) -> core::result::Result<(), Failure> {
        // The chip only gets one attempt, but the file can still change.
        let memory = Memory::load()?;
        if self.used.swap(true, Ordering::Relaxed) {
            return Err("this only works once, restart the Mac".into());
        }
        kinfo!("n1: connecting to the SMC");
        n1::bring_up(&self.port, power::open_smc()?)?;
        let Some(mut memory) = memory else {
            kinfo!("n1: there is no {FIRMWARE}");
            return Ok(());
        };
        kinfo!("n1: loading {} KiB of firmware", memory.size >> 10);
        let (physical, size) = (memory.physical as u64, memory.size);
        let result = loader::start(&self.port, memory.words(), physical, size);
        let memory = memory.share();
        result?;
        let task = async move {
            if let Err(failure) = self.run(loader::split(memory, size), physical).await {
                kerror!("n1: {failure}");
            }
        };
        SCHEDULER.spawn(task, Arc::new(AtomicUsize::new(cpu_id())), None);
        Ok(())
    }

    /// Everything after the start of the download. This only ends if something
    /// fails.
    async fn run(&self, memory: [Area; 3], physical: u64) -> core::result::Result<(), Failure> {
        let (mut progress, end) = (Progress::default(), now() + DOWNLOAD);
        while !progress.poll(&self.port, now() >= end)? {
            self.port.sleep(INTERVAL).await;
        }
        kinfo!("n1: the firmware is loaded, starting the link again");
        n1::restart_link(&self.port)?;
        loader::reconnect(&self.port, physical).await?;
        let result = self.serve(memory).await;
        ipc::report(&self.port);
        result
    }

    async fn serve(&self, memory: [Area; 3]) -> core::result::Result<(), Failure> {
        let firmware = ipc::start(&self.port, memory).await?;
        let interface = Interface::register(self.address);
        let mut radio = Radio::start(firmware, &self.address).await?;
        kinfo!("n1: the radio is ready");
        interface.set_up(true);
        loop {
            if let Err(failure) = radio.poll() {
                interface.set_up(false);
                return Err(failure);
            }
            self.port.sleep(INTERVAL).await;
        }
    }
}

/// An address that no manufacturer has assigned.
fn random_address() -> [u8; 6] {
    kwarn!("n1: no MAC address in the device tree, using a random one");
    let mut address = [0; 6];
    address.copy_from_slice(&random::next_u64().to_le_bytes()[..6]);
    address[0] = address[0] & !1 | 2;
    address
}

impl INode for Switch {
    fn read_at(&self, _offset: usize, _buf: &mut [u8]) -> Result<usize> {
        Ok(0)
    }

    fn write_at(&self, _offset: usize, buf: &[u8]) -> Result<usize> {
        if buf.trim_ascii() != b"up" {
            return Err(FsError::InvalidParam);
        }
        let switch = SWITCH.get().ok_or(FsError::DeviceError)?;
        switch.bring_up().map_err(|failure| {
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
pub unsafe fn init(port: [usize; BLOCKS], address: Option<[u8; 6]>) {
    let switch = SWITCH.call_once(|| {
        Arc::new(Switch {
            id: INODE_COUNT.fetch_add(1, Ordering::SeqCst) as usize,
            port: Registers(port),
            address: address.unwrap_or_else(random_address),
            used: AtomicBool::new(false),
        })
    });
    DEV_FS
        .add_extension("n1".into(), switch.clone())
        .expect("/dev/n1 exists");
}
