//! QEMU virt, one CPU, coherent VirtIO-MMIO, no IOMMU.
use super::gic;
use crate::arch::{halt, init, irq, mm, mmio, print, timer};
use crate::sfs::SimpleFileSystem;
use alloc::{
    alloc::{alloc_zeroed, dealloc, Layout},
    sync::Arc,
};
use core::{
    arch::asm,
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use fdt::Fdt;
use rcore_fs::{
    dev::{self, DevError, Device},
    vfs::FileSystem,
};
use spin::Mutex;
use virtio_drivers::{
    device::blk::VirtIOBlk,
    transport::{mmio::MmioTransport, DeviceType, Transport},
    BufferDirection, Hal, PhysAddr, PAGE_SIZE,
};

pub const NAME: &str = "aarch64 (QEMU virt)";
// Kernel address of the PL011, or zero before init_console().
static UART: AtomicUsize = AtomicUsize::new(0);
static SMC: AtomicBool = AtomicBool::new(false);

pub fn init_console(tree: &Fdt) {
    let region = tree
        .find_compatible(&["arm,pl011"])
        .and_then(|n| n.reg()?.next());
    let Some(base) = region.and_then(|r| mm::map_device(r.starting_address as usize, r.size?))
    else {
        halt()
    };
    // PL011, 24 MHz, 115200 8N1, polling. Keep FIFO mode at its reset
    // value so switching modes cannot discard a byte queued during boot.
    for (offset, value) in [
        (0x30, 0),
        (0x38, 0),
        (0x44, 0x7ff),
        (0x24, 13),
        (0x28, 1),
        (0x2c, 0x60),
        (0x30, 0x301),
    ] {
        unsafe { mmio::write(base + offset, value) }
    }
    UART.store(base, Ordering::Relaxed);
}

fn uart(offset: usize) -> usize {
    UART.load(Ordering::Relaxed) + offset
}

// PL011 UARTFR.TXFF and .RXFE. The boot console has no interrupts.
fn flags() -> u32 {
    unsafe { mmio::read(uart(0x18)) }
}

pub fn put(byte: u8) {
    if UART.load(Ordering::Relaxed) == 0 {
        return;
    }
    while flags() & (1 << 5) != 0 {
        core::hint::spin_loop();
    }
    unsafe { mmio::write(uart(0), byte as u32) }
}

/// Check for input on every timer tick and idle in between.
pub fn get() -> u8 {
    while flags() & (1 << 4) != 0 {
        irq::wait();
    }
    unsafe { mmio::read(uart(0)) as u8 }
}

pub fn poweroff() -> ! {
    let (all, user) = timer::ticks();
    print(format_args!(
        "NeoOS: {all} timer ticks, {user} from EL0\nNeoOS: poweroff\n"
    ));
    unsafe {
        if SMC.load(Ordering::Relaxed) {
            asm!("smc #0", in("x0") 0x84000008u64, clobber_abi("C"));
        } else {
            asm!("hvc #0", in("x0") 0x84000008u64, clobber_abi("C"));
        }
    }
    halt()
}

struct Dma;

fn layout(pages: usize) -> Layout {
    Layout::from_size_align(pages.checked_mul(PAGE_SIZE).unwrap(), PAGE_SIZE).unwrap()
}

// SAFETY: Every queue, request and bounce buffer lives in the cache-coherent
// direct map. No user VA is submitted to the device.
unsafe impl Hal for Dma {
    fn dma_alloc(pages: usize, _: BufferDirection) -> (PhysAddr, NonNull<u8>) {
        let ptr = unsafe { alloc_zeroed(layout(pages)) };
        (
            mm::virt_to_phys(ptr as usize),
            NonNull::new(ptr).expect("DMA allocation failed"),
        )
    }

    unsafe fn dma_dealloc(_: PhysAddr, ptr: NonNull<u8>, pages: usize) -> i32 {
        dealloc(ptr.as_ptr(), layout(pages));
        0
    }

    unsafe fn mmio_phys_to_virt(_: PhysAddr, _: usize) -> NonNull<u8> {
        unreachable!("PCI transport is disabled")
    }

    unsafe fn share(buf: NonNull<[u8]>, _: BufferDirection) -> PhysAddr {
        mm::virt_to_phys(buf.as_ptr() as *mut u8 as usize)
    }

    unsafe fn unshare(_: PhysAddr, _: NonNull<[u8]>, _: BufferDirection) {}
}

struct Disk(Mutex<VirtIOBlk<Dma, MmioTransport<'static>>>);

impl Device for Disk {
    // Read a complete SFS block per request, even when a structure only
    // occupies a few bytes. Avoid hundreds of sector-sized freemap reads.
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> dev::Result<usize> {
        let mut disk = self.0.lock();
        let mut block = [0; crate::sfs::BLKSIZE];
        let end = offset.checked_add(buf.len()).ok_or(DevError)?;
        if end.div_ceil(512) as u64 > disk.capacity() {
            return Err(DevError);
        }
        let mut done = 0;
        while done < buf.len() {
            let pos = offset + done;
            let skip = pos % block.len();
            let n = (block.len() - skip).min(buf.len() - done);
            disk.read_blocks((pos - skip) / 512, &mut block)
                .map_err(|_| DevError)?;
            buf[done..done + n].copy_from_slice(&block[skip..skip + n]);
            done += n;
        }
        Ok(done)
    }
    fn write_at(&self, _: usize, _: &[u8]) -> dev::Result<usize> {
        Err(DevError)
    }
    fn sync(&self) -> dev::Result<()> {
        Ok(())
    }
}

fn disk(tree: &Fdt) -> Disk {
    for node in tree.all_nodes() {
        if !node
            .compatible()
            .is_some_and(|c| c.all().any(|s| s == "virtio,mmio"))
        {
            continue;
        }
        let reg = node
            .reg()
            .and_then(|mut r| r.next())
            .expect("missing virtio reg");
        let addr = reg.starting_address as usize;
        let size = reg.size.unwrap();
        assert!(addr % 4 == 0);
        // Several register banks share a page.
        let base = mm::map_device(addr, size).expect("cannot map virtio registers");
        let header = NonNull::new(base as *mut _).unwrap();
        // Each register bank is owned exclusively by this probe.
        let Ok(transport) = (unsafe { MmioTransport::new(header, size) }) else {
            continue;
        };
        if transport.device_type() == DeviceType::Block {
            let mut blk = VirtIOBlk::new(transport).expect("virtio-blk init");
            blk.disable_interrupts();
            print(format_args!(
                "virtio-blk @ {addr:#x}: {} MiB\n",
                blk.capacity() >> 11
            ));
            return Disk(Mutex::new(blk));
        }
    }
    panic!("missing virtio-blk boot disk")
}

pub fn boot(tree: &Fdt) -> ! {
    let method = tree
        .find_node("/psci")
        .and_then(|n| n.property("method")?.as_str());
    SMC.store(method == Some("smc"), Ordering::Relaxed);
    irq::init(gic::probe(tree).expect("missing GICv3"));
    let fs = SimpleFileSystem::open(Arc::new(disk(tree))).expect("mount SFS");
    print(format_args!(
        "NeoOS: SFS mounted read-only, starting /init\n"
    ));
    init::start(fs.root_inode())
}
