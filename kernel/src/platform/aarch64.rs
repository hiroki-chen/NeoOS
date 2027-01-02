//! QEMU virt, one CPU, coherent VirtIO-MMIO, no IOMMU.
use crate::arch::{halt, init, mm, print};
use crate::sfs::SimpleFileSystem;
use crate::{
    error::{Errno, KResult},
    sfs::Device,
    vfs::FileSystem,
};
use alloc::{
    alloc::{alloc_zeroed, dealloc, Layout},
    sync::Arc,
};
use core::{
    arch::asm,
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering},
};
use fdt::Fdt;
use spin::Mutex;
use virtio_drivers::{
    device::blk::VirtIOBlk,
    transport::{mmio::MmioTransport, DeviceType, Transport},
    BufferDirection, Hal, PhysAddr, PAGE_SIZE,
};

pub const NAME: &str = "aarch64 (QEMU virt)";
const RAM: usize = 0x4000_0000;
const UART: usize = 0x0900_0000;
const VIRTIO: usize = 0x0a00_0000;
static SMC: AtomicBool = AtomicBool::new(false);

pub unsafe fn early_init(dtb: usize) {
    if !(RAM..=RAM + (1 << 30) - (2 << 20)).contains(&dtb) {
        halt()
    }
    mm::enable(RAM, &[UART, VIRTIO], dtb);
    // PL011, 24 MHz, 115200 8N1, polling. Keep FIFO mode at its reset
    // value so switching modes cannot discard a byte queued during boot.
    let write = |offset, value| ((UART + offset) as *mut u32).write_volatile(value);
    write(0x30, 0);
    write(0x38, 0);
    write(0x44, 0x7ff);
    write(0x24, 13);
    write(0x28, 1);
    write(0x2c, 0x60);
    write(0x30, 0x301);
}

pub fn init_console(tree: &Fdt) {
    let uart = tree
        .find_compatible(&["arm,pl011"])
        .and_then(|n| n.reg()?.next());
    assert_eq!(uart.map(|r| r.starting_address as usize), Some(UART));
}

// PL011 UARTFR.TXFF and .RXFE. The boot console is polled throughout.
fn flags() -> u32 {
    unsafe { ((UART + 0x18) as *const u32).read_volatile() }
}

pub fn put(byte: u8) {
    while flags() & (1 << 5) != 0 {
        core::hint::spin_loop();
    }
    unsafe { (UART as *mut u32).write_volatile(byte as u32) }
}

pub fn get() -> u8 {
    while flags() & (1 << 4) != 0 {
        core::hint::spin_loop();
    }
    unsafe { (UART as *const u32).read_volatile() as u8 }
}

pub fn poweroff() -> ! {
    print(format_args!("NeoOS: poweroff\n"));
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

// SAFETY: Every queue, request and bounce buffer lives in identity-mapped
// cache-coherent kernel memory. No user VA is submitted to the device.
unsafe impl Hal for Dma {
    fn dma_alloc(pages: usize, _: BufferDirection) -> (PhysAddr, NonNull<u8>) {
        let ptr = unsafe { alloc_zeroed(layout(pages)) };
        (
            ptr as usize,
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
        buf.as_ptr() as *mut u8 as usize
    }

    unsafe fn unshare(_: PhysAddr, _: NonNull<[u8]>, _: BufferDirection) {}
}

struct Disk(Mutex<VirtIOBlk<Dma, MmioTransport<'static>>>);

impl Device for Disk {
    // Read a complete SFS block per request, even when a structure only
    // occupies a few bytes. Avoid hundreds of sector-sized freemap reads.
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        let mut disk = self.0.lock();
        let mut block = [0; crate::sfs::BLKSIZE];
        let end = offset.checked_add(buf.len()).ok_or(Errno::EIO)?;
        if end.div_ceil(512) as u64 > disk.capacity() {
            return Err(Errno::EIO);
        }
        let mut done = 0;
        while done < buf.len() {
            let pos = offset + done;
            let skip = pos % block.len();
            let n = (block.len() - skip).min(buf.len() - done);
            disk.read_blocks((pos - skip) / 512, &mut block)
                .map_err(|_| Errno::EIO)?;
            buf[done..done + n].copy_from_slice(&block[skip..skip + n]);
            done += n;
        }
        Ok(done)
    }
    fn write_at(&self, _: usize, _: &[u8]) -> KResult<usize> {
        Err(Errno::EIO)
    }
    fn sync(&self) -> KResult<()> {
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
        assert!(
            addr >= VIRTIO && addr % 4 == 0 && size <= 0x200 && addr <= VIRTIO + 0x20_0000 - size
        );
        let header = NonNull::new(addr as *mut _).unwrap();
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
    let fs = SimpleFileSystem::open(Arc::new(disk(tree))).expect("mount SFS");
    print(format_args!(
        "NeoOS: SFS mounted read-only, starting /init\n"
    ));
    init::start(fs.root_inode())
}
