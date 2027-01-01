//! A virtio disk behind the MMIO transport. DMA is coherent and there is no
//! IOMMU.
use crate::{
    arch::mm,
    drivers::{
        block::{BlockDriver, DiskStats},
        Driver, Type, BLOCK_DRIVERS, DRIVERS,
    },
    process::usage,
    sync::mutex::SpinLock as Mutex,
};
use alloc::{
    alloc::{alloc_zeroed, dealloc, Layout},
    sync::Arc,
    vec::Vec,
};
use core::ptr::NonNull;
use fdt::Fdt;
use virtio_drivers::{
    device::blk::{VirtIOBlk, SECTOR_SIZE},
    transport::{mmio::MmioTransport, DeviceType, Transport},
    BufferDirection, Hal, PhysAddr, PAGE_SIZE,
};

/// The unit of reads. Filesystems ask for one sector at a time and keep
/// little in memory, so the disk remembers what it has read: one window for
/// each remainder of the position.
const WINDOW: usize = 128 << 10;
const WINDOWS: usize = 64;
const SECTORS: usize = WINDOW / SECTOR_SIZE;

struct Dma;

fn layout(pages: usize) -> Layout {
    Layout::from_size_align(pages.checked_mul(PAGE_SIZE).unwrap(), PAGE_SIZE).unwrap()
}

// SAFETY: Every queue, request and buffer lives in the cache-coherent direct
// map. No user address is submitted to the device.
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

#[derive(Default)]
struct Window {
    /// Empty until the first use.
    data: Vec<u8>,
    /// First sector and how many are valid.
    cached: (usize, usize),
}

struct Disk {
    device: VirtIOBlk<Dma, MmioTransport<'static>>,
    windows: [Window; WINDOWS],
}

impl Disk {
    /// The window that contains a sector, and the position in it.
    fn load(&mut self, sector: usize) -> Option<(&[u8], usize)> {
        let start = sector / SECTORS * SECTORS;
        let window = &mut self.windows[sector / SECTORS % WINDOWS];
        let (first, count) = window.cached;
        if first != start || count == 0 {
            let left = (self.device.capacity() as usize).checked_sub(start)?;
            let count = left.min(SECTORS);
            window.cached = (start, 0);
            window.data.resize(WINDOW, 0);
            self.device
                .read_blocks(start, &mut window.data[..count * SECTOR_SIZE])
                .ok()?;
            window.cached = (start, count);
        }
        let valid = &window.data[..window.cached.1 * SECTOR_SIZE];
        let position = (sector - start) * SECTOR_SIZE;
        (position < valid.len()).then_some((valid, position))
    }

    fn read(&mut self, mut sector: usize, mut buf: &mut [u8]) -> Option<()> {
        while !buf.is_empty() {
            let (data, position) = self.load(sector)?;
            let count = buf.len().min(data.len() - position);
            let (now, later) = buf.split_at_mut(count);
            now.copy_from_slice(&data[position..position + count]);
            sector += count / SECTOR_SIZE;
            buf = later;
        }
        Some(())
    }

    fn write(
        &mut self,
        mut sector: usize,
        mut len: usize,
        fill: &mut dyn FnMut(&mut [u8]),
    ) -> Option<()> {
        self.windows.iter_mut().for_each(|w| w.cached = (0, 0));
        let buffer = &mut self.windows[0].data;
        buffer.resize(WINDOW, 0);
        while len != 0 {
            let chunk = &mut buffer[..len.min(WINDOW)];
            fill(chunk);
            self.device.write_blocks(sector, chunk).ok()?;
            sector += chunk.len() / SECTOR_SIZE;
            len -= chunk.len();
        }
        Some(())
    }
}

struct VirtioDisk {
    disk: Mutex<Disk>,
    stats: Mutex<DiskStats>,
    sectors: usize,
    writable: bool,
}

impl Driver for VirtioDisk {
    fn dispatch(&self, _irq: Option<u64>) -> bool {
        false
    }

    fn ty(&self) -> Type {
        Type::Block
    }

    fn uuid(&self) -> &'static str {
        "50250367-611d-499e-b77e-5d526147a271"
    }
}

impl BlockDriver for VirtioDisk {
    fn statistics(&self) -> DiskStats {
        *self.stats.lock()
    }

    fn sectors(&self) -> usize {
        self.sectors
    }

    fn transfer_size(&self) -> usize {
        WINDOW
    }

    fn flush(&self) -> bool {
        !self.writable || self.disk.lock().device.flush().is_ok()
    }

    fn read_block(&self, sector: usize, buf: &mut [u8]) -> bool {
        if !buf.len().is_multiple_of(SECTOR_SIZE) || self.disk.lock().read(sector, buf).is_none() {
            return false;
        }
        usage::disk_read(buf.len());
        let mut stats = self.stats.lock();
        stats.reads += 1;
        stats.read_sectors += (buf.len() / SECTOR_SIZE) as u64;
        true
    }

    fn write_block_with(&self, sector: usize, len: usize, fill: &mut dyn FnMut(&mut [u8])) -> bool {
        if !self.writable
            || !len.is_multiple_of(SECTOR_SIZE)
            || self.disk.lock().write(sector, len, fill).is_none()
        {
            return false;
        }
        usage::disk_write(len);
        let mut stats = self.stats.lock();
        stats.writes += 1;
        stats.written_sectors += (len / SECTOR_SIZE) as u64;
        true
    }
}

/// Register all disks in the order of the device tree.
pub fn probe(tree: &Fdt) {
    for node in tree.all_nodes() {
        if !node
            .compatible()
            .is_some_and(|c| c.all().any(|s| s == "virtio,mmio"))
        {
            continue;
        }
        // Several register banks share a page.
        let (base, size) = super::map_registers(node).expect("cannot map virtio registers");
        let header = NonNull::new(base as *mut _).unwrap();
        // SAFETY: Each register bank is owned exclusively by this probe.
        let Ok(transport) = (unsafe { MmioTransport::new(header, size) }) else {
            continue;
        };
        if transport.device_type() != DeviceType::Block {
            continue;
        }
        let mut device = match VirtIOBlk::new(transport) {
            Ok(device) => device,
            Err(err) => {
                kerror!("{}: {err}", node.name);
                continue;
            }
        };
        device.disable_interrupts();
        let sectors = device.capacity() as usize;
        kinfo!("{}: {} MiB", node.name, sectors >> 11);
        let disk = Arc::new(VirtioDisk {
            writable: !device.readonly(),
            sectors,
            stats: Mutex::new(DiskStats::default()),
            disk: Mutex::new(Disk {
                device,
                windows: core::array::from_fn(|_| Window::default()),
            }),
        });
        DRIVERS.write().push(disk.clone());
        BLOCK_DRIVERS.write().push(disk);
    }
}
