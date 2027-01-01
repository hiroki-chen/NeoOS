//! GICv3 for one CPU.
use crate::arch::{
    interrupt::controller::{Controller, Line, Source},
    mm,
    mmio::{read, write},
};
use alloc::boxed::Box;
use core::arch::asm;
use fdt::{node::FdtNode, Fdt};

const FRAME: usize = 0x10000;
// Distributor and redistributor registers.
const GICD_CTLR: usize = 0;
const GICR_TYPER: usize = 8;
const GICR_WAKER: usize = 0x14;
// Relative to the distributor or to the redistributor's SGI frame, which
// holds the registers of the first 32 interrupts.
const IGROUPR: usize = 0x80;
const ISENABLER: usize = 0x100;
const ICENABLER: usize = 0x180;
const IPRIORITYR: usize = 0x400;
/// 64 bits for each shared interrupt.
const GICD_IROUTER: usize = 0x6000;
const PRIORITY: u32 = 0xa0a0_a0a0;

struct Gic {
    shared: usize,
    /// SGI and PPI registers of the boot CPU.
    private: usize,
    /// The boot CPU in the format of GICD_IROUTER.
    affinity: u64,
    timer: u32,
}

/// The first interrupt of a device that is connected to the GIC.
pub fn interrupt(node: FdtNode) -> Option<u64> {
    let mut cells = node.property("interrupts")?.value.chunks_exact(4);
    let mut cell = || Some(u32::from_be_bytes(cells.next()?.try_into().ok()?));
    let (kind, number) = (cell()?, cell()?);
    match kind {
        0 if number < 988 => Some(number as u64 + 32),
        1 if number < 16 => Some(number as u64 + 16),
        _ => None,
    }
}

/// INTID of the EL1 virtual timer, the third entry by definition of
/// arm,armv8-timer.
fn timer_interrupt(tree: &Fdt) -> Option<u32> {
    let node = tree.find_compatible(&["arm,armv8-timer"])?;
    let cells = node.property("interrupts")?.value.chunks_exact(4);
    let mut cells = cells.map(|c| u32::from_be_bytes(c.try_into().unwrap()));
    let (kind, number) = (cells.nth(6)?, cells.next()?);
    (kind == 1 && number < 16).then_some(number + 16)
}

/// Find the redistributor of the running CPU by its affinity.
unsafe fn redistributor(base: usize, size: usize, mpidr: u64) -> Option<usize> {
    let affinity = (mpidr & 0xff_ffff) as u32 | (mpidr >> 8) as u32 & 0xff00_0000;
    let mut frame = base;
    while frame + 2 * FRAME <= base + size {
        let low = read(frame + GICR_TYPER);
        if read(frame + GICR_TYPER + 4) == affinity {
            return Some(frame);
        }
        if low & (1 << 4) != 0 {
            break; // last redistributor of this region
        }
        // Two more frames follow with virtual LPI support.
        frame += if low & 2 != 0 { 4 * FRAME } else { 2 * FRAME };
    }
    None
}

pub fn probe(tree: &Fdt) -> Option<Box<dyn Controller>> {
    let node = tree.find_compatible(&["arm,gic-v3"])?;
    let mut regions = node.reg()?;
    let mut map = || {
        let region = regions.next()?;
        let size = region.size?;
        Some((
            mm::map_device(region.starting_address as usize, size)?,
            size,
        ))
    };
    let ((dist, _), (redist, size)) = (map()?, map()?);
    let timer = timer_interrupt(tree)?;
    // SAFETY: This is the only user of the controller and interrupts are
    // masked. The registers were just mapped.
    unsafe {
        let wait = || while read(dist + GICD_CTLR) & 1 << 31 != 0 {};
        write(dist + GICD_CTLR, 0);
        wait();
        write(dist + GICD_CTLR, 1 << 4); // affinity routing
        wait();
        write(dist + GICD_CTLR, 1 << 4 | 1 << 1); // and group 1
        wait();
        let affinity: u64;
        asm!("mrs {}, mpidr_el1", out(reg) affinity, options(nomem, nostack));
        let affinity = affinity & 0xff_00ff_ffff;
        let frame = redistributor(redist, size, affinity)?;
        write(frame + GICR_WAKER, read(frame + GICR_WAKER) & !2);
        while read(frame + GICR_WAKER) & 4 != 0 {}
        let private = frame + FRAME;
        write(private + ICENABLER, u32::MAX);
        write(private + IGROUPR, u32::MAX);
        for i in 0..8 {
            write(private + IPRIORITYR + 4 * i, PRIORITY);
        }
        asm!(
            "mrs {tmp}, S3_0_C12_C12_5", // ICC_SRE_EL1.SRE
            "orr {tmp}, {tmp}, #1",
            "msr S3_0_C12_C12_5, {tmp}",
            "isb",
            "msr S3_0_C4_C6_0, {mask}",   // ICC_PMR_EL1
            "msr S3_0_C12_C12_3, xzr",    // ICC_BPR1_EL1
            "msr S3_0_C12_C12_4, xzr",    // ICC_CTLR_EL1, EOI also deactivates
            "msr S3_0_C12_C12_7, {one}",  // ICC_IGRPEN1_EL1
            "isb",
            tmp = out(reg) _, mask = in(reg) 0xf0u64, one = in(reg) 1u64, options(nostack)
        );
        Some(Box::new(Gic {
            shared: dist,
            private,
            affinity,
            timer,
        }))
    }
}

impl Gic {
    fn id(&self, source: Source) -> u32 {
        match source {
            Source::Timer => self.timer,
            Source::Device(id) => id,
        }
    }
}

impl Controller for Gic {
    fn enable(&self, source: Source) {
        let id = self.id(source);
        let (word, bit) = (id as usize / 32 * 4, 1 << (id % 32));
        // SAFETY: probe() mapped all registers. Drivers enable their
        // interrupts one after the other.
        unsafe {
            if id < 32 {
                write(self.private + ISENABLER, bit);
                return;
            }
            let base = self.shared;
            write(base + IGROUPR + word, read(base + IGROUPR + word) | bit);
            write(base + IPRIORITYR + id as usize / 4 * 4, PRIORITY);
            let route = base + GICD_IROUTER + 8 * id as usize;
            write(route, self.affinity as u32);
            write(route + 4, (self.affinity >> 32) as u32);
            write(base + ISENABLER + word, bit);
        }
    }

    fn claim(&self, line: Line) -> Option<Source> {
        if line != Line::Irq {
            return None; // group 0 stays disabled
        }
        let id: u64;
        // ICC_IAR1_EL1
        unsafe { asm!("mrs {}, S3_0_C12_C12_0", "dsb sy", out(reg) id, options(nostack)) };
        match id as u32 & 0xff_ffff {
            1020.. => None, // nothing pending
            id if id == self.timer => Some(Source::Timer),
            id => Some(Source::Device(id)),
        }
    }

    fn complete(&self, source: Source) {
        // ICC_EOIR1_EL1
        unsafe {
            asm!("msr S3_0_C12_C12_1, {}", "isb", in(reg) self.id(source) as u64, options(nostack))
        }
    }
}
