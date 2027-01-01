//! NeXT images live in a reserved part of the shared upper-half kernel PD.
//! Prepare an entire PT off-line, then install its parent entry once. Each
//! image gets a separate 2 MiB virtual slot but only its used pages cost RAM.
use super::paging::{frame_to_page_table, index_at_level};
use crate::{
    arch::PAGE_SIZE,
    error::{Errno, KResult},
    memory::{allocate_frame, deallocate_frame, phys_to_virt},
};
use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::{
    instructions::tlb::flush,
    registers::control::Cr3,
    structures::paging::{PageTableFlags as Flags, PhysFrame},
    PhysAddr, VirtAddr,
};

const BASE: u64 = 0xffff_ffff_a000_0000;
const SLOT: usize = 2 << 20;
pub(crate) const SLOTS: usize = 32;

// KERNEL_PM4 and the kernel's upper 1 GiB mapping are shared by every
// process. Never create new upper levels or split a huge mapping here.
fn directory_entry(addr: u64) -> KResult<&'static AtomicU64> {
    let mut frame = Cr3::read().0;
    for level in 0..2 {
        let index = index_at_level(level, addr) as usize;
        // These kernel ancestors are permanently installed by the loader.
        let entry = unsafe { &(&*frame_to_page_table(frame))[index] };
        if entry.flags().contains(Flags::NO_EXECUTE) {
            return Err(Errno::EACCES);
        }
        frame = entry.frame().map_err(|_| Errno::EFAULT)?;
    }
    let index = index_at_level(2, addr) as usize;
    // The shared PD outlives every address space. Only NeXT installs
    // entries in this range, using aligned atomic stores.
    Ok(unsafe { &*frame_to_page_table(frame).cast::<AtomicU64>().add(index) })
}

pub(crate) struct Image {
    base: u64,
    table: PhysAddr,
    pages: usize,
    installed: Option<&'static AtomicU64>,
}

impl Image {
    pub(crate) fn slot_base(slot: usize) -> u64 {
        BASE + (slot * SLOT) as u64
    }

    pub(crate) fn install(slot: usize, bytes: &[u8]) -> KResult<Self> {
        if slot >= SLOTS || bytes.is_empty() || bytes.len() > SLOT {
            return Err(Errno::ENOSPC);
        }
        let base = Self::slot_base(slot);
        let entry = directory_entry(base)?;
        let mut image = Self {
            base,
            table: allocate_frame()?,
            pages: 0,
            installed: None,
        };
        // These are fresh frames owned exclusively by image. Nothing
        // executes here until all code and read-only constants are in place.
        let table =
            unsafe { &mut *frame_to_page_table(PhysFrame::containing_address(image.table)) };
        table.zero();
        for chunk in bytes.chunks(PAGE_SIZE) {
            let frame = allocate_frame()?;
            let dst = phys_to_virt(frame.as_u64()) as *mut u8;
            unsafe {
                dst.copy_from_nonoverlapping(chunk.as_ptr(), chunk.len());
                dst.add(chunk.len())
                    .write_bytes(0xcc, PAGE_SIZE - chunk.len());
            }
            // Supervisor-only, read/execute. No writable staging PTE.
            table[image.pages].set_addr(frame, Flags::PRESENT);
            image.pages += 1;
        }
        entry
            .compare_exchange(
                0,
                image.table.as_u64() | Flags::PRESENT.bits(),
                Ordering::Release,
                Ordering::Relaxed,
            )
            .map_err(|_| Errno::EBUSY)?;
        image.installed = Some(entry);
        Ok(image)
    }

    pub(crate) fn base(&self) -> usize {
        self.base as usize
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        // Only a failed load can reach here. Its synchronous initializer
        // ran on this CPU and no callback was published to any other CPU.
        // Successful loads are retained by the registry until shutdown.
        if let Some(entry) = self.installed {
            entry.store(0, Ordering::Release);
            for i in 0..self.pages {
                flush(VirtAddr::new(self.base + (i * PAGE_SIZE) as u64));
            }
        }
        let table = unsafe { &*frame_to_page_table(PhysFrame::containing_address(self.table)) };
        for i in 0..self.pages {
            deallocate_frame(table[i].addr().as_u64()).unwrap();
        }
        deallocate_frame(self.table.as_u64()).unwrap();
    }
}
