use acpi::{madt::Madt, AcpiHandler, PhysicalMapping};
use core::{
    ffi::c_void,
    sync::atomic::{AtomicU64, AtomicU8, Ordering},
};

use acpi::madt::{EntryHeader, LocalApicEntry, MadtEntry};

use crate::{
    arch::{
        acpi::{AP_STARTUP, AP_TRAMPOLINE_CODE},
        boot::_start_ap,
        cpu::{ApHeader, BSP_ID, CPU_NUM},
        interrupt::ipi::{send_init_ipi, send_startup_ipi},
        mm::paging::KernelPageTable,
        PAGE_SIZE,
    },
    error::KResult,
    hal::PageTableBehaviors,
    memory::{allocate_frame_contiguous, atomic_memset, phys_to_virt, read_at},
};

pub fn init_aps<H>(madt: &PhysicalMapping<H, Madt>) -> KResult<()>
where
    H: AcpiHandler,
{
    kinfo!("init_aps(): initializing APs.");

    // Fill data into that address.
    unsafe {
        // AP believe that it is running in real mode (i.e., 0x0000 - 0xffff).
        let ap_trampoline_addr = phys_to_virt(AP_STARTUP);

        AP_TRAMPOLINE_CODE.iter().enumerate().for_each(|(idx, d)| {
            AtomicU8::from_ptr((ap_trampoline_addr as *mut u8).add(idx))
                .store(*d, Ordering::SeqCst);
        });

        // Map the trampoline page.
        let ap_trampoline_frame = phys!(AP_STARTUP);
        let ap_trampoline_page = virt!(AP_STARTUP);
        KernelPageTable::active()
            .map(ap_trampoline_page, ap_trampoline_frame)
            .update();

        // Get CPU numbers.
        CPU_NUM.call_once(|| {
            madt.entries()
                .filter(|entry| matches!(entry, MadtEntry::LocalApic(_)))
                .count()
        });

        for item in madt.entries() {
            // First check if the APIC id is 0 (self).
            if let MadtEntry::LocalApic(lapic) = item {
                // The packed MADT entry does not expose the APIC ID as a public field.
                let p_lapic = lapic as *const LocalApicEntry as *const c_void;
                // The ACPI processor UID precedes the hardware APIC ID.
                let offset = core::mem::size_of::<EntryHeader>() + 1;
                let apic_id = read_at::<u8>(p_lapic, offset);
                kinfo!("init_aps(): parsing CPU {:#x}", apic_id);

                if apic_id as usize == BSP_ID.get().copied().unwrap_or(0) as usize {
                    kinfo!("init_aps(): it is BSP; skip.");
                } else {
                    // Initialize the AP.
                    let ap_header_addr =
                        phys_to_virt(AP_STARTUP) + core::mem::size_of::<u64>() as u64;
                    // Make sure the header is cleared. This is done by writing zeros to that address.
                    atomic_memset::<ApHeader>(ap_header_addr as *mut _, 0u8, Ordering::SeqCst);
                    let ap_header = &mut *(ap_header_addr as *mut ApHeader);

                    // Check header.
                    if !ap_header.sanity_check() {
                        kerror!("init_aps(): AP {:#x} contains corrupted header!", apic_id);
                        continue;
                    }

                    // Allocate stack frames for the AP.
                    let ap_stack_frame = allocate_frame_contiguous(0x40, 0)?;
                    let stack_bottom = phys_to_virt(ap_stack_frame.as_u64());
                    let stack_top = stack_bottom + 0x40 * PAGE_SIZE as u64;
                    let page_table = KernelPageTable::active()
                        .page_table_frame
                        .start_address()
                        .as_u64();

                    AtomicU64::from_ptr(&raw mut ap_header.ready).store(0, Ordering::SeqCst);
                    AtomicU64::from_ptr(&raw mut ap_header.cpu_id)
                        .store(apic_id as u64, Ordering::SeqCst);
                    AtomicU64::from_ptr(&raw mut ap_header.trampoline_code)
                        .store(_start_ap as *const () as u64, Ordering::SeqCst);
                    AtomicU64::from_ptr(&raw mut ap_header.stack_top)
                        .store(stack_top, Ordering::SeqCst);
                    AtomicU64::from_ptr(&raw mut ap_header.stack_bottom)
                        .store(stack_bottom, Ordering::SeqCst);
                    AtomicU64::from_ptr(&raw mut ap_header.page_table)
                        .store(page_table, Ordering::SeqCst);

                    kdebug!("init_aps(): filled {:#x?}", ap_header);

                    // Send init IPI.
                    send_init_ipi(apic_id as _);
                    // Send startup IPI.
                    send_startup_ipi(apic_id as _);
                    // Wait.
                    while AtomicU64::from_ptr(&raw mut ap_header.ready).load(Ordering::SeqCst) == 0
                    {
                        core::hint::spin_loop();
                    }
                }
            }
        }
    }
    kinfo!("init_aps(): successfully initialized APs.");

    Ok(())
}
