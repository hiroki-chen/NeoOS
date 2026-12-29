//! Driver for AHCI
//!
//! Spec: https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/serial-ata-ahci-spec-rev1-3-1.pdf

use alloc::string::String;
use alloc::vec::Vec;
use core::hint::spin_loop;
use core::marker::PhantomData;
use core::mem::size_of;
use core::slice;

use bit_field::*;
use bitflags::*;
use log::*;
use volatile::Volatile;

use crate::drivers::isomorphic_drivers::provider::Provider;

///
pub struct AHCI<P: Provider> {
    header: usize,
    size: usize,
    provider: PhantomData<P>,
    ghc: &'static mut AHCIGenericHostControl,
    received_fis: &'static mut AHCIReceivedFIS,
    cmd_list: &'static mut [AHCICommandHeader],
    cmd_table: &'static mut AHCICommandTable,
    data: &'static mut [u8],
    port: &'static mut AHCIPort,
    pub sectors: usize,
    failed: bool,
}

/// AHCI Generic Host Control (3.1)
#[repr(C)]
struct AHCIGenericHostControl {
    /// Host capability
    capability: Volatile<AHCICap>,
    /// Global host control
    global_host_control: Volatile<u32>,
    /// Interrupt status
    interrupt_status: Volatile<u32>,
    /// Port implemented
    port_implemented: Volatile<u32>,
    /// Version
    version: Volatile<u32>,
    /// Command completion coalescing control
    ccc_control: Volatile<u32>,
    /// Command completion coalescing ports
    ccc_ports: Volatile<u32>,
    /// Enclosure management location
    em_location: Volatile<u32>,
    /// Enclosure management control
    em_control: Volatile<u32>,
    /// Host capabilities extended
    capabilities2: Volatile<u32>,
    /// BIOS/OS handoff control and status
    bios_os_handoff_control: Volatile<u32>,
}

bitflags! {
    struct AHCICap : u32 {
        const S64A = 1 << 31;
        const SNCQ = 1 << 30;
        const SSNTF = 1 << 29;
        const SMPS = 1 << 28;
        const SSS = 1 << 27;
        const SALP = 1 << 26;
        const SAL = 1 << 25;
        const SCLO = 1 << 24;
        const ISS_GEN_1 = 1 << 20;
        const ISS_GEN_2 = 2 << 20;
        const ISS_GEN_3 = 3 << 20;
        const SAM = 1 << 18;
        const SPM = 1 << 17;
        const FBSS = 1 << 16;
        const PMD = 1 << 15;
        const SSC = 1 << 14;
        const PSC = 1 << 13;
        const CCCS = 1 << 7;
        const EMS = 1 << 6;
        const SXS = 1 << 5;
        // number of ports - 1
        const NUM_MASK = 0b11111;
    }
}

impl AHCIGenericHostControl {
    fn enable_ahci(&mut self) {
        // ref: Linux ahci_enable_ahci
        self.global_host_control.update(|v| {
            // GHC.AE
            v.set_bit(31, true);
        });
        for i in 0..1000 {
            if self.global_host_control.read().get_bit(31) {
                break;
            }
            self.global_host_control.update(|v| {
                // GHC.AE
                v.set_bit(31, true);
            });
        }
    }
    fn enable(&mut self) {
        // ref: Linux ahci_reset_controller
        self.enable_ahci();

        let ctl = self.global_host_control.read();
        if !ctl.get_bit(0) {
            self.global_host_control.update(|v| {
                // GHC.HR
                v.set_bit(0, true);
            });
            // flush
            self.global_host_control.read();
            while self.global_host_control.read().get_bit(0) {}
            self.enable_ahci();
        }
    }
    fn num_ports(&self) -> usize {
        self.capability.read().bits().get_bits(0..5) as usize + 1
    }
    fn has_port(&self, port_num: usize) -> bool {
        self.port_implemented.read().get_bit(port_num)
    }
    fn port_ptr(&self, port_num: usize) -> *mut AHCIPort {
        (self as *const _ as usize + 0x100 + 0x80 * port_num) as *mut AHCIPort
    }
}

/// AHCI Port Registers (3.3) (one set per port)
#[repr(C)]
struct AHCIPort {
    command_list_base_address: Volatile<u64>,
    fis_base_address: Volatile<u64>,
    interrupt_status: Volatile<u32>,
    interrupt_enable: Volatile<u32>,
    command: Volatile<u32>,
    reserved: Volatile<u32>,
    task_file_data: Volatile<u32>,
    signature: Volatile<u32>,
    sata_status: Volatile<u32>,
    sata_control: Volatile<u32>,
    sata_error: Volatile<u32>,
    sata_active: Volatile<u32>,
    command_issue: Volatile<u32>,
    sata_notification: Volatile<u32>,
    fis_based_switch_control: Volatile<u32>,
}

impl AHCIPort {
    // Initialization runs before the system timer is available. Bound the
    // number of MMIO reads so an unresponsive port cannot stall boot.
    fn wait_command_bit(&self, bit: usize, expected: bool) -> Option<()> {
        for _ in 0..1_000_000 {
            if self.command.read().get_bit(bit) == expected {
                return Some(());
            }
            spin_loop();
        }
        warn!("AHCI port did not switch command bit {bit} to {expected}");
        None
    }

    fn spin_on_slot(&mut self, slot: usize) -> bool {
        for _ in 0..5_000_000 {
            if self.interrupt_status.read() & 0x7800_0000 != 0 {
                return false;
            }
            if !self.command_issue.read().get_bit(slot) {
                core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
                return self.task_file_data.read() & 0x21 == 0;
            }
            spin_loop();
        }
        false
    }
    fn issue_command(&mut self, slot: usize) {
        assert!(slot < 32);
        self.interrupt_status.write(u32::MAX);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        self.command_issue.write(1 << (slot as u32));
    }
}

/// AHCI Received FIS Structure (4.2.1)
#[repr(C)]
struct AHCIReceivedFIS {
    dma: [u8; 0x20],
    pio: [u8; 0x20],
    d2h: [u8; 0x18],
    sdbfis: [u8; 0x8],
    ufis: [u8; 0x40],
    reserved: [u8; 0x60],
}

/// # AHCI Command List Structure (4.2.2)
///
/// Host sends commands to the device through Command List.
///
/// Command List consists of 1 to 32 command headers, each one is called a slot.
///
/// Each command header describes an ATA or ATAPI command, including a
/// Command FIS, an ATAPI command buffer and a bunch of Physical Region
/// Descriptor Tables specifying the data payload address and size.
///
/// https://wiki.osdev.org/images/e/e8/Command_list.jpg
#[repr(C)]
struct AHCICommandHeader {
    /// PMP R C B R P W A CFL
    flags: u16,
    /// Physical region descriptor table length in entries
    prdt_length: u16,
    /// Physical region descriptor byte count transferred
    prd_byte_count: u32,
    /// Command table descriptor base address
    command_table_base_address: u64,
    /// Reserved
    reserved: [u32; 4],
}

bitflags! {
    struct CommandHeaderFlags: u16 {
        /// Command FIS length in DWORDS, 2 ~ 16
        const CFL_MASK = 0b11111;
        /// ATAPI
        const ATAPI = 1 << 5;
        /// Write, 1: H2D, 0: D2H
        const WRITE = 1 << 6;
        /// Prefetchable
        const PREFETCHABLE = 1 << 7;
        /// Reset
        const RESET = 1 << 8;
        /// BIST
        const BIST = 1 << 9;
        /// Clear busy upon R_OK
        const CLEAR = 1 << 10;
        /// Port multiplier port
        const PORT_MULTIPLIER_PORT_MASK = 0b1111 << 12;
    }
}

/// AHCI Command Table (4.2.3)
#[repr(C)]
struct AHCICommandTable {
    /// Command FIS
    cfis: SATAFISRegH2D,
    /// ATAPI command, 12 or 16 bytes
    acmd: [u8; 16],
    /// Reserved
    reserved: [u8; 48],
    /// Physical region descriptor table entries, 0 ~ 65535
    prdt: [AHCIPrdtEntry; 1],
}

/// Physical region descriptor table entry
#[repr(C)]
struct AHCIPrdtEntry {
    /// Data base address
    data_base_address: u64,
    /// Reserved
    reserved: u32,
    /// Bit 21-0: Byte count, 4M max
    /// Bit 31:   Interrupt on completion
    byte_count_i: u32,
}

const FIS_REG_H2D: u8 = 0x27;

const CMD_READ_DMA_EXT: u8 = 0x25;
const CMD_WRITE_DMA_EXT: u8 = 0x35;
const CMD_IDENTIFY_DEVICE: u8 = 0xec;

/// SATA Register FIS - Host to Device
///
/// https://wiki.osdev.org/AHCI Figure 5-2
#[repr(C)]
struct SATAFISRegH2D {
    fis_type: u8,
    cflags: u8,
    command: u8,
    feature_lo: u8,

    lba_0: u8, // LBA 7:0
    lba_1: u8, // LBA 15:8
    lba_2: u8, // LBA 23:16
    dev_head: u8,

    lba_3: u8, // LBA 31:24
    lba_4: u8, // LBA 39:32
    lba_5: u8, // LBA 47:40
    feature_hi: u8,

    sector_count: u16,
    reserved: u8,
    control: u8,

    _padding: [u8; 48],
}

impl SATAFISRegH2D {
    fn set_lba(&mut self, lba: u64) {
        self.lba_0 = (lba >> 0) as u8;
        self.lba_1 = (lba >> 8) as u8;
        self.lba_2 = (lba >> 16) as u8;
        self.lba_3 = (lba >> 24) as u8;
        self.lba_4 = (lba >> 32) as u8;
        self.lba_5 = (lba >> 40) as u8;
    }
}

/// IDENTIFY DEVICE data
///
/// ATA8-ACS Table 29
#[repr(C)]
struct ATAIdentifyPacket {
    _1: [u16; 10],
    serial: [u8; 20], // words 10-19
    _2: [u16; 3],
    firmware: [u8; 8], // words 23-26
    model: [u8; 40],   // words 27-46
    _3: [u16; 13],
    lba_sectors: u32, // words 60-61
    _4: [u16; 38],
    lba48_sectors: u64, // words 100-103
}

impl<P: Provider> AHCI<P> {
    pub fn new(header: usize, size: usize) -> Option<Self> {
        let ghc = unsafe { &mut *(header as *mut AHCIGenericHostControl) };

        ghc.enable();

        if let Some(port_num) = (0..ghc.num_ports()).find(|&i| {
            if !ghc.has_port(i) {
                return false;
            }

            let sata_status = unsafe { &mut *ghc.port_ptr(i) }.sata_status.read();
            let ipm_active = sata_status.get_bits(8..12) == 1;
            let det_present = sata_status.get_bits(0..4) == 3;
            debug!("sata status: {sata_status}");
            ipm_active && det_present
        }) {
            let port = unsafe { &mut *ghc.port_ptr(port_num) };

            debug!("AHCI probing port {}", port_num);
            // Disable Port First
            // ref: Linux ahci_stop_engine
            port.command.update(|c| {
                // ST
                c.set_bit(0, false);
            });
            // LIST_ON
            port.wait_command_bit(15, false)?;
            // ref: Linux ahci_stop_fis_rx
            port.command.update(|c| {
                // FRE
                c.set_bit(4, false);
            });
            // FIS_ON
            port.wait_command_bit(14, false)?;

            let (rfis_va, rfis_pa) = P::alloc_dma(P::PAGE_SIZE);
            let (cmd_list_va, cmd_list_pa) = P::alloc_dma(P::PAGE_SIZE);
            let (cmd_table_va, cmd_table_pa) = P::alloc_dma(P::PAGE_SIZE);
            let (data_va, data_pa) = P::alloc_dma(P::PAGE_SIZE);

            let received_fis = unsafe { &mut *(rfis_va as *mut AHCIReceivedFIS) };
            let cmd_list = unsafe {
                let a = P::PAGE_SIZE / size_of::<AHCICommandHeader>();
                slice::from_raw_parts_mut(
                    cmd_list_va as *mut AHCICommandHeader,
                    P::PAGE_SIZE / size_of::<AHCICommandHeader>(),
                )
            };
            let cmd_table = unsafe { &mut *(cmd_table_va as *mut AHCICommandTable) };

            cmd_table.prdt[0].data_base_address = data_pa as u64;
            cmd_table.prdt[0].byte_count_i = (BLOCK_SIZE - 1) as u32;

            cmd_list[0].command_table_base_address = cmd_table_pa as u64;
            cmd_list[0].prdt_length = 1;
            cmd_list[0].prd_byte_count = 0;
            cmd_list[0].flags = 5; // 20-byte register FIS

            port.command_list_base_address.write(cmd_list_pa as u64);
            port.fis_base_address.write(rfis_pa as u64);

            // clear errors
            port.sata_error.write(0xffffffff);

            // ref: Linux ahci_power_up
            // spin up device
            port.command.update(|c| {
                // SUD
                *c |= 1 << 1;
            });
            // power up
            port.command.update(|c| {
                // ICC
                *c &= !(0xf << 28);
                *c |= 1 << 28;
            });

            // ref: Linux ahci_start_fis_rx
            // enable fre
            port.command.update(|c| {
                // FRE
                *c |= 1 << 4;
            });
            // flush
            port.command.read();

            // ref: Linux ahci_start_engine
            // enable port
            port.command.update(|c| {
                // ST
                *c |= 1 << 0;
            });
            // flush
            port.command.read();

            // wait for ST
            port.wait_command_bit(0, true)?;

            let stat = port.sata_status.read();
            if stat == 0 {
                warn!("port is not connected to external drive?");
                return None;
            }

            let fis = &mut cmd_table.cfis;
            // Register FIS from HBA to device
            fis.fis_type = FIS_REG_H2D;
            fis.cflags = 1 << 7;

            // 7.15 IDENTIFY DEVICE - ECh, PIO Data-In
            fis.command = CMD_IDENTIFY_DEVICE;
            fis.sector_count = 1;

            port.issue_command(0);
            if !port.spin_on_slot(0) {
                return None;
            }
            let identify_data = unsafe { &*(data_va as *const ATAIdentifyPacket) };
            let sectors = if identify_data.lba48_sectors > 0 {
                identify_data.lba48_sectors as usize
            } else {
                identify_data.lba_sectors as usize
            };

            debug!(
                "Found ATA Device serial {} firmware {} model {} sectors 24bit={} 48bit={}",
                from_ata_string(&identify_data.serial).trim_end(),
                from_ata_string(&identify_data.firmware).trim_end(),
                from_ata_string(&identify_data.model).trim_end(),
                identify_data.lba_sectors,
                identify_data.lba48_sectors
            );

            let data = unsafe { slice::from_raw_parts_mut(data_va as *mut u8, P::PAGE_SIZE) };

            Some(AHCI {
                header,
                size,
                provider: PhantomData,
                ghc,
                received_fis,
                cmd_list,
                cmd_table,
                data,
                sectors,
                failed: false,
                port,
            })
        } else {
            None
        }
    }

    // Single outstanding command. Never reuse the DMA buffer after an
    // error or timeout until the controller has been reset.
    fn command(&mut self, op: u8, lba: usize, bytes: usize) -> bool {
        let sectors = bytes / BLOCK_SIZE;
        if self.failed
            || bytes > self.data.len()
            || bytes % BLOCK_SIZE != 0
            || lba
                .checked_add(sectors)
                .is_none_or(|end| end > self.sectors)
        {
            return false;
        }
        let header = &mut self.cmd_list[0];
        header.flags = 5;
        if op == CMD_WRITE_DMA_EXT {
            header.flags |= CommandHeaderFlags::WRITE.bits();
        }
        header.prdt_length = u16::from(bytes != 0);
        self.cmd_table.prdt[0].byte_count_i = bytes.saturating_sub(1) as u32;
        header.prd_byte_count = 0;
        let fis = &mut self.cmd_table.cfis;
        fis.fis_type = FIS_REG_H2D;
        fis.cflags = 1 << 7;
        fis.command = op;
        fis.sector_count = sectors as u16;
        fis.dev_head = 0x40;
        fis.control = 0;
        fis.set_lba(lba as u64);
        self.port.issue_command(0);
        self.failed = !self.port.spin_on_slot(0);
        !self.failed
    }

    pub fn read_block(&mut self, block_id: usize, buf: &mut [u8]) -> usize {
        if buf.is_empty() || !self.command(CMD_READ_DMA_EXT, block_id, buf.len()) {
            return 0;
        }
        buf.copy_from_slice(&self.data[..buf.len()]);
        buf.len()
    }

    pub fn write_block(&mut self, block_id: usize, buf: &[u8]) -> usize {
        if self.failed || buf.is_empty() || buf.len() > self.data.len() {
            return 0;
        }
        self.data[..buf.len()].copy_from_slice(buf);
        if self.command(CMD_WRITE_DMA_EXT, block_id, buf.len()) {
            buf.len()
        } else {
            0
        }
    }

    pub fn flush(&mut self) -> bool {
        self.command(0xea, 0, 0) // FLUSH CACHE EXT, no data FIS
    }
}

impl<P: Provider> Drop for AHCI<P> {
    fn drop(&mut self) {
        P::dealloc_dma(self.received_fis as *mut _ as usize, P::PAGE_SIZE);
        P::dealloc_dma(self.cmd_list.as_ptr() as usize, P::PAGE_SIZE);
        P::dealloc_dma(self.cmd_table as *mut _ as usize, P::PAGE_SIZE);
        P::dealloc_dma(self.data.as_ptr() as usize, P::PAGE_SIZE);
    }
}

pub const BLOCK_SIZE: usize = 512;

fn from_ata_string(data: &[u8]) -> String {
    let mut swapped_data = Vec::new();
    assert_eq!(data.len() % 2, 0);
    for i in (0..data.len()).step_by(2) {
        swapped_data.push(data[i + 1]);
        swapped_data.push(data[i]);
    }
    String::from_utf8(swapped_data).unwrap()
}
