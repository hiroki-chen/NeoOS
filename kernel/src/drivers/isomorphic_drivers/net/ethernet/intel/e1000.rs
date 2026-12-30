use alloc::slice;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::mem::size_of;
use core::sync::atomic::{fence, Ordering};

use bitflags::*;
use core::ptr::{read_volatile, write_volatile};
use volatile::Volatile;

use crate::drivers::isomorphic_drivers::{
    net::ethernet::structs::EthernetAddress, provider::Provider,
};

#[derive(Default, Clone, Copy)]
pub struct Statistics {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub tx_dropped: u64,
    pub tx_queue_len: usize,
}

pub struct E1000<P: Provider> {
    pub stats: Statistics,
    header: usize,
    size: usize,
    mac: EthernetAddress,
    provider: PhantomData<P>,
    registers: &'static mut [Volatile<u32>],
    send_queue: &'static mut [E1000SendDesc],
    send_buffers: Vec<usize>,
    recv_queue: &'static mut [E1000RecvDesc],
    recv_buffers: Vec<usize>,
    // Software owns both tails. MMIO reads on every frame force VM exits.
    rx_next: usize,
    rx_tail: Option<usize>,
    tx_next: usize,
    discard_rx: bool,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
struct E1000SendDesc {
    addr: u64,
    len: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
struct E1000RecvDesc {
    addr: u64,
    len: u16,
    chksum: u16,
    status: u8,
    error: u8,
    special: u16,
}

bitflags! {
    struct E1000Status : u32 {
        const FD = 1 << 0;
        const LU = 1 << 1;
        const TXOFF = 1 << 4;
        const TBIMODE = 1 << 5;
        const SPEED_100M = 1 << 6;
        const SPEED_1000M = 1 << 7;
        const ASDV_100M = 1 << 8;
        const ASDV_1000M = 1 << 9;
        const MTXCKOK = 1 << 10;
        const PCI66 = 1 << 11;
        const BUS64 = 1 << 12;
        const PCIX_MODE = 1 << 13;
        const GIO_MASTER_ENABLE = 1 << 19;
    }
}

impl<P: Provider> E1000<P> {
    pub fn new(header: usize, size: usize, mac: EthernetAddress) -> Self {
        assert_eq!(size_of::<E1000SendDesc>(), 16);
        assert_eq!(size_of::<E1000RecvDesc>(), 16);

        let (send_queue_va, send_queue_pa) = P::alloc_dma(P::PAGE_SIZE);
        let (recv_queue_va, recv_queue_pa) = P::alloc_dma(P::PAGE_SIZE);
        // DMA memory can contain descriptors left over from an earlier use.
        unsafe {
            core::ptr::write_bytes(send_queue_va as *mut u8, 0, P::PAGE_SIZE);
            core::ptr::write_bytes(recv_queue_va as *mut u8, 0, P::PAGE_SIZE);
        }
        let send_queue = unsafe {
            slice::from_raw_parts_mut(
                send_queue_va as *mut E1000SendDesc,
                P::PAGE_SIZE / size_of::<E1000SendDesc>(),
            )
        };
        let recv_queue = unsafe {
            slice::from_raw_parts_mut(
                recv_queue_va as *mut E1000RecvDesc,
                P::PAGE_SIZE / size_of::<E1000RecvDesc>(),
            )
        };

        let mut send_buffers = Vec::with_capacity(send_queue.len());
        let mut recv_buffers = Vec::with_capacity(recv_queue.len());

        let e1000 = unsafe { slice::from_raw_parts_mut(header as *mut Volatile<u32>, size / 4) };

        // 4.6 Software Initialization Sequence

        // 4.6.6 Transmit Initialization

        // Program the descriptor base address with the address of the region.
        e1000[E1000_TDBAL].write(send_queue_pa as u32); // TDBAL
        e1000[E1000_TDBAH].write((send_queue_pa >> 32) as u32); // TDBAH

        // Set the length register to the size of the descriptor ring.
        e1000[E1000_TDLEN].write(P::PAGE_SIZE as u32); // TDLEN

        // If needed, program the head and tail registers.
        e1000[E1000_TDH].write(0); // TDH
        e1000[E1000_TDT].write(0); // TDT

        for i in 0..send_queue.len() {
            let (buffer_page_va, buffer_page_pa) = P::alloc_dma(P::PAGE_SIZE);
            send_queue[i] = E1000SendDesc {
                addr: buffer_page_pa as u64,
                status: 1,
                ..Default::default()
            };
            send_buffers.push(buffer_page_va);
        }

        // EN | PSP | CT=0x10 | COLD=0x40
        e1000[E1000_TCTL].write((1 << 1) | (1 << 3) | (0x10 << 4) | (0x40 << 12)); // TCTL
                                                                                   // IPGT=0xa | IPGR1=0x8 | IPGR2=0xc
        e1000[E1000_TIPG].write(0xa | (0x8 << 10) | (0xc << 20)); // TIPG

        // 4.6.5 Receive Initialization
        let mut ral: u32 = 0;
        let mut rah: u32 = 0;
        for i in 0..4 {
            ral = ral | (mac.as_bytes()[i] as u32) << (i * 8);
        }
        for i in 0..2 {
            rah = rah | (mac.as_bytes()[i + 4] as u32) << (i * 8);
        }

        e1000[E1000_RAL].write(ral); // RAL
                                     // AV | AS=DA
        e1000[E1000_RAH].write(rah | (1 << 31)); // RAH

        // MTA
        for i in E1000_MTA..E1000_RAL {
            e1000[i].write(0);
        }

        // Program the descriptor base address with the address of the region.
        e1000[E1000_RDBAL].write(recv_queue_pa as u32); // RDBAL
        e1000[E1000_RDBAH].write((recv_queue_pa >> 32) as u32); // RDBAH

        // Set the length register to the size of the descriptor ring.
        e1000[E1000_RDLEN].write(P::PAGE_SIZE as u32); // RDLEN

        // If needed, program the head and tail registers. Note: the head and tail pointers are initialized (by hardware) to zero after a power-on or a software-initiated device reset.
        e1000[E1000_RDH].write(0); // RDH

        // Receive buffers of appropriate size should be allocated and pointers to these buffers should be stored in the descriptor ring.
        for i in 0..recv_queue.len() {
            let (buffer_page_va, buffer_page_pa) = P::alloc_dma(P::PAGE_SIZE);
            recv_queue[i] = E1000RecvDesc {
                addr: buffer_page_pa as u64,
                ..Default::default()
            };
            recv_buffers.push(buffer_page_va);
        }

        fence(Ordering::Release);
        e1000[E1000_RDT].write((recv_queue.len() - 1) as u32);
        // EN | BAM | BSIZE=3 | BSEX | SECRC
        // BSIZE=3 | BSEX means buffer size = 4096
        e1000[E1000_RCTL].write((1 << 1) | (1 << 15) | (3 << 16) | (1 << 25) | (1 << 26)); // RCTL
        e1000[E1000_RDTR].write(0); // interrupt after every received packet (no timer)
        e1000[E1000_RADV].write(0); // interrupt after every packet (no timer)
                                    // enable interrupt
                                    // clear interrupt
        e1000[E1000_ICR].write(e1000[E1000_ICR].read());
        // RXT0
        e1000[E1000_IMS].write(1 << 7); // IMS

        // clear interrupt
        e1000[E1000_ICR].write(e1000[E1000_ICR].read());
        e1000[E1000_STATUS].read();

        E1000 {
            header,
            size,
            mac,
            provider: PhantomData,
            registers: e1000,
            stats: Statistics {
                tx_queue_len: send_queue.len(),
                ..Default::default()
            },
            send_queue,
            send_buffers,
            recv_queue,
            recv_buffers,
            rx_next: 0,
            rx_tail: None,
            tx_next: 0,
            discard_rx: false,
        }
    }

    pub fn link_up(&self) -> bool {
        self.registers[E1000_STATUS].read() & E1000Status::LU.bits() != 0
    }

    pub fn handle_interrupt(&mut self) -> bool {
        let icr = self.registers[E1000_ICR].read();
        if icr != 0 {
            // clear it
            self.registers[E1000_ICR].write(icr);
            true
        } else {
            false
        }
    }

    /// Lend a completed DMA frame to the stack. The companion token can
    /// only transmit. Neither token can recycle or free the RX descriptor.
    pub fn receive(&mut self, budget: &mut usize) -> Option<(&mut [u8], Transmit<'_, P>)> {
        if !self.can_send() {
            return None;
        }
        while *budget != 0 {
            let idx = self.rx_next;
            let desc = &mut self.recv_queue[idx];
            let status = unsafe { read_volatile(&desc.status) };
            if status & 1 == 0 {
                break;
            }
            // DD publishes the length and frame. Charge malformed and
            // multi-descriptor packets to the same budget as valid traffic.
            fence(Ordering::Acquire);
            *budget -= 1;
            let len = unsafe { read_volatile(&desc.len) } as usize;
            let errors = unsafe { read_volatile(&desc.error) };
            let eop = status & 2 != 0;
            let first = !self.discard_rx;
            self.discard_rx = !eop;
            unsafe { write_volatile(&mut desc.status, 0) };
            self.rx_tail = Some(idx);
            self.rx_next = (idx + 1) % self.recv_queue.len();
            if errors != 0 {
                self.stats.rx_errors += 1;
            }
            if !first {
                continue;
            }
            if eop && errors == 0 && (14..=P::PAGE_SIZE).contains(&len) {
                // SAFETY: each descriptor owns one distinct page. The NIC
                // cannot write this page again until RDT advances. The
                // exclusive borrow prevents finish_rx or Drop until both
                // tokens have expired. TX accesses only the send ring.
                let frame =
                    unsafe { slice::from_raw_parts_mut(self.recv_buffers[idx] as *mut u8, len) };
                if frame.iter().any(|&b| b != 0) {
                    self.stats.rx_packets += 1;
                    self.stats.rx_bytes += len as u64;
                    return Some((frame, Transmit(self)));
                }
            }
            self.stats.rx_dropped += 1;
        }
        None
    }

    /// Return only consumed descriptors, once per interface poll. Check
    /// DD again to catch packets arriving while the stack ran.
    pub fn finish_rx(&mut self) -> bool {
        if let Some(idx) = self.rx_tail.take() {
            fence(Ordering::Release);
            self.registers[E1000_RDT].write(idx as u32);
        }
        unsafe { read_volatile(&self.recv_queue[self.rx_next].status) & 1 != 0 }
    }

    pub fn transmit(&mut self) -> Option<Transmit<'_, P>> {
        self.can_send().then_some(Transmit(self))
    }

    pub fn can_send(&self) -> bool {
        // Every submitted descriptor requests writeback (RS). Keep one
        // slot free so that a full ring never looks empty to the NIC.
        let next = (self.tx_next + 1) % self.send_queue.len();
        unsafe {
            read_volatile(&self.send_queue[self.tx_next].status) & 1 != 0
                && read_volatile(&self.send_queue[next].status) & 1 != 0
        }
    }

    pub fn send(&mut self, buffer: &[u8]) -> bool {
        if buffer.len() > P::PAGE_SIZE || !self.can_send() {
            self.stats.tx_dropped += 1;
            return false;
        }
        fence(Ordering::Acquire);
        let idx = self.tx_next;
        let target =
            unsafe { slice::from_raw_parts_mut(self.send_buffers[idx] as *mut u8, buffer.len()) };
        target.copy_from_slice(buffer);
        let desc = &mut self.send_queue[idx];
        desc.len = buffer.len() as u16;
        desc.cmd = (1 << 3) | (1 << 1) | 1; // RS | IFCS | EOP
        unsafe {
            write_volatile(&mut desc.status, 0);
        }
        fence(Ordering::Release);
        self.tx_next = (idx + 1) % self.send_queue.len();
        self.registers[E1000_TDT].write(self.tx_next as u32);
        self.stats.tx_packets += 1;
        self.stats.tx_bytes += buffer.len() as u64;
        true
    }
}

/// Restricted view while an RX page may be borrowed by smoltcp.
/// Keep the inner reference private so RX ownership cannot change.
pub struct Transmit<'a, P: Provider>(&'a mut E1000<P>);

impl<P: Provider> Transmit<'_, P> {
    pub fn send(&mut self, data: &[u8]) -> bool {
        self.0.send(data)
    }

    pub fn can_send(&self) -> bool {
        self.0.can_send()
    }
}

impl<P: Provider> Drop for E1000<P> {
    fn drop(&mut self) {
        P::dealloc_dma(self.send_queue.as_ptr() as usize, P::PAGE_SIZE);
        P::dealloc_dma(self.recv_queue.as_ptr() as usize, P::PAGE_SIZE);
        for &send_buffer in self.send_buffers.iter() {
            P::dealloc_dma(send_buffer, P::PAGE_SIZE);
        }
        for &recv_buffer in self.recv_buffers.iter() {
            P::dealloc_dma(recv_buffer, P::PAGE_SIZE);
        }
    }
}

const E1000_STATUS: usize = 0x0008 / 4;
const E1000_ICR: usize = 0x00C0 / 4;
const E1000_IMS: usize = 0x00D0 / 4;
const E1000_IMC: usize = 0x00D8 / 4;
const E1000_RCTL: usize = 0x0100 / 4;
const E1000_TCTL: usize = 0x0400 / 4;
const E1000_TIPG: usize = 0x0410 / 4;
const E1000_RDBAL: usize = 0x2800 / 4;
const E1000_RDBAH: usize = 0x2804 / 4;
const E1000_RDLEN: usize = 0x2808 / 4;
const E1000_RDH: usize = 0x2810 / 4;
const E1000_RDT: usize = 0x2818 / 4;
const E1000_TDBAL: usize = 0x3800 / 4;
const E1000_TDBAH: usize = 0x3804 / 4;
const E1000_TDLEN: usize = 0x3808 / 4;
const E1000_TDH: usize = 0x3810 / 4;
const E1000_TDT: usize = 0x3818 / 4;
const E1000_MTA: usize = 0x5200 / 4;
const E1000_RAL: usize = 0x5400 / 4;
const E1000_RAH: usize = 0x5404 / 4;
const E1000_RDTR: usize = 0x02820 / 4; /* RX Delay Timer */
const E1000_RADV: usize = 0x0282C / 4; /* RX Interrupt Absolute Delay Timer */
