//! The PCIe port of the N1, which provides Wi-Fi and Bluetooth in recent
//! MacBooks. iBoot leaves the port without power and the chip in reset.
//! bring_up() starts both, up to the point where the boot ROM of the N1
//! answers and waits for its firmware.
//!
//! The order of the accesses is that of macOS on the J716s, as recorded in
//! contrib/pending/hv/captures/DECODE-N1-DEEP-20261109.md of
//! github.com/rolotrealanis98/m5pro-linux (MIT). The power domains, the reset
//! and the time limits follow the m1n1 patches 0023 and 0026 in the same
//! repository, which are licensed under GPL-2.0-or-later. Like macOS and
//! unlike these patches, this does not write the PHY parameters that the port
//! shares with the SSD. The link works without them.
//!
//! This file only depends on core so that tools/n1.rs can test it on the host.
use super::smc::Failure;
use core::fmt::Arguments;

/// The register ranges, in the order of the device tree.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Block {
    /// Power domains.
    Power,
    Gpio,
    /// Configuration space of the root port.
    Root,
    /// Configuration space of the first function of the N1.
    Endpoint,
    /// Shared by all ports of the controller, like the next two.
    Common,
    Clock,
    Phy,
    /// The PHY lanes of the four ports, 16 KiB each. Ours is the first.
    Lanes,
    Port,
    /// Status of the PHY's power supply.
    Supply,
}

pub const BLOCKS: usize = Block::Supply as usize + 1;

pub trait Host {
    fn read(&self, block: Block, offset: usize) -> u32;
    fn write(&self, block: Block, offset: usize, value: u32);
    fn delay(&self, microseconds: u64);
    fn log(&self, text: Arguments);
}

/// The N1 before and after it has received firmware.
const BOOT_ROM: u32 = 0x1900_106b;
const RUNNING: u32 = 0x1901_106b;

/// The pad that holds the PCIe reset signal (PERST#).
const RESET_PAD: usize = 4 * 80;
const PAD_LOCKED: u32 = 1 << 21;
const PAD_MODE: u32 = 0x27f;
const PAD_LOW: u32 = 0x202;
const PAD_HIGH: u32 = 0x203;

// Registers of the port.
const LINK_CONTROL: usize = 0x80;
const RESET_STATUS: usize = 0xa8;
const LINK_STATUS: usize = 0x208;
const LINK_UP: u32 = 1;
const LINK_BUSY: u32 = 1 << 2;
const CLOCKS: usize = 0x800;
const PORT_STATUS: usize = 0x804;
const PORT_RESET: usize = 0x82c;
/// Which DMA stream each function uses, and the map of message interrupts.
const STREAMS: usize = 0x3000;
const MESSAGES: usize = 0x3800;

const PORT_DEFAULTS: [(usize, u32); 19] = [
    (0x088, 0x110),
    (0x100, 0xffff_ffff),
    (0x148, 0xffff_ffff),
    (0x210, 0xffff_ffff),
    (LINK_CONTROL, 0),
    (0x084, 0),
    // Mask all interrupts. macOS leaves four of them open.
    (0x104, 0xffff_ffff),
    (0x124, 0x100),
    (0x16c, 0),
    (0x13c, 0),
    (CLOCKS, 0x10_0100),
    (0x808, 0x10_01ff),
    (PORT_RESET, 0x1_0000),
    (0x130, 0x0302_0000),
    (0x140, 0x10),
    (0x144, 0x25_3770),
    (0x21c, 0),
    (0x834, 0),
    (0x83c, 0),
];

struct Registers<'a, H>(&'a H);

impl<H: Host> Registers<'_, H> {
    fn read(&self, block: Block, offset: usize) -> u32 {
        self.0.read(block, offset)
    }

    fn write(&self, block: Block, offset: usize, value: u32) {
        self.0.write(block, offset, value);
    }

    fn change(&self, block: Block, offset: usize, clear: u32, set: u32) {
        self.write(block, offset, self.read(block, offset) & !clear | set);
    }

    /// Wait until the bits in the mask have this value.
    fn wait(
        &self,
        step: &'static str,
        (block, offset): (Block, usize),
        (mask, value): (u32, u32),
        milliseconds: u32,
    ) -> Result<u32, Failure> {
        let mut left = milliseconds * 100;
        loop {
            let current = self.read(block, offset);
            if current & mask == value {
                return Ok(current);
            }
            if left == 0 {
                return Err(Failure(step, Some(current)));
            }
            left -= 1;
            self.0.delay(10);
        }
    }

    /// Hold the link in reset, unless something already uses the port.
    fn claim(&self) -> Result<(), Failure> {
        let root = self.read(Block::Common, 0x58);
        let link = self.read(Block::Port, LINK_STATUS);
        if root & 1 != 0 || link & LINK_UP != 0 {
            return Err(Failure("the PCIe port is already in use", Some(link)));
        }
        let pad = self.read(Block::Gpio, RESET_PAD);
        if pad & PAD_LOCKED != 0 {
            return Err(Failure("the PCIe reset pad is locked", Some(pad)));
        }
        self.write(Block::Gpio, RESET_PAD, pad & !PAD_MODE | PAD_LOW);
        Ok(())
    }

    fn power_up(&self) -> Result<(), Failure> {
        // The SSD needs these domains too, so they must already be active.
        for offset in [0x118, 0x138, 0x258] {
            let state = self.read(Block::Power, offset);
            if state & 0xf0 != 0xf0 {
                return Err(Failure("a shared power domain is off", Some(state)));
            }
        }
        // Keep the port's own domains on instead of letting them idle. Bits 8
        // and 9 only record that they did.
        for offset in [0x148, 0x1b0, 0x280] {
            self.change(Block::Power, offset, 1 << 28 | 0x30f, 0xf);
            let place = (Block::Power, offset);
            self.wait("a power domain stays off", place, (0xf0, 0xf0), 100)?;
        }
        let supply = (Block::Supply, 0x494);
        self.wait("the PHY has no supply", supply, (2, 0), 100)?;
        Ok(())
    }

    /// Start the clocks and the PHY that all ports share.
    fn start_controller(&self) -> Result<(), Failure> {
        let status = (Block::Phy, 8);
        self.write(Block::Common, 4, 0);
        self.change(Block::Phy, 0, 1 << 26, 0);
        for lane in 0..4 {
            self.change(Block::Lanes, lane * 0x4000, 1 << 28, 0);
        }
        let clock = (Block::Clock, 0);
        self.wait("no PCIe clock", clock, (1 << 31, 1 << 31), 250)?;
        self.change(Block::Phy, 4, 0, 1 << 4);
        self.wait("the PHY does not start", status, (1 << 4, 1 << 4), 250)?;
        self.change(Block::Phy, 4, 1 << 5, 0);
        self.wait("the PHY does not get ready", status, (1, 1), 250)?;
        self.change(Block::Clock, 0, 0, 1);
        self.change(Block::Phy, 0, 0, 1 << 27);
        self.write(Block::Common, 0x54, 0x140);
        self.change(Block::Common, 0x50, 0, 1);
        let ready = (Block::Common, 0x58);
        self.wait("the PCIe controller does not run", ready, (1, 1), 250)?;
        Ok(())
    }

    fn enable_port(&self) -> Result<(), Failure> {
        for (offset, value) in PORT_DEFAULTS {
            self.write(Block::Port, offset, value);
        }
        for offset in (STREAMS..STREAMS + 0x100).chain(MESSAGES..MESSAGES + 0x400) {
            if offset % 4 == 0 {
                self.write(Block::Port, offset, 0);
            }
        }
        for offset in [0x140, 0x8a8, 0x8ac, CLOCKS] {
            self.change(Block::Port, offset, 0, 1);
        }
        self.change(Block::Port, PORT_RESET, 0, 1);
        let status = (Block::Port, RESET_STATUS);
        self.wait("the port stays in reset", status, (1, 1), 20)?;
        self.change(Block::Port, PORT_RESET, 1 << 16, 0);
        let status = (Block::Port, PORT_STATUS);
        self.wait("the port does not get ready", status, (1, 1), 250)?;
        let status = (Block::Port, LINK_STATUS);
        self.wait("the port stays busy", status, (LINK_BUSY, 0), 250)?;
        Ok(())
    }

    /// Limit the root port to one lane and 8 GT/s, which is what the N1 has.
    fn configure_root(&self) -> Result<(), Failure> {
        let id = self.read(Block::Root, 0);
        let capability = self.read(Block::Root, 0x70);
        if id != 0x100c_106b || capability & 0xff != 0x10 {
            return Err(Failure("unknown PCIe root port", Some(id)));
        }
        let change = |offset, clear, set| self.change(Block::Root, offset, clear, set);
        // Unlock registers that are normally read-only.
        change(0x8bc, 0, 1);
        change(0x78, 0x7000, 0);
        change(0x194, 0, 2);
        change(0xb80, 0xff_ffff, 0x7f_1e1e);
        change(0xb88, 0xff_ffff, 0x7f_1e1e);
        // Equalization at 8 GT/s. The first write selects that speed.
        change(0x890, 3 << 24, 0);
        self.write(Block::Root, 0x154, 0x7575_7575);
        change(0x8a8, 1 << 12, 0);
        change(0x194, 0, 1);
        // The upper halves of these two are status bits that a one clears.
        change(0xa0, 0xffff_000f, 3);
        change(0x710, 0x3f << 16, 1 << 16);
        change(0x80c, 0x1f << 8, 1 << 17 | 1 << 8);
        change(0x7c, 0x3f << 4, 1 << 4);
        change(0x8bc, 1, 0);
        change(0x80, 0xffff_0000, 0x400);
        Ok(())
    }

    fn start_link(&self) -> Result<(), Failure> {
        let lane = (Block::Lanes, 0);
        for (request, answer) in [(1, 1 << 2), (1 << 1, 1 << 3)] {
            self.change(Block::Lanes, 0, 0, request);
            self.wait("no clock for the link", lane, (answer, answer), 50)?;
        }
        self.change(Block::Lanes, 0, 1 << 4, 0);
        self.0.delay(1000);
        self.change(Block::Lanes, 0, 0, 1 << 9);
        self.change(Block::Lanes, 0, 0, 1 << 10);
        // The clock must be stable for 100 us before the reset ends.
        self.0.delay(1000);
        self.change(Block::Gpio, RESET_PAD, PAD_MODE, PAD_HIGH);
        self.change(Block::Port, LINK_CONTROL, 0, 1);
        let status = (Block::Port, LINK_STATUS);
        self.wait("the N1 does not answer", status, (LINK_UP, LINK_UP), 1000)?;
        // PCIe devices may take this long before the first access.
        self.0.delay(100_000);
        Ok(())
    }

    fn identify(&self) -> Result<(), Failure> {
        // An access without a link can stall the machine.
        let status = (Block::Port, LINK_STATUS);
        self.wait("the link went down", status, (LINK_UP, LINK_UP), 0)?;
        let link = self.read(Block::Root, 0x80) >> 16;
        let (speed, width) = (link & 15, link >> 4 & 0x3f);
        self.0.log(format_args!("PCIe link is Gen{speed} x{width}"));
        // The N1 is device 0 on bus 1, and there are no others.
        self.change(Block::Root, 0x18, 0xff_ffff, 0x1_0100);
        let id = (Block::Endpoint, 0);
        match self.wait("no device on the link", id, (0xffff, 0x106b), 1000)? {
            BOOT_ROM => Ok(()),
            RUNNING => Err("the N1 still runs its old firmware".into()),
            id => Err(Failure("the device is not an N1", Some(id))),
        }
    }
}

/// Start the port and the N1. `power` switches the chip on or off. This only
/// works once after a cold start, and nothing is undone after a failure.
pub fn bring_up<H: Host>(
    host: &H,
    mut power: impl FnMut(bool) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let registers = Registers(host);
    host.log(format_args!("switching on the PCIe controller"));
    // Registers without power must not be read.
    registers.power_up()?;
    registers.claim()?;
    registers.start_controller()?;
    host.log(format_args!("resetting the chip"));
    // A chip that still runs firmware needs more than 50 ms to stop.
    power(false)?;
    host.delay(250_000);
    power(true)?;
    host.delay(150_000);
    host.log(format_args!("starting the PCIe link"));
    registers.enable_port()?;
    registers.configure_root()?;
    registers.start_link()?;
    registers.identify()?;
    host.log(format_args!("found 106b:1900, the N1 waits for firmware"));
    Ok(())
}
