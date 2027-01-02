//! The PCIe port of the N1, which provides Wi-Fi and Bluetooth in recent
//! MacBooks. iBoot leaves the port without power and the chip in reset.
//! bring_up() starts both, up to the point where the boot ROM of the N1
//! answers and waits for its firmware. The chip only runs the firmware after
//! restart_link().
//!
//! The order of the accesses is that of macOS on the J716s, as recorded in
//! contrib/pending/hv/captures/DECODE-N1-DEEP-20261109.md of
//! github.com/rolotrealanis98/m5pro-linux (MIT). The power domains, the reset
//! and the time limits follow the m1n1 patches 0023 and 0026 in the same
//! repository, which are licensed under GPL-2.0-or-later. These patches also
//! write the parameters of the PHY. That is not necessary after iBoot.
//!
//! This file only depends on core so that tools/n1.rs can test it on the host.
use super::smc::{self, Failure, Smc};
use core::{fmt::Arguments, future::Future};

/// The register ranges, in the order of the device tree.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Block {
    /// Power domains.
    Power,
    Gpio,
    /// Configuration space of the root port.
    Root,
    /// Configuration space of the N1, with FUNCTION bytes for each function.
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
    /// Translates the addresses that the N1 accesses.
    Dart,
    /// Registers of the N1 itself, 64 KiB for each function. They only exist
    /// after the loader has assigned their address. All other blocks belong to
    /// the Mac.
    Chip,
}

pub const BLOCKS: usize = Block::Chip as usize + 1;
pub const FUNCTION: usize = 0x1000;

pub trait Host {
    fn read(&self, block: Block, offset: usize) -> u32;
    fn write(&self, block: Block, offset: usize, value: u32);
    /// Wait, starting when all earlier writes have arrived.
    fn delay(&self, microseconds: u64);
    /// Let others use the processor for at least this time.
    fn sleep(&self, milliseconds: u64) -> impl Future<Output = ()> + Send;
    /// Keep the order of all accesses to memory and registers before and after
    /// this.
    fn sync(&self);
    fn log(&self, text: Arguments);
}

/// The N1 before and after it has received firmware.
const BOOT_ROM: u32 = 0x1900_106b;
const RUNNING: u32 = 0x1901_106b;

/// The power line of the N1. The SMC takes its level in bit 0.
const POWER_KEY: &[u8; 4] = b"gP13";
const POWER_OFF: u32 = 0x80_0000;
const POWER_ON: u32 = 0x80_0001;

/// The pad that holds the PCIe reset signal (PERST#).
const RESET_PAD: usize = 4 * 80;
const PAD_LOCKED: u32 = 1 << 21;
const PAD_MODE: u32 = 0x27f;
const PAD_LOW: u32 = 0x202;
const PAD_HIGH: u32 = 0x203;

// Registers of the controller.
const RUN: usize = 0x50;
const READY: usize = 0x58;

// Registers of the port.
const LINK_CONTROL: usize = 0x80;
const RESET_STATUS: usize = 0xa8;
const LINK_STATUS: usize = 0x208;
const LINK_UP: u32 = 1;
const LINK_BUSY: u32 = 1 << 2;
/// The chip has agreed to lose the link.
const LINK_ASLEEP: u32 = 1 << 6;
const INTERRUPTS: usize = 0x100;
const CLOCKS: usize = 0x800;
const PORT_STATUS: usize = 0x804;
const PORT_RESET: usize = 0x82c;
/// Which DMA stream each function uses, and the map of message interrupts.
const STREAMS: usize = 0x3000;
const MESSAGES: usize = 0x3800;

// Registers of the root port and of the N1.
pub const COMMAND: usize = 4;
/// The bits of the command that allow accesses and DMA.
pub const MEMORY: u32 = 2;
pub const DMA: u32 = 4;
const BUSES: usize = 0x18;
/// The control of the link, with its status in the upper half.
const ROOT_LINK: usize = 0x80;
/// The data link layer is active.
const DATA_LINK: u32 = 1 << 29;

// Identifiers of capabilities.
const POWER: u32 = 1;
pub const MESSAGE_INTERRUPTS: u32 = 5;
const PCIE: u32 = 0x10;

const PORT_DEFAULTS: [(usize, u32); 13] = [
    (0x088, 0x110),
    (INTERRUPTS, 0xffff_ffff),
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
];

/// These follow after the tables are empty.
const PORT_SETTINGS: [(usize, u32); 6] = [
    (0x130, 0x0302_0000),
    (0x140, 0x10),
    (0x144, 0x25_3770),
    (0x21c, 0),
    (0x834, 0),
    (0x83c, 0),
];

pub struct Registers<'a, H>(pub &'a H);

impl<H: Host> Registers<'_, H> {
    pub fn read(&self, block: Block, offset: usize) -> u32 {
        self.0.read(block, offset)
    }

    pub fn write(&self, block: Block, offset: usize, value: u32) {
        self.0.write(block, offset, value);
    }

    pub fn change(&self, block: Block, offset: usize, clear: u32, set: u32) {
        self.write(block, offset, self.read(block, offset) & !clear | set);
    }

    /// Wait until the register has an accepted value.
    fn poll(
        &self,
        step: &'static str,
        (block, offset): (Block, usize),
        accept: impl Fn(u32) -> bool,
        milliseconds: u32,
    ) -> Result<(), Failure> {
        let mut left = milliseconds * 100;
        loop {
            let current = self.read(block, offset);
            if accept(current) {
                return Ok(());
            }
            if left == 0 {
                return Err(Failure(step, Some(current.into())));
            }
            left -= 1;
            self.0.delay(10);
        }
    }

    /// Wait until the bits in the mask have this value.
    pub fn wait(
        &self,
        step: &'static str,
        place: (Block, usize),
        (mask, value): (u32, u32),
        milliseconds: u32,
    ) -> Result<(), Failure> {
        self.poll(step, place, |now| now & mask == value, milliseconds)
    }

    fn power_up(&self) -> Result<(), Failure> {
        // The SSD needs these domains too, so they must already be active.
        for offset in [0x118, 0x138, 0x258] {
            let place = (Block::Power, offset);
            self.wait("a shared power domain is off", place, (0xf0, 0xf0), 0)?;
        }
        // Nothing has changed yet, and without this pad there is no reset.
        let pad = (Block::Gpio, RESET_PAD);
        self.wait("the PCIe reset pad is locked", pad, (PAD_LOCKED, 0), 0)?;
        // Keep the port's own domains on instead of letting them idle, which
        // bit 28 allows. Bits 8 and 9 only record that they did.
        for offset in [0x148, 0x1b0, 0x280] {
            self.change(Block::Power, offset, 1 << 28 | 0x30f, 0xf);
            let place = (Block::Power, offset);
            let active = (1 << 28 | 0xf0, 0xf0);
            self.wait("a power domain stays off", place, active, 100)?;
        }
        let supply = (Block::Supply, 0x494);
        self.wait("the PHY has no supply", supply, (2, 0), 100)
    }

    /// Hold the link in reset, unless something already uses the port.
    fn claim(&self) -> Result<(), Failure> {
        // The controller also runs if one of its other ports is in use. Its
        // ready bit says nothing, because iBoot leaves it on.
        for (step, block, offset) in [
            ("the PCIe controller already runs", Block::Common, RUN),
            ("the PCIe port already has a link", Block::Port, LINK_STATUS),
            ("the PCIe port already trains", Block::Port, LINK_CONTROL),
        ] {
            self.wait(step, (block, offset), (1, 0), 0)?;
        }
        let phy = (Block::Phy, 8);
        self.wait("the PCIe PHY already runs", phy, (u32::MAX, 0), 0)?;
        self.change(Block::Gpio, RESET_PAD, PAD_MODE, PAD_LOW);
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
        self.change(Block::Common, RUN, 0, 1);
        let ready = (Block::Common, READY);
        self.wait("the PCIe controller does not run", ready, (1, 1), 250)
    }

    /// Let the chip start from its boot ROM.
    fn restart<S: smc::Host>(&self, smc: &mut Smc<S>) -> Result<(), Failure> {
        smc.write(POWER_KEY, POWER_OFF)?;
        // A chip that still runs firmware needs more than 50 ms to stop.
        self.0.delay(250_000);
        smc.write(POWER_KEY, POWER_ON)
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
        for (offset, value) in PORT_SETTINGS {
            self.write(Block::Port, offset, value);
        }
        for offset in [0x140, 0x8a8, 0x8ac, CLOCKS] {
            self.change(Block::Port, offset, 0, 1);
        }
        let status = (Block::Port, RESET_STATUS);
        // The answer to an earlier reset would count as the one to this.
        let over = |now| now & 0x1_0001 != 0x1_0001;
        self.poll("the last port reset does not end", status, over, 10)?;
        self.change(Block::Port, PORT_RESET, 0, 1);
        self.wait("the port stays in reset", status, (1, 1), 20)?;
        self.change(Block::Port, PORT_RESET, 1 << 16, 0);
        let status = (Block::Port, PORT_STATUS);
        self.wait("the port does not get ready", status, (1, 1), 250)?;
        let status = (Block::Port, LINK_STATUS);
        self.wait("the port stays busy", status, (LINK_BUSY, 0), 250)
    }

    /// Limit the root port to one lane and 8 GT/s, which is what the N1 has.
    fn configure_root(&self) -> Result<(), Failure> {
        let id = self.read(Block::Root, 0);
        let capability = self.read(Block::Root, 0x70);
        if id != 0x100c_106b || capability & 0xff != 0x10 {
            return Err(Failure("unknown PCIe root port", Some(id.into())));
        }
        let change = |offset, clear, set| self.change(Block::Root, offset, clear, set);
        // Unlock registers that are normally read-only.
        change(0x8bc, 0, 1);
        // The upper halves of this register, 0xa0 and ROOT_LINK are status bits
        // that a one clears.
        change(0x78, 0xffff_7000, 0);
        change(0x194, 0, 2);
        change(0xb80, 0xff_ffff, 0x7f_1e1e);
        change(0xb88, 0xff_ffff, 0x7f_1e1e);
        // Equalization at 8 GT/s. The first write selects that speed.
        change(0x890, 3 << 24, 0);
        self.write(Block::Root, 0x154, 0x7575_7575);
        change(0x8a8, 1 << 12, 0);
        change(0x194, 0, 1);
        change(0xa0, 0xffff_000f, 3);
        change(0x710, 0x3f << 16, 1 << 16);
        change(0x80c, 0x1f << 8, 1 << 17 | 1 << 8);
        change(0x7c, 0x3f << 4, 1 << 4);
        change(0x8bc, 1, 0);
        change(ROOT_LINK, 0xffff_0000, 0x400);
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

    /// An access to the N1 without a link can stall the machine.
    pub fn check_link(&self) -> Result<(), Failure> {
        let port = (Block::Port, PORT_STATUS);
        self.wait("the port stopped", port, (1, 1), 0)?;
        let link = (Block::Port, LINK_STATUS);
        let up = (LINK_UP | LINK_BUSY, LINK_UP);
        self.wait("the link went down", link, up, 0)?;
        let data = (Block::Root, ROOT_LINK);
        self.wait("the link carries no data", data, (DATA_LINK, DATA_LINK), 0)
    }

    /// The offset and the first register of a capability of a function.
    pub fn capability(&self, function: usize, id: u32) -> Option<(usize, u32)> {
        let read = |offset| self.read(Block::Endpoint, function * FUNCTION + offset);
        let mut offset = read(0x34) as usize & 0xfc;
        // The list cannot be longer than the space for it.
        for _ in 0..48 {
            if offset < 0x40 {
                break;
            }
            let register = read(offset);
            if register & 0xff == id {
                return Some((offset, register));
            }
            offset = register as usize >> 8 & 0xfc;
        }
        None
    }

    /// Stop the DMA of the N1 and let it sleep.
    fn suspend(&self) -> Result<(), Failure> {
        self.check_link()?;
        let find = |id| self.capability(0, id);
        let (power, _) = find(POWER).ok_or("the N1 has no power states")?;
        let (pcie, _) = find(PCIE).ok_or("the N1 is not a PCIe device")?;
        let chip = Block::Endpoint;
        self.write(chip, COMMAND, MEMORY);
        let pending = (chip, pcie + 8);
        self.wait(
            "the DMA of the N1 stays active",
            pending,
            (1 << 21, 0),
            1000,
        )?;
        // The last power state, from which the chip may wake the link.
        self.change(chip, power + 4, 1 << 15, 1 << 8 | 3);
        self.0.delay(10_000);
        Ok(())
    }

    /// Give a function its full power state. This can reset its registers.
    pub fn wake(&self, function: usize) {
        if let Some((power, _)) = self.capability(function, POWER) {
            let state = function * FUNCTION + power + 4;
            self.change(Block::Endpoint, state, 1 << 15 | 1 << 8 | 3, 0);
            // The time that PCIe allows for this.
            self.0.delay(10_000);
        }
    }

    /// Stop what enable_port() and start_link() have started.
    fn disable_port(&self) -> Result<(), Failure> {
        let (port, root, lanes) = (Block::Port, Block::Root, Block::Lanes);
        self.write(root, COMMAND, 0);
        self.change(root, BUSES, 0xff_ffff, 0);
        // Tell the chip that the link goes down.
        self.change(port, CLOCKS, 0, 1 << 8);
        self.write(port, 0x88, 0x11);
        self.wait(
            "the N1 does not release the link",
            (port, 0x88),
            (1, 0),
            500,
        )?;
        let asleep = (LINK_ASLEEP, LINK_ASLEEP);
        let status = (port, LINK_STATUS);
        if let Err(failure) = self.wait("the link stays awake", status, asleep, 500) {
            // The reset also ends it.
            self.0.log(format_args!("{failure}"));
        }
        self.change(Block::Gpio, RESET_PAD, PAD_MODE, PAD_LOW);
        self.change(lanes, 0, 1 << 31, 0);

        if self.read(port, PORT_STATUS) & 4 == 0 {
            self.wait("the port does not stop", (port, 0x820), (4, 4), 10)?;
        }
        let idle = |now| now & 0x1ff == 0 || now & 0xff_0000 == 0;
        self.poll("the port stays active", (port, 0x820), idle, 10)?;
        self.change(port, 0x13c, 0, 1 << 8);
        let awake = |now| now & 0x3f != 0x14;
        self.poll("the link stays idle", (root, 0x728), awake, 5)?;
        let status = (port, RESET_STATUS);
        self.wait("the port is in reset", status, (1, 1), 10)?;
        self.change(port, PORT_RESET, 0, 1 << 24);
        self.wait("the port refuses the reset", status, (1 << 16, 1 << 16), 20)?;
        for (clear, set) in [(0, 1 << 16), (1, 0), (1 << 24, 0)] {
            self.change(port, PORT_RESET, clear, set);
            self.0.delay(1);
        }
        self.change(port, 0x13c, 1 << 8, 0);

        for (clear, set) in [(1 << 10, 0), (1 << 9, 0), (0, 1 << 4), (1, 0), (2, 0)] {
            self.change(lanes, 0, clear, set);
        }
        self.write(port, INTERRUPTS, u32::MAX);
        self.change(port, CLOCKS, 1, 0);
        self.wait("the port stays ready", (port, PORT_STATUS), (1, 0), 250)
    }

    fn identify(&self) -> Result<u32, Failure> {
        self.check_link()?;
        let link = self.read(Block::Root, ROOT_LINK) >> 16;
        let (speed, width) = (link & 15, link >> 4 & 0x3f);
        self.0.log(format_args!("PCIe link is Gen{speed} x{width}"));
        // The N1 is device 0 on bus 1, and there are no others.
        let (mask, numbers) = (0xff_ffff, 0x1_0100);
        self.change(Block::Root, BUSES, mask, numbers);
        let buses = (Block::Root, BUSES);
        self.wait("the bus numbers are refused", buses, (mask, numbers), 0)?;
        // A device may take a second before it answers.
        let mut id = u32::MAX;
        for _ in 0..100 {
            self.check_link()?;
            id = self.read(Block::Endpoint, 0);
            if id & 0xffff == 0x106b {
                break;
            }
            self.0.delay(10_000);
        }
        match id {
            BOOT_ROM | RUNNING => Ok(id),
            id if id & 0xffff == 0x106b => Err(Failure("the device is not an N1", Some(id.into()))),
            id => Err(Failure("no device on the link", Some(id.into()))),
        }
    }
}

/// Start the port and the N1. This only works once after a cold start, and
/// nothing is undone after a failure.
pub fn bring_up<H: Host, S: smc::Host>(host: &H, mut smc: Smc<S>) -> Result<(), Failure> {
    let registers = Registers(host);
    let mut reset = || {
        host.log(format_args!("switching on the PCIe controller"));
        // Registers without power must not be read.
        registers.power_up()?;
        registers.claim()?;
        registers.start_controller()?;
        host.log(format_args!("resetting the chip"));
        registers.restart(&mut smc)
    };
    let result = reset();
    // Nothing here needs the SMC any more, and nobody would read its messages.
    if let Err(failure) = smc.close() {
        host.log(format_args!("{failure}"));
    }
    result?;
    host.delay(150_000);
    host.log(format_args!("starting the PCIe link"));
    registers.enable_port()?;
    registers.configure_root()?;
    registers.start_link()?;
    if registers.identify()? != BOOT_ROM {
        return Err("the N1 still runs its old firmware".into());
    }
    host.log(format_args!("found 106b:1900, the N1 waits for firmware"));
    Ok(())
}

/// Start the link again, but leave the power of the chip on. That makes a chip
/// with firmware run it. Afterwards the N1 sleeps and has lost its addresses.
///
/// The order is the one in which macOS gives up this port and starts it again.
/// This can take two seconds.
pub fn restart_link<H: Host>(host: &H) -> Result<(), Failure> {
    let registers = Registers(host);
    registers.suspend()?;
    registers.disable_port()?;
    registers.enable_port()?;
    registers.configure_root()?;
    registers.start_link()?;
    registers.identify().map(|_| ())
}
