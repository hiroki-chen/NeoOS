//! Host tests for the start of the N1 through the SMC and PCIe. Run with
//! rustc --edition=2021 --test tools/n1.rs -o n1-test && ./n1-test

#[allow(dead_code)]
#[path = "../kernel/src/drivers/apple/n1.rs"]
mod n1;
#[path = "../kernel/src/drivers/apple/rtkit.rs"]
mod rtkit;
#[path = "../kernel/src/drivers/apple/smc.rs"]
mod smc;

use n1::Block;
use smc::{Failure, Smc};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, VecDeque},
    fmt::Arguments,
    rc::Rc,
};

const MEMORY: u64 = 0x2_8de3_4000;
const KEY: u64 = 0x6750_3133; // gP13

/// What goes wrong in a test.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// The register never changes by itself.
    Stuck(Block, usize),
    /// Another value than after a cold start.
    Value(Block, usize, u32),
    /// The ID that the device on the link reports.
    Device(u32),
    SmcStopped,
    SmcSilent,
    SmcRefuses,
    SmcMemory,
    /// The SMC does not answer after the handshake.
    SmcDeaf,
}

/// The machine behind the registers. It only reacts to the right order.
struct Machine {
    fault: Fault,
    /// Microseconds.
    now: Cell<u64>,
    registers: RefCell<BTreeMap<(usize, usize), u32>>,
    mailbox: RefCell<VecDeque<(u64, u8)>>,
    /// The key value in the memory of the SMC.
    memory: Cell<u32>,
    /// When the chip got its power and when its link started.
    powered: Cell<Option<u64>>,
    off: Cell<Option<u64>>,
    linked: Cell<Option<u64>>,
    writes: RefCell<Vec<(Block, usize, u32)>>,
    sent: RefCell<Vec<(u64, u8)>>,
    log: RefCell<Vec<String>>,
}

#[derive(Clone)]
struct Fake(Rc<Machine>);

impl Fake {
    fn new(fault: Fault) -> Self {
        // The values that macOS found on the J716s.
        let mut registers: BTreeMap<_, _> = [
            (Block::Power, 0x118, 0xff),
            (Block::Power, 0x138, 0xf00_00ff),
            (Block::Power, 0x148, 0x1000_030f),
            (Block::Power, 0x1b0, 0x1400_024f),
            (Block::Power, 0x258, 0x2ff),
            (Block::Power, 0x280, 0x1000_030f),
            (Block::Supply, 0x494, 2),
            (Block::Gpio, 0x140, 0x7_6a02),
            (Block::Root, 0, 0x100c_106b),
            (Block::Root, 0x70, 0x42_0010),
            (Block::Root, 0x78, 0x10_2810),
            (Block::Root, 0x7c, 0x73_7825),
            (Block::Root, 0x80, 0x1011_0000),
            (Block::Root, 0xa0, 0x45),
            (Block::Root, 0x710, 0x3_0120),
            (Block::Root, 0x80c, 0x3013_02ff),
            (Block::Root, 0x890, 0x2000),
            (Block::Root, 0x8a8, 0xc00_1061),
            (Block::Root, 0x8bc, 0xb_ff48),
            (Block::Root, 0xb80, 0x1d20_3220),
            (Block::Root, 0xb88, 0x1d20_3220),
            (Block::Phy, 0, 0xf7c0_30d0),
            (Block::Phy, 4, 0x20),
            (Block::Port, 0x208, 0xc300_220c),
        ]
        .map(|(block, offset, value)| ((block as usize, offset), value))
        .into();
        for lane in 0..4 {
            registers.insert((Block::Lanes as usize, lane * 0x4000), 0x3300_0070);
        }
        if let Fault::Value(block, offset, value) = fault {
            registers.insert((block as usize, offset), value);
        }
        Self(Rc::new(Machine {
            fault,
            now: Cell::new(0),
            registers: RefCell::new(registers),
            mailbox: RefCell::default(),
            memory: Cell::new(0),
            powered: Cell::new(None),
            off: Cell::new(None),
            linked: Cell::new(None),
            writes: RefCell::default(),
            sent: RefCell::default(),
            log: RefCell::default(),
        }))
    }

    fn get(&self, block: Block, offset: usize) -> u32 {
        let registers = self.0.registers.borrow();
        *registers.get(&(block as usize, offset)).unwrap_or(&0)
    }

    /// What the hardware does by itself.
    fn react(&self, block: Block, offset: usize, set: u32) {
        if self.0.fault != Fault::Stuck(block, offset) {
            let value = self.get(block, offset);
            self.0
                .registers
                .borrow_mut()
                .insert((block as usize, offset), value | set);
        }
    }

    fn clear(&self, block: Block, offset: usize, clear: u32) {
        if self.0.fault != Fault::Stuck(block, offset) {
            let value = self.get(block, offset);
            self.0
                .registers
                .borrow_mut()
                .insert((block as usize, offset), value & !clear);
        }
    }

    fn active(&self) -> bool {
        [0x148, 0x1b0, 0x280]
            .iter()
            .all(|&offset| self.get(Block::Power, offset) & 0x1000_00ff == 0xff)
    }

    /// An access to a block without power raises an exception.
    fn check_power(&self, block: Block) {
        if !matches!(block, Block::Power | Block::Gpio) {
            assert!(self.active(), "{block:?} has no power");
        }
    }

    fn since(&self, start: &Cell<Option<u64>>) -> u64 {
        start.get().map_or(0, |start| self.0.now.get() - start)
    }

    fn answer(&self, message: u64, endpoint: u8) {
        self.0.mailbox.borrow_mut().push_back((message, endpoint));
    }

    fn run(&self) -> Result<(), Failure> {
        let mut smc = Smc::open(self.clone())?;
        n1::bring_up(self, |on| smc.write(b"gP13", 0x80_0000 | on as u32))
    }

    fn written(&self, block: Block) -> Vec<(usize, u32)> {
        let writes = self.0.writes.borrow();
        let ours = writes.iter().filter(|write| write.0 == block);
        ours.map(|write| (write.1, write.2)).collect()
    }
}

impl n1::Host for Fake {
    fn read(&self, block: Block, offset: usize) -> u32 {
        self.check_power(block);
        let value = match (block, offset) {
            (Block::Clock, 0) if self.active() => 0x8030_0000 | self.get(block, offset),
            (Block::Endpoint, 0) => {
                // Without a link this stalls the machine.
                assert!(self.get(Block::Port, 0x208) & 1 != 0);
                assert!(self.since(&self.0.linked) >= 100_000);
                assert_eq!(self.get(Block::Root, 0x18) & 0xff_ffff, 0x1_0100);
                match self.0.fault {
                    Fault::Device(id) => id,
                    _ if self.since(&self.0.linked) < 300_000 => u32::MAX,
                    _ => 0x1900_106b,
                }
            }
            (Block::Endpoint, _) => panic!("unexpected access"),
            _ => self.get(block, offset),
        };
        match self.0.fault {
            Fault::Stuck(Block::Clock, 0) if block == Block::Clock => 0,
            _ => value,
        }
    }

    fn write(&self, block: Block, offset: usize, value: u32) {
        assert_eq!(offset % 4, 0);
        self.0.writes.borrow_mut().push((block, offset, value));
        // The upper half of the link control is the status, which stays.
        let value = match (block, offset) {
            (Block::Root, 0x80) => value & 0xffff | self.get(block, offset) & 0xffff_0000,
            _ => value,
        };
        let old = self
            .0
            .registers
            .borrow_mut()
            .insert((block as usize, offset), value)
            .unwrap_or(0);
        let rises = |bit: u32| value & !old & bit != 0;
        self.check_power(block);
        match (block, offset) {
            (Block::Power, _) => {
                self.react(block, offset, (value & 15) << 4);
                if self.active() {
                    self.clear(Block::Supply, 0x494, 2);
                }
            }
            (Block::Phy, 4) if rises(1 << 4) => self.react(block, 8, 1 << 4),
            (Block::Phy, 4) if old & !value & 1 << 5 != 0 => self.react(block, 8, 1),
            (Block::Common, 0x50) if value & 1 != 0 => {
                assert_eq!(self.get(Block::Phy, 8), 0x11);
                assert_ne!(self.get(Block::Clock, 0) & 1, 0);
                self.react(block, 0x58, 1);
            }
            (Block::Port, 0x82c) if value == 0x1_0001 => self.react(block, 0xa8, 1),
            (Block::Port, 0x82c) if value == 1 => {
                assert_eq!(self.get(block, 0x800) & 1, 1);
                self.react(block, 0x804, 5);
                self.clear(block, 0x208, 1 << 2);
            }
            (Block::Lanes, 0) => {
                assert_eq!(value & 1 << 28, 0);
                self.react(block, 0, (value & 3) << 2);
            }
            (Block::Gpio, 0x140) => {
                if value & 1 != 0 {
                    assert_eq!(self.get(Block::Lanes, 0), 0x2300_066f);
                }
            }
            (Block::Port, 0x80) if value & 1 != 0 => {
                // The reset signal is off and the chip has started.
                assert_eq!(self.get(Block::Gpio, 0x140), 0x7_6a03);
                assert!(self.since(&self.0.powered) >= 100_000);
                assert_eq!(self.get(Block::Root, 0x7c) & 0x3f0, 0x10);
                self.0.linked.set(Some(self.0.now.get()));
                self.react(block, 0x208, 1);
                self.react(Block::Root, 0x80, 0x2000_0000);
            }
            (Block::Root, 0x18) => assert!(self.0.linked.get().is_some()),
            _ => (),
        }
    }

    fn delay(&self, microseconds: u64) {
        self.0.now.set(self.0.now.get() + microseconds);
    }

    fn log(&self, text: Arguments) {
        self.0.log.borrow_mut().push(text.to_string());
    }
}

impl rtkit::Mailbox for Fake {
    fn running(&self) -> bool {
        self.0.fault != Fault::SmcStopped
    }

    fn start(&self) {
        panic!("only the firmware starts the SMC");
    }

    fn writable(&self) -> bool {
        true
    }

    fn send(&self, message: u64, endpoint: u8) {
        self.0.sent.borrow_mut().push((message, endpoint));
        if self.0.fault == Fault::SmcSilent {
            return;
        }
        match (endpoint, message >> 52) {
            (0, 6) => self.answer(1 << 52 | 12 << 16 | 11, 0),
            (0, 2) => self.answer(8 << 52 | 1 << 51 | 1 << 32 | 1, 0),
            (0, 8) => self.answer(7 << 52 | 0x220, 0),
            (0, 0xb) => self.answer(0xb << 52 | 0x20, 0),
            (0, 5) => assert_eq!(message, 0x0050_0020_0000_0002),
            (0x20, _) => self.request(message),
            _ => panic!("unexpected message {message:#x}"),
        }
    }

    fn receive(&self) -> Option<(u64, u8)> {
        self.0.mailbox.borrow_mut().pop_front()
    }
}

impl Fake {
    fn request(&self, message: u64) {
        if self.0.fault == Fault::SmcDeaf {
            return;
        }
        if message & 0xff == 0x17 {
            return self.answer(MEMORY, 0x20);
        }
        assert_eq!((message >> 32, message & 0xff_0fff), (KEY, 0x4_0011));
        let sequence = message & 0xf000;
        if self.0.fault == Fault::SmcRefuses {
            return self.answer(sequence | 0x84, 0x20);
        }
        let value = self.0.memory.get();
        // The chip must be in PCIe reset and have been off for long enough.
        assert_eq!(self.get(Block::Gpio, 0x140) & 0x27f, 0x202);
        match value {
            0x80_0000 => self.0.off.set(Some(self.0.now.get())),
            0x80_0001 => {
                assert!(self.since(&self.0.off) >= 250_000);
                self.0.powered.set(Some(self.0.now.get()));
            }
            _ => panic!("unexpected value {value:#x}"),
        }
        // A notification and a stale answer come first.
        self.answer(0x7203_0000_0000_0018, 0x20);
        self.answer((sequence + 0x1000) & 0xf000 | 0x84, 0x20);
        self.answer(4 << 16 | sequence, 0x20);
    }
}

impl smc::Host for Fake {
    type Mailbox = Self;

    fn mailbox(&self) -> &Self {
        self
    }

    fn now(&self) -> u64 {
        self.0.now.get() / 1000
    }

    fn delay(&self, microseconds: u64) {
        n1::Host::delay(self, microseconds);
    }

    fn store(&self, address: u64, value: u32) -> bool {
        assert_eq!(address, MEMORY);
        self.0.memory.set(value);
        self.0.fault != Fault::SmcMemory
    }
}

#[test]
fn cold_start() {
    let fake = Fake::new(Fault::None);
    // A message that the boot loader did not read.
    fake.answer(0x84, 0x20);
    assert_eq!(fake.run(), Ok(()));
    assert_eq!(
        *fake.0.log.borrow(),
        [
            "switching on the PCIe controller",
            "resetting the chip",
            "starting the PCIe link",
            "PCIe link is Gen1 x1",
            "found 106b:1900, the N1 waits for firmware",
        ]
    );
    // These are the values that macOS ends up with.
    for (block, offset, value) in [
        (Block::Phy, 0, 0xfbc0_30d0),
        (Block::Phy, 4, 0x10),
        (Block::Common, 0x54, 0x140),
        (Block::Lanes, 0xc000, 0x2300_0070),
        (Block::Port, 0x140, 0x11),
        (Block::Port, 0x144, 0x25_3770),
        (Block::Port, 0x8a8, 1),
        (Block::Port, 0x8ac, 1),
        (Block::Port, 0x82c, 1),
        (Block::Root, 0x78, 0x10_0810),
        (Block::Root, 0x7c, 0x73_7815),
        (Block::Root, 0xa0, 0x43),
        (Block::Root, 0x154, 0x7575_7575),
        (Block::Root, 0x194, 3),
        (Block::Root, 0x710, 0x1_0120),
        (Block::Root, 0x80c, 0x3013_01ff),
        (Block::Root, 0x8a8, 0xc00_0061),
        (Block::Root, 0x8bc, 0xb_ff48),
        (Block::Root, 0xb80, 0x1d7f_1e1e),
        (Block::Root, 0xb88, 0x1d7f_1e1e),
    ] {
        assert_eq!(fake.get(block, offset), value, "{block:?} {offset:#x}");
    }
    // The chip has no permission to use the bus yet.
    assert!(fake.written(Block::Endpoint).is_empty());
    assert!(fake.written(Block::Power).iter().all(|(_, v)| v >> 28 == 0));
    // Less than the two seconds that anyone would wait for.
    assert!(fake.0.now.get() < 2_000_000);
}

fn failure(fault: Fault) -> (String, Fake) {
    let fake = Fake::new(fault);
    let failure = fake.run().unwrap_err();
    (failure.to_string(), fake)
}

#[test]
fn a_port_in_use_stays_as_it_is() {
    for (fault, text) in [
        (
            Fault::Value(Block::Common, 0x58, 1),
            "the PCIe port is already in use (0xc300220c)",
        ),
        (
            Fault::Value(Block::Port, 0x208, 0x9b00_1001),
            "the PCIe port is already in use (0x9b001001)",
        ),
        (
            Fault::Value(Block::Gpio, 0x140, 0x27_6a02),
            "the PCIe reset pad is locked (0x276a02)",
        ),
    ] {
        let (found, fake) = failure(fault);
        assert_eq!(found, text);
        let writes = fake.0.writes.borrow();
        assert!(writes.iter().all(|write| write.0 == Block::Power));
        assert!(fake.0.off.get().is_none());
    }
    let (found, fake) = failure(Fault::Value(Block::Power, 0x138, 0xf00_030f));
    assert_eq!(found, "a shared power domain is off (0xf00030f)");
    assert!(fake.written(Block::Power).is_empty());
}

#[test]
fn every_step_has_a_limit() {
    for (block, offset, text) in [
        (Block::Power, 0x1b0, "a power domain stays off (0x400004f)"),
        (Block::Supply, 0x494, "the PHY has no supply (0x2)"),
        (Block::Clock, 0, "no PCIe clock (0x0)"),
        (Block::Phy, 8, "the PHY does not start (0x0)"),
        (
            Block::Common,
            0x58,
            "the PCIe controller does not run (0x0)",
        ),
        (Block::Port, 0xa8, "the port stays in reset (0x0)"),
        (Block::Port, 0x804, "the port does not get ready (0x0)"),
        (Block::Lanes, 0, "no clock for the link (0x23000071)"),
    ] {
        let (found, fake) = failure(Fault::Stuck(block, offset));
        assert_eq!(found, text);
        assert!(fake.0.linked.get().is_none());
    }
    // The busy bit stays, and no link can come up either.
    let (found, _) = failure(Fault::Stuck(Block::Port, 0x208));
    assert_eq!(found, "the port stays busy (0xc300220c)");
}

#[test]
fn other_devices_are_refused() {
    for (id, text) in [
        (u32::MAX, "no device on the link (0xffffffff)"),
        (0x1901_106b, "the N1 still runs its old firmware"),
        (0x1234_106b, "the device is not an N1 (0x1234106b)"),
    ] {
        assert_eq!(failure(Fault::Device(id)).0, text);
    }
}

#[test]
fn smc_failures() {
    for (fault, text) in [
        (Fault::SmcStopped, "the SMC does not run"),
        (Fault::SmcSilent, "the coprocessor does not start"),
        (Fault::SmcDeaf, "no answer from the SMC"),
        (Fault::SmcRefuses, "the SMC refused a value (0x84)"),
        (
            Fault::SmcMemory,
            "the SMC shares unknown memory (0x8de34000)",
        ),
    ] {
        let (found, fake) = failure(fault);
        assert_eq!(found, text);
        assert!(fake.written(Block::Port).is_empty());
    }
}
