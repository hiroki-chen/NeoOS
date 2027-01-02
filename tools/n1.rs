//! Host tests for the start of the N1 through the SMC and PCIe, for the
//! download of its firmware and for the messages to it. Run with
//! rustc --edition=2021 --test tools/n1.rs -o n1-test && ./n1-test

#[path = "../kernel/src/drivers/apple/dart.rs"]
mod dart;
#[path = "n1_firmware.rs"]
mod firmware;
#[path = "../kernel/src/drivers/apple/ipc.rs"]
mod ipc;
#[path = "../kernel/src/drivers/apple/loader.rs"]
mod loader;
#[path = "../kernel/src/drivers/apple/n1.rs"]
mod n1;
#[path = "../kernel/src/drivers/apple/radio.rs"]
mod radio;
#[path = "../kernel/src/drivers/apple/rtkit.rs"]
mod rtkit;
#[path = "../kernel/src/drivers/apple/smc.rs"]
mod smc;

use firmware::Chip;
use n1::Block;
use radio::Radio;
use smc::{Failure, Smc};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, VecDeque},
    fmt::Arguments,
    future::{ready, Future},
    ops::Range,
    pin::pin,
    rc::Rc,
    slice,
    sync::atomic::AtomicU16,
    task::{Context, Poll, Waker},
};

/// The memory of the SMC, and the part of it that it shares.
const MEMORY: Range<u64> = 0x2_8de0_0000..0x2_8df4_0000;
const SHARED: u64 = 0x2_8de9_0000;
const KEY: u64 = 0x6750_3133; // gP13
const HELLO: u64 = 1 << 52 | 12 << 16 | 11;
/// How long the machine needs for anything, in microseconds.
const LATENCY: u64 = 300;

/// What goes wrong in a test.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// The register never changes by itself.
    Stuck(Block, usize),
    /// Another value than after a cold start.
    Value(Block, usize, u32),
    /// The register has this value and ignores writes.
    Fixed(Block, usize, u32),
    /// These bits flip once the driver has looked for the device.
    Lost(Block, usize, u32),
    /// The ID that the device on the link reports.
    Device(u32),
    SmcStopped,
    SmcSilent,
    /// It has started before, and does so only once.
    SmcGreeted,
    /// Its list of endpoints.
    SmcEndpoints(u64),
    /// It sends nothing but this message, from the start or after the
    /// handshake.
    SmcFlood(bool, u64, u8),
    /// It takes only so many messages.
    SmcFull(usize),
    SmcRefuses,
    /// Where it expects the values of keys.
    SmcMemory(u64),
    /// The SMC does not answer after the handshake.
    SmcDeaf,
    SmcCrashes,
    SmcStaysOpen,
    /// The link does not tell that the chip sleeps.
    Awake,
    /// The firmware does not react to this register, or only to the value 1.
    Ignored(usize),
    Halfway(usize),
    /// The size and the result of the first answer of the control firmware.
    Hello(u8, u16),
    /// The Wi-Fi firmware does not reply to this command, or with this result.
    NoReply(u32),
    Result(u32, u16),
}

/// The machine behind the registers. It only reacts to the right order.
struct Machine {
    fault: Fault,
    /// Microseconds.
    now: Cell<u64>,
    registers: RefCell<BTreeMap<(usize, usize), u32>>,
    /// Bits that the hardware will clear and set, and when.
    changes: RefCell<Vec<(u64, (usize, usize), u32, u32)>>,
    mailbox: RefCell<VecDeque<(u64, u8)>>,
    /// The key value in the memory of the SMC.
    memory: Cell<u32>,
    /// When the chip got its power and when its link started.
    powered: Cell<Option<u64>>,
    off: Cell<Option<u64>>,
    linked: Cell<Option<u64>>,
    /// The last write to the boot ROM, and whether it has to start.
    settled: Cell<Option<u64>>,
    asked: Cell<bool>,
    writes: RefCell<Vec<(Block, usize, u32)>>,
    sent: RefCell<Vec<(u64, u8)>>,
    /// Until then the mailbox of the SMC is full.
    busy: Cell<u64>,
    /// Messages of the SMC that must come back before it goes on with these.
    held: RefCell<VecDeque<((u64, u8), (u64, u8))>>,
    session: Cell<Session>,
    chip: RefCell<Chip>,
    log: RefCell<Vec<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Session {
    Closed,
    Starting,
    Open,
}

#[derive(Clone)]
struct Fake(Rc<Machine>);

impl Fake {
    fn new(fault: Fault) -> Self {
        // The values that macOS and m1n1 found on the J716s.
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
            (Block::Root, 0x18, 0),
            // With errors in the status.
            (Block::Root, 0x78, 0x19_2810),
            (Block::Root, 0x7c, 0x73_7825),
            (Block::Root, 0x80, 0x1011_0000),
            (Block::Root, 0xa0, 0x20_0045),
            (Block::Root, 0x194, 0),
            (Block::Root, 0x710, 0x3_0120),
            (Block::Root, 0x728, 0),
            (Block::Root, 0x80c, 0x3013_02ff),
            (Block::Root, 0x890, 0x2000),
            (Block::Root, 0x8a8, 0xc00_1061),
            (Block::Root, 0x8bc, 0xb_ff48),
            (Block::Root, 0xb80, 0x1d20_3220),
            (Block::Root, 0xb88, 0x1d20_3220),
            (Block::Phy, 0, 0xf7c0_30d0),
            (Block::Phy, 4, 0x20),
            (Block::Phy, 8, 0),
            (Block::Clock, 0, 0),
            (Block::Common, 0x50, 0),
            // This is ready even though the controller does not run.
            (Block::Common, 0x58, 1),
            (Block::Port, 0x80, 0),
            (Block::Port, 0xa8, 0),
            (Block::Port, 0x208, 0xc300_220c),
            (Block::Port, 0x804, 6),
            (Block::Port, 0x820, 0),
            (Block::Port, 0x8a8, 0),
            (Block::Port, 0x8ac, 0),
            (Block::Root, 4, 0x10_0000),
            (Block::Endpoint, 4, 0x10_0000),
            (Block::Endpoint, 0x10, 0xc),
            (Block::Endpoint, 0x14, 0),
            (Block::Endpoint, 0x20, 0xc),
            (Block::Endpoint, 0x24, 0),
            // Power management, PCIe, and then four message interrupts.
            (Block::Endpoint, 0x34, 0x40),
            (Block::Endpoint, 0x40, 0xc9c3_7001),
            (Block::Endpoint, 0x44, 8),
            (Block::Endpoint, 0x70, 0x2_5010),
            (Block::Endpoint, 0x78, 0x2810),
            (Block::Endpoint, 0x50, 0x84_0005),
            (Block::Endpoint, 0x5c, 0),
            (Block::Dart, 0x80, 0),
            (Block::Dart, 0x100, 0),
            (Block::Dart, 0x170, 0),
            (Block::Dart, 0x174, 0),
            (Block::Dart, 0x200, 0),
            (Block::Dart, 0x208, 0),
            (Block::Dart, 0xc00, 0),
            (Block::Chip, 0x8000, 0),
            (Block::Chip, 0x8040, 0),
        ]
        .map(|(block, offset, value)| ((block as usize, offset), value))
        .into();
        for lane in 0..4 {
            registers.insert((Block::Lanes as usize, lane * 0x4000), 0x3300_0070);
        }
        if let Fault::Value(block, offset, value) | Fault::Fixed(block, offset, value) = fault {
            registers.insert((block as usize, offset), value);
        }
        Self(Rc::new(Machine {
            fault,
            now: Cell::new(0),
            registers: RefCell::new(registers),
            changes: RefCell::default(),
            mailbox: RefCell::default(),
            memory: Cell::new(0),
            powered: Cell::new(None),
            off: Cell::new(None),
            linked: Cell::new(None),
            settled: Cell::new(None),
            asked: Cell::new(false),
            writes: RefCell::default(),
            sent: RefCell::default(),
            busy: Cell::new(0),
            held: RefCell::default(),
            session: Cell::new(Session::Closed),
            chip: RefCell::default(),
            log: RefCell::default(),
        }))
    }

    fn get(&self, block: Block, offset: usize) -> u32 {
        let mut registers = self.0.registers.borrow_mut();
        self.0
            .changes
            .borrow_mut()
            .retain(|&(time, place, clear, set)| {
                let due = time <= self.0.now.get();
                if due {
                    let value = registers.get_mut(&place).unwrap();
                    *value = *value & !clear | set;
                }
                !due
            });
        match registers.get(&(block as usize, offset)) {
            Some(value) => *value,
            None => panic!("unknown register {block:?} {offset:#x}"),
        }
    }

    /// What the hardware does by itself.
    fn change(&self, block: Block, offset: usize, clear: u32, set: u32) {
        match self.0.fault {
            Fault::Stuck(b, o) | Fault::Fixed(b, o, _) if (b, o) == (block, offset) => (),
            _ => {
                let time = self.0.now.get() + LATENCY;
                let change = (time, (block as usize, offset), clear, set);
                self.0.changes.borrow_mut().push(change);
            }
        }
    }

    fn registers_set(&self, block: Block, offset: usize, value: u32) {
        let place = (block as usize, offset);
        self.0.registers.borrow_mut().insert(place, value);
    }

    fn react(&self, block: Block, offset: usize, set: u32) {
        self.change(block, offset, 0, set);
    }

    fn clear(&self, block: Block, offset: usize, clear: u32) {
        self.change(block, offset, clear, 0);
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

    /// An access to the chip stalls the machine if the chip cannot answer.
    fn check_device(&self, block: Block, offset: usize) {
        assert_eq!(self.get(Block::Port, 0x208) & 5, 1);
        assert_eq!(self.get(Block::Root, 0x18) & 0xff_ffff, 0x1_0100);
        if block == Block::Chip {
            let function = offset >> 16;
            let config = |offset| self.get(Block::Endpoint, function * 0x1000 + offset);
            assert_ne!(self.get(Block::Root, 4) & 2, 0);
            assert_eq!(self.get(Block::Root, 0x24) & 0xfff0_fff0, 0x8200_8000);
            // It is awake, and has its address.
            assert_ne!(config(4) & 2, 0);
            assert_eq!(config(0x44) & 3, 0);
            assert_eq!(
                config(0x10),
                0x8200_000c + offset as u32 / 0x1_0000 * 0x1_0000
            );
        }
    }

    /// The link starts. With firmware the chip has three functions.
    fn link(&self) {
        self.0.linked.set(Some(self.0.now.get()));
        self.react(Block::Port, 0x208, 1);
        self.react(Block::Root, 0x80, 0x2000_0000);
        let mut chip = self.0.chip.borrow_mut();
        chip.running = chip.loaded && chip.asleep;
        if !chip.running {
            return;
        }
        for (function, id) in [0x1900_106b, 0x1902_106b, 0x1903_106b]
            .into_iter()
            .enumerate()
        {
            for (offset, value) in [
                (0, id),
                (4, 0x10_0000),
                (0x10, 0xc),
                (0x14, 0),
                (0x20, 0xc),
                (0x24, 0),
                (0x34, 0x40),
                (0x40, 0xc9c3_7001),
                // The chip still sleeps.
                (0x44, 0x10b),
                (0x70, 0x2_5010),
                (0x78, 0x2810),
                (0x50, 0x80_0005 | [2, 4, 0][function] << 17),
                (0x54, 0),
                (0x58, 0),
                (0x5c, 0),
                (0xf88, 0),
                (0xf8c, 0),
                (0xf90, 0),
            ] {
                let offset = function * 0x1000 + offset;
                match self.0.fault {
                    Fault::Fixed(Block::Endpoint, fixed, _) if fixed == offset => (),
                    _ => self.registers_set(Block::Endpoint, offset, value),
                }
            }
        }
        for offset in [0x8000, 0x8050, 0x1_0008, 0x1_000c] {
            self.registers_set(Block::Chip, offset, 0);
        }
    }

    /// The firmware needs some time until it can use the memory.
    fn start_later(&self) {
        if self.0.fault != Fault::Stuck(Block::Chip, 0x8000) {
            let change = (Block::Chip as usize, 0x8000);
            let time = self.0.now.get() + 1_000_000;
            self.0.changes.borrow_mut().push((time, change, 0, 1));
        }
    }

    /// The reset signal stops the link.
    fn unlink(&self) {
        self.0.linked.set(None);
        self.change(Block::Port, 0x208, 1 | 1 << 6, 1 << 2);
        self.clear(Block::Root, 0x80, 1 << 29);
    }

    fn since(&self, start: &Cell<Option<u64>>) -> u64 {
        start.get().map_or(0, |start| self.0.now.get() - start)
    }

    fn answer(&self, message: u64, endpoint: u8) {
        self.0.mailbox.borrow_mut().push_back((message, endpoint));
    }

    /// Send a message that the driver has to send back before the next.
    fn demand(&self, message: (u64, u8), next: (u64, u8)) {
        self.answer(message.0, message.1);
        self.0.held.borrow_mut().push_back((message, next));
    }

    fn run(&self) -> Result<(), Failure> {
        n1::bring_up(self, Smc::open(self.clone())?)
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
                assert_eq!(self.get(Block::Port, 0x804) & 1, 1);
                assert_eq!(self.get(Block::Port, 0x208) & 5, 1);
                assert_ne!(self.get(Block::Root, 0x80) & 1 << 29, 0);
                assert!(self.since(&self.0.linked) >= 100_000);
                assert_eq!(self.get(Block::Root, 0x18) & 0xff_ffff, 0x1_0100);
                if let Fault::Lost(block, offset, bits) = self.0.fault {
                    let value = self.get(block, offset);
                    let place = (block as usize, offset);
                    self.0.registers.borrow_mut().insert(place, value ^ bits);
                }
                match self.0.fault {
                    Fault::Device(id) => id,
                    _ if self.since(&self.0.linked) < 300_000 => u32::MAX,
                    _ => 0x1900_106b,
                }
            }
            // The other functions only exist once the firmware runs.
            (Block::Endpoint, 0x1000..) if self.get(Block::Chip, 0x8000) == 0 => u32::MAX,
            (Block::Endpoint | Block::Chip, _) => {
                self.check_device(block, offset);
                self.get(block, offset)
            }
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
        if let Fault::Fixed(b, o, _) = self.0.fault {
            if (b, o) == (block, offset) {
                return;
            }
        }
        let place = (block as usize, offset);
        let known = self.0.registers.borrow().contains_key(&place);
        let old = if known { self.get(block, offset) } else { 0 };
        // Functions have the same registers.
        let register = match block {
            Block::Endpoint => offset % 0x1000,
            _ => offset,
        };
        let value = match (block, register) {
            // Writing ones clears bits of the status in the upper half.
            (Block::Root, 0x78 | 0x80 | 0xa0) => value & 0xffff | old & !value & 0xffff_0000,
            // The hardware sets the actual state.
            (Block::Power, _) => value & !0xf0 | old & 0xf0,
            // The areas have 64 KiB and 32 MiB. Both are 64-bit addresses.
            (Block::Endpoint, 0x10) => value & 0xffff_0000 | 0xc,
            (Block::Endpoint, 0x20) => value & 0xfe00_0000 | 0xc,
            // The window takes 64-bit addresses.
            (Block::Root, 0x24) => value & 0xfff0_fff0 | 0x1_0001,
            (Block::Root | Block::Endpoint, 4) => value & 0xffff | old & !value & 0xffff_0000,
            // Streams stay enabled.
            (Block::Dart, 0xc00) => old | value,
            _ => value,
        };
        self.0.registers.borrow_mut().insert(place, value);
        let rises = |bit: u32| value & !old & bit != 0;
        let falls = |bit: u32| old & !value & bit != 0;
        self.check_power(block);
        match (block, register) {
            (Block::Power, _) => {
                self.react(block, offset, (value & 15) << 4);
                let on = |&o: &usize| self.get(Block::Power, o) & 0x1000_000f == 0xf;
                if [0x148, 0x1b0, 0x280].iter().all(on) {
                    self.clear(Block::Supply, 0x494, 2);
                }
            }
            (Block::Phy, 4) if rises(1 << 4) => self.react(block, 8, 1 << 4),
            (Block::Phy, 4) if falls(1 << 5) => self.react(block, 8, 1),
            (Block::Common, 0x50) if value & 1 != 0 => {
                assert_eq!(self.get(Block::Phy, 8), 0x11);
                assert_ne!(self.get(Block::Clock, 0) & 1, 0);
                self.react(block, 0x58, 1);
            }
            // Before the link starts, the tables are only cleared.
            (Block::Port, 0x3000..=0x3bff) if self.0.linked.get().is_none() => {
                let registers = self.0.registers.borrow();
                assert!(value == 0 && !registers.contains_key(&(block as usize, 0x130)));
            }
            (Block::Port, 0x82c) if value == 0x1_0001 => self.react(block, 0xa8, 1),
            (Block::Port, 0x82c) if value == 1 => {
                assert_eq!(self.get(block, 0x800) & 1, 1);
                self.change(block, 0x804, 2, 5);
                self.clear(block, 0x208, 1 << 2);
            }
            // The order in which macOS stops a port.
            (Block::Port, 0x82c) if rises(1 << 24) => {
                assert_eq!((value, self.get(block, 0xa8)), (0x100_0001, 1));
                assert_eq!(self.get(block, 0x13c), 0x100);
                self.react(block, 0xa8, 1 << 16);
            }
            (Block::Port, 0x82c) if value >> 24 != 0 => {
                assert_eq!(self.get(block, 0xa8), 0x1_0001);
                assert!(matches!(value, 0x101_0001 | 0x101_0000));
            }
            (Block::Port, 0x82c) if falls(1 << 24) => {
                assert_eq!(value, 0x1_0000);
                self.clear(block, 0xa8, 0x1_0001);
            }
            (Block::Port, 0x88) if value & 1 != 0 => {
                // The chip sleeps, and nothing can use the link any more.
                assert_eq!(self.get(Block::Endpoint, 0x44) & 0x103, 0x103);
                assert_eq!(self.get(Block::Endpoint, 4) & 4, 0);
                assert_eq!(self.get(Block::Root, 4) & 7, 0);
                assert_ne!(self.get(block, 0x800) & 1 << 8, 0);
                self.clear(block, 0x88, 1);
                if self.0.fault != Fault::Awake {
                    self.react(block, 0x208, 1 << 6);
                }
                self.0.chip.borrow_mut().asleep = true;
            }
            (Block::Port, 0x800) if falls(1) => {
                // Everything else has stopped, and the tables are open again.
                assert_eq!(self.get(Block::Root, 0x18) & 0xff_ffff, 0);
                assert_eq!(self.get(Block::Lanes, 0), 0x2300_0070);
                assert_eq!(self.get(block, 0x82c), 0x1_0000);
                assert_eq!(self.get(block, 0x13c), 0);
                self.change(block, 0x804, 1, 2);
                let place = (block as usize, 0x130);
                self.0.registers.borrow_mut().remove(&place);
            }
            (Block::Lanes, 0) => {
                assert_eq!(value & 1 << 28, 0);
                // The status follows at once when a clock stops.
                self.registers_set(block, 0, value & !((!value & 3) << 2));
                self.react(block, 0, (value & 3) << 2);
            }
            (Block::Gpio, 0x140) if value & 1 != 0 => {
                assert_eq!(self.get(Block::Lanes, 0), 0x2300_066f);
            }
            (Block::Gpio, 0x140) if self.0.linked.get().is_some() => self.unlink(),
            (Block::Port, 0x80) if value & 1 != 0 => {
                // The reset signal is off and the chip has started.
                assert_eq!(self.get(Block::Gpio, 0x140), 0x7_6a03);
                assert!(self.since(&self.0.powered) >= 100_000);
                if self.0.fault != Fault::SmcStaysOpen {
                    assert_eq!(self.0.session.get(), Session::Closed);
                }
                assert_eq!(self.get(Block::Root, 0x7c) & 0x3f0, 0x10);
                self.link();
            }
            (Block::Root, 0x18) => assert!(self.0.linked.get().is_some()),
            (Block::Endpoint, _) => {
                self.check_device(block, offset);
                let function = offset / 0x1000;
                let base = offset - register;
                // Its first access must already find the tables.
                if register == 4 && value & 4 != 0 {
                    let stream = function + 1;
                    assert_ne!(self.get(Block::Dart, 0xc00) & 1 << stream, 0);
                    assert_eq!(self.get(Block::Dart, 0x1000 + 4 * stream), 1);
                    assert_eq!(self.get(Block::Dart, 0x1400 + 4 * stream) & 1, 1);
                    let entry = 0x8001_0100 + 0x1_0001 * function as u32;
                    assert_eq!(self.get(Block::Port, 0x3000 + 4 * stream), entry);
                    assert_ne!(self.get(Block::Root, 4) & 4, 0);
                    if function == 0 && self.0.chip.borrow().running {
                        self.start_later();
                    }
                }
                // It forgets its addresses when it wakes up.
                if register == 0x44 && falls(3) {
                    for (bar, value) in [(0x10, 0xc), (0x20, 0xc), (4, 0x10_0000)] {
                        self.registers_set(block, base + bar, value);
                    }
                }
            }
            (Block::Dart, 0x80) => {
                assert!(value == 0 && self.get(block, 0xc00) != 0);
                self.registers_set(block, 0x80, 1 << 31);
                self.clear(block, 0x80, 1 << 31);
            }
            (Block::Dart, 0xc00) => {
                let stream = (value & !old).trailing_zeros() as usize;
                assert_ne!(self.get(block, 0x1400 + 4 * stream) & 1, 0);
            }
            (Block::Chip, _) if self.0.chip.borrow().running => {
                self.check_device(block, offset);
                self.firmware(offset, value);
            }
            (Block::Chip, 0x9000) => {
                assert_eq!(value, 1);
                // The memory must be up to date before this.
                assert!(self.since(&self.0.settled) >= 1);
                self.0.asked.set(true);
            }
            (Block::Chip, _) => {
                self.check_device(block, offset);
                self.0.settled.set(Some(self.0.now.get()));
            }
            _ => (),
        }
    }

    fn delay(&self, microseconds: u64) {
        self.0.now.set(self.0.now.get() + microseconds);
    }

    fn sleep(&self, milliseconds: u64) -> impl Future<Output = ()> + Send {
        self.delay(milliseconds * 1000);
        ready(())
    }

    fn sync(&self) {}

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
        match self.0.fault {
            Fault::SmcFull(limit) => self.0.sent.borrow().len() < limit,
            // It only takes one message at a time.
            _ => self.0.now.get() >= self.0.busy.get(),
        }
    }

    fn send(&self, message: u64, endpoint: u8) {
        assert!(self.writable(), "{message:#x} gets lost");
        self.0.busy.set(self.0.now.get() + LATENCY);
        self.0.sent.borrow_mut().push((message, endpoint));
        if matches!(self.0.fault, Fault::SmcSilent | Fault::SmcFlood(true, ..)) {
            return;
        }
        let held = self.0.held.borrow_mut().pop_front();
        if let Some((expected, (next, from))) = held {
            assert_eq!((message, endpoint), expected);
            return self.answer(next, from);
        }
        let list = match self.0.fault {
            Fault::SmcEndpoints(list) => list,
            _ => 0x1_0000_0117,
        };
        let session = self.0.session.get();
        match (endpoint, message >> 52, message & 0xffff_ffff) {
            (0, 6, 0x220) => {
                self.0.session.set(Session::Starting);
                if self.0.fault != Fault::SmcGreeted {
                    self.answer(HELLO, 0);
                }
            }
            (0, 2, 0xc_000c) => self.answer(8 << 52 | list & 0xffff_ffff, 0),
            // The endpoints come in two messages.
            (0, 8, 1) => self.answer(8 << 52 | 1 << 51 | 1 << 32 | list >> 32, 0),
            (0, 8, 0) => assert_eq!(message, 0x0088_0001_0000_0000),
            (0, 5, 2) if session == Session::Starting => self.start_system(message),
            (0, 5, 2) => assert_eq!(message, 0x0050_0020_0000_0002),
            (0, 0xb, 0x20) => {
                self.0.session.set(Session::Open);
                self.answer(0xb << 52 | 0x220, 0);
            }
            (0, 0xb, 0x10) if self.0.fault != Fault::SmcStaysOpen => {
                self.answer(0xb << 52 | 0x210, 0);
            }
            (0, 0xb, 0x10) => (),
            (0, 6, 0x10) => {
                self.0.session.set(Session::Closed);
                self.answer(7 << 52 | 0x10, 0);
            }
            (0x20, ..) => self.request(message),
            (2, 5, _) if matches!(self.0.fault, Fault::SmcFlood(..)) => (),
            _ => panic!("unexpected message {message:#x}"),
        }
    }

    fn receive(&self) -> Option<(u64, u8)> {
        // Each access takes time.
        self.0.now.set(self.0.now.get() + 1);
        let message = self.0.mailbox.borrow_mut().pop_front();
        match self.0.fault {
            Fault::SmcFlood(early, text, from)
                if early || self.0.session.get() == Session::Open =>
            {
                message.or(Some((text, from)))
            }
            _ => message,
        }
    }
}

impl Fake {
    /// The endpoints of RTKit, in the order of the trace.
    fn start_system(&self, message: u64) {
        match message >> 32 & 0xff {
            1 => self.answer(1 << 52 | 4 << 44 | 0x2_8de8_8000, 1),
            2 => {
                self.answer(8 << 52 | 96 << 24 | 32, 2);
                self.answer(1 << 52 | 1 << 44 | 0x2_8de8_c000, 2);
            }
            4 => self.answer(1 << 52 | 1 << 44 | 0x2_8de8_e000, 4),
            8 => {
                self.answer(1 << 56 | 0x2_8de8_d000, 8);
                // It only powers up when it gets its report back.
                self.demand((8 << 52, 4), (0xc << 52 | 7, 4));
                self.0
                    .held
                    .borrow_mut()
                    .push_back(((0xc << 52 | 7, 4), (7 << 52 | 0x220, 0)));
            }
            _ => panic!("unexpected endpoint {message:#x}"),
        }
    }

    fn request(&self, message: u64) {
        assert_eq!(self.0.session.get(), Session::Open);
        match self.0.fault {
            Fault::SmcDeaf | Fault::SmcFlood(..) => return,
            _ if message & 0xff != 0x17 => (),
            Fault::SmcMemory(address) => return self.answer(address, 0x20),
            _ => return self.answer(SHARED, 0x20),
        }
        assert_eq!((message >> 32, message & 0xff_0fff), (KEY, 0x4_0011));
        let sequence = message & 0xf000;
        match self.0.fault {
            Fault::SmcRefuses => return self.answer(sequence | 0x84, 0x20),
            Fault::SmcCrashes => return self.answer(1 << 52 | 4 << 44 | 0x2_8de8_8000, 1),
            _ => (),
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
        // A notification and a stale answer come first, then a line of the log.
        self.answer(0x7203_0000_0000_0018, 0x20);
        self.answer((sequence + 0x1000) & 0xf000 | 0x84, 0x20);
        self.demand((5 << 52 | 3, 2), (4 << 16 | sequence, 0x20));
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

    fn memory(&self) -> Range<u64> {
        MEMORY
    }

    fn store(&self, address: u64, value: u32) {
        assert_eq!(address, SHARED);
        self.0.memory.set(value);
    }
}

#[test]
fn cold_start() {
    let fake = Fake::new(Fault::None);
    // Messages that the boot loader did not read.
    fake.answer(0x84, 0x20);
    fake.answer(5 << 52, 2);
    fake.answer(1 << 52 | 4 << 44 | 0x2_8de8_8000, 1);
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
        (Block::Root, 0x78, 0x19_0810),
        (Block::Root, 0x7c, 0x73_7815),
        (Block::Root, 0xa0, 0x20_0043),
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
    assert_eq!(fake.0.session.get(), Session::Closed);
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
    for (block, offset, value, text) in [
        (
            Block::Common,
            0x50,
            1,
            "the PCIe controller already runs (0x1)",
        ),
        (
            Block::Port,
            0x208,
            0x9b00_1001,
            "the PCIe port already has a link (0x9b001001)",
        ),
        (Block::Port, 0x80, 1, "the PCIe port already trains (0x1)"),
        (Block::Phy, 8, 0x10, "the PCIe PHY already runs (0x10)"),
    ] {
        let (found, fake) = failure(Fault::Value(block, offset, value));
        assert_eq!(found, text);
        let writes = fake.0.writes.borrow();
        assert!(writes.iter().all(|write| write.0 == Block::Power));
        assert!(fake.0.off.get().is_none());
        // The SMC is not left waiting either.
        assert_eq!(fake.0.session.get(), Session::Closed);
    }
    for (block, offset, value, text) in [
        (
            Block::Gpio,
            0x140,
            0x27_6a02,
            "the PCIe reset pad is locked (0x276a02)",
        ),
        (
            Block::Power,
            0x138,
            0xf00_030f,
            "a shared power domain is off (0xf00030f)",
        ),
    ] {
        let (found, fake) = failure(Fault::Value(block, offset, value));
        assert_eq!(found, text);
        assert!(fake.0.writes.borrow().is_empty());
    }
}

#[test]
fn every_step_has_a_limit() {
    for (block, offset, text) in [
        (Block::Power, 0x1b0, "a power domain stays off (0x400004f)"),
        (Block::Supply, 0x494, "the PHY has no supply (0x2)"),
        (Block::Clock, 0, "no PCIe clock (0x0)"),
        (Block::Phy, 8, "the PHY does not start (0x0)"),
        (Block::Port, 0xa8, "the port stays in reset (0x0)"),
        (Block::Port, 0x804, "the port does not get ready (0x6)"),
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
fn registers_must_take_their_values() {
    for (block, offset, value, text) in [
        // Active, but still allowed to idle.
        (
            Block::Power,
            0x148,
            0x1f00_03ff,
            "a power domain stays off (0x1f0003ff)",
        ),
        (
            Block::Common,
            0x58,
            0,
            "the PCIe controller does not run (0x0)",
        ),
        // The answer to a reset that is not ours.
        (
            Block::Port,
            0xa8,
            0x1_0001,
            "the last port reset does not end (0x10001)",
        ),
        (
            Block::Root,
            0x18,
            0x2_0200,
            "the bus numbers are refused (0x20200)",
        ),
    ] {
        let (found, fake) = failure(Fault::Fixed(block, offset, value));
        assert_eq!(found, text);
        assert!(offset != 0xa8 || fake.get(Block::Port, 0x82c) == 0x1_0000);
    }
    let (found, _) = failure(Fault::Stuck(Block::Root, 0x80));
    assert_eq!(found, "the link carries no data (0x10110400)");
}

#[test]
fn other_devices_are_refused() {
    for (id, text) in [
        (u32::MAX, "no device on the link (0xffffffff)"),
        // The device asks for more time.
        (0xffff_0001, "no device on the link (0xffff0001)"),
        (0x1901_106b, "the N1 still runs its old firmware"),
        (0x1234_106b, "the device is not an N1 (0x1234106b)"),
    ] {
        assert_eq!(failure(Fault::Device(id)).0, text);
    }
}

#[test]
fn the_link_is_checked_before_every_access() {
    for (block, offset, bits, text) in [
        (Block::Port, 0x804, 1, "the port stopped (0x4)"),
        (Block::Port, 0x208, 1, "the link went down (0xc3002208)"),
        (Block::Port, 0x208, 4, "the link went down (0xc300220d)"),
        (
            Block::Root,
            0x80,
            1 << 29,
            "the link carries no data (0x10110400)",
        ),
    ] {
        // The simulated machine does not allow another access after this.
        assert_eq!(failure(Fault::Lost(block, offset, bits)).0, text);
    }
}

#[test]
fn smc_failures() {
    for (fault, text) in [
        (Fault::SmcStopped, "the SMC does not run"),
        (Fault::SmcSilent, "the coprocessor does not start"),
        (Fault::SmcDeaf, "no answer from the SMC"),
        (Fault::SmcEndpoints(0x117), "the SMC offers no keys (0x117)"),
        (Fault::SmcFull(0), "the SMC does not take messages"),
        (Fault::SmcFull(5), "the SMC does not take messages"),
        // Outside of its memory, across the end of it and not aligned.
        (
            Fault::SmcMemory(MEMORY.start - 4),
            "the SMC shares unknown memory (0x28ddffffc)",
        ),
        (
            Fault::SmcMemory(MEMORY.end),
            "the SMC shares unknown memory (0x28df40000)",
        ),
        (
            Fault::SmcMemory(MEMORY.end - 2),
            "the SMC shares unknown memory (0x28df3fffe)",
        ),
        (
            Fault::SmcMemory(u64::MAX - 3),
            "the SMC shares unknown memory (0xfffffffffffffffc)",
        ),
    ] {
        let (found, fake) = failure(fault);
        assert_eq!(found, text);
        // Nothing else has changed at this point.
        assert!(fake.0.writes.borrow().is_empty());
        assert_ne!(fake.0.session.get(), Session::Open);
        assert!(fake.0.now.get() < 5_000_000);
    }
    for (fault, text) in [
        (Fault::SmcRefuses, "the SMC refused a value (0x84)"),
        (Fault::SmcCrashes, "the SMC has crashed"),
    ] {
        let (found, fake) = failure(fault);
        assert_eq!(found, text);
        assert!(fake.written(Block::Port).is_empty());
    }
}

#[test]
fn messages_do_not_extend_the_limits() {
    for (early, message, endpoint, text) in [
        // Notifications, answers to something else, a log and an unknown
        // request.
        (false, 0x18, 0x20, "no answer from the SMC"),
        (false, 5 << 52, 2, "the SMC does not take messages"),
        (false, 0x10 << 52, 0, "no answer from the SMC"),
        (true, 0x9084, 0x20, "the coprocessor does not start"),
        (true, 0x10 << 52, 0, "the coprocessor does not start"),
    ] {
        let fake = Fake::new(Fault::SmcFlood(early, message, endpoint));
        let found = Smc::open(fake.clone()).err().unwrap().to_string();
        assert_eq!(found, text, "{message:#x}");
        assert!(fake.0.now.get() < 5_000_000);
    }
}

#[test]
fn earlier_and_later_sessions() {
    // The SMC has started before and only says so once.
    let fake = Fake::new(Fault::SmcGreeted);
    fake.answer(HELLO, 0);
    assert_eq!(fake.run(), Ok(()));
    // The chip is on by then, so this is only a remark.
    let fake = Fake::new(Fault::SmcStaysOpen);
    assert!(matches!(fake.run(), Ok(())));
    assert_eq!(fake.0.log.borrow()[2], "the SMC does not end the session");
}

/// Where the test pretends that its memory is. The address uses the highest
/// bits that the memory of the Mac has.
const PHYSICAL: u64 = 0x103_9000_4000;

/// A valid file with a recognizable content.
fn firmware(size: usize) -> Vec<u8> {
    let mut file: Vec<u8> = (0..size).map(|i| (i / 4096 + i) as u8).collect();
    let seed = firmware::seed();
    let header = firmware::table(&[(b"rkos", 0, 8), (b"2ftb", SEED, seed.len())]);
    file[..header.len()].copy_from_slice(&header);
    file[SEED..][..seed.len()].copy_from_slice(&seed);
    file[0x10..0x14].copy_from_slice(&(size as u32 - 100).to_le_bytes());
    file[0x14..0x18].copy_from_slice(&100u32.to_le_bytes());
    file
}

/// Where the seed is in that file, and the size of the smallest one.
const SEED: usize = 0x52;
const SMALLEST: usize = 0x52 + 0x70 + 100;

/// The memory for a file. Like in the kernel it is never given back.
fn memory(file: &[u8]) -> &'static mut [u64] {
    let words = loader::memory_size(file.len()).unwrap() / 8;
    let memory = Vec::leak(vec![0; words]);
    for (word, bytes) in memory[loader::FILE / 8..].iter_mut().zip(file.chunks(8)) {
        let mut all = [0; 8];
        all[..bytes.len()].copy_from_slice(bytes);
        *word = u64::from_le_bytes(all);
    }
    memory
}

/// Let the chip and the driver use the memory at the same time.
fn share(memory: &'static mut [u64]) -> &'static [AtomicU16] {
    let (start, words) = (memory.as_ptr().cast(), memory.len() * 4);
    // SAFETY: Only these atomic words refer to the memory from now on.
    unsafe { slice::from_raw_parts(start, words) }
}

/// Boot the machine and start the download of a small file.
fn download(fault: Fault) -> (Result<(), Failure>, Fake) {
    let fake = Fake::new(fault);
    fake.run().unwrap();
    let file = firmware(5000);
    let memory = memory(&file);
    let result = loader::start(&fake, memory, PHYSICAL, file.len());
    fake.0.chip.borrow_mut().memory = Some(share(memory));
    (result, fake)
}

/// Read a page like the chip does, through the registers of the DART.
fn fetch<'a>(fake: &Fake, memory: &'a [u64], bus: u64) -> Option<&'a [u64]> {
    let page = |physical: u64| {
        let start = usize::try_from(physical.checked_sub(PHYSICAL).unwrap()).unwrap();
        assert_eq!(start % dart::PAGE, 0);
        &memory[start / 8..][..dart::PAGE / 8]
    };
    // The last two fields are an address without its lowest 14 bits.
    let next = |entry: u64| (entry & 1 != 0).then_some((entry >> 10 & 0xfff_ffff) << 14);
    let root = fake.get(Block::Dart, 0x1404);
    assert_eq!(root & 3, 1);
    let root = page(u64::from(root >> 2) << 14);
    let table = page(next(root[(bus >> 25) as usize])?);
    let entry = table[(bus >> 14) as usize % 2048];
    let data = next(entry)?;
    assert_eq!(entry >> 38, 0xfff << 2, "only a part of the page");
    Some(page(data))
}

#[test]
fn the_chip_finds_its_firmware() {
    // The real file ends within a unit of 4 KiB, and needs several tables.
    for size in [SMALLEST, 5000, 32 << 20, (64 << 20) - 1, 64 << 20] {
        let fake = Fake::new(Fault::None);
        fake.run().unwrap();
        let file = firmware(size);
        assert_eq!(loader::check_file(&file), Ok(()));
        let memory = memory(&file);
        assert_eq!(loader::start(&fake, memory, PHYSICAL, size), Ok(()));
        assert!(fake.0.asked.get());
        // Nothing from earlier translations is left.
        assert_eq!(fake.written(Block::Dart).last(), Some(&(0x80, 0)));

        let rom = |offset| u64::from(fake.get(Block::Chip, offset));
        assert_eq!((rom(0x807c), rom(0x803c), rom(0x804c)), (0xc_6050, 0, 32));
        let descriptor = rom(0x8048) << 32 | rom(0x8044);
        let words = fetch(&fake, memory, descriptor).unwrap();
        let (start, length) = (words[0], words[1] as usize);
        assert!(words[2..].iter().all(|word| *word == 0));
        assert_eq!(length, size.next_multiple_of(4096));
        let mut found = Vec::new();
        for offset in (0..length).step_by(dart::PAGE) {
            let words = fetch(&fake, memory, start + offset as u64).unwrap();
            found.extend(words.iter().flat_map(|word| word.to_le_bytes()));
        }
        assert_eq!(found[..size], file);
        assert!(found[size..].iter().all(|byte| *byte == 0));

        // Interrupts go to a page of their own.
        let config = |offset| fake.get(Block::Endpoint, offset);
        assert_eq!(config(0x50), 0xa5_0005);
        let messages = u64::from(config(0x58)) << 32 | u64::from(config(0x54));
        assert!(fetch(&fake, memory, messages)
            .unwrap()
            .iter()
            .all(|word| *word == 0));
        assert!(messages != descriptor && !(start..start + length as u64).contains(&messages));
        // The chip sees nothing else, above all not the tables.
        let pages = 2 + size.div_ceil(dart::PAGE) + ipc::MEMORY / dart::PAGE;
        let visible = (0..1 << 32)
            .step_by(dart::PAGE)
            .filter_map(|bus| fetch(&fake, memory, bus));
        assert!(visible.clone().all(|page| page.as_ptr() >= words.as_ptr()));
        assert_eq!(visible.count(), pages);
    }
}

/// The result of a download after the chip has shown these answers and stages,
/// and what the driver has logged.
fn result(steps: &[(u32, u32)], late: bool) -> (Result<bool, String>, Vec<String>) {
    let (result, fake) = download(Fault::None);
    assert_eq!(result, Ok(()));
    fake.0.log.borrow_mut().clear();
    let mut progress = loader::Progress::default();
    // The chip needs some time until it reports anything.
    assert_eq!(progress.poll(&fake, false), Ok(false));
    assert_eq!(progress.poll(&fake, false), Ok(false));
    let mut last = Ok(false);
    for (index, &(answer, stage)) in steps.iter().enumerate() {
        assert_eq!(last, Ok(false), "it does not wait for step {index}");
        fake.registers_set(Block::Chip, 0x8040, answer);
        fake.registers_set(Block::Chip, 0x8000, stage);
        let late = late && index + 1 == steps.len();
        last = progress.poll(&fake, late);
    }
    let log = fake.0.log.borrow().clone();
    (last.map_err(|failure| failure.to_string()), log)
}

#[test]
fn a_download_ends_with_the_last_stage() {
    for late in [false, true] {
        for steps in [
            &[(1, 0), (1, 4)][..],
            // The answer is gone once the firmware runs.
            &[(1, 0), (0, 0), (0, 4)],
            &[(1, 0), (0, 4)],
            &[(0, 4)],
            &[(1, 4)],
        ] {
            let (result, log) = result(steps, late);
            assert_eq!(result, Ok(true));
            let lines = steps.iter();
            let lines =
                lines.map(|(answer, stage)| format!("answer {answer:#x}, stage {stage:#x}"));
            assert_eq!(log, lines.collect::<Vec<_>>());
        }
    }
}

#[test]
fn a_download_can_fail() {
    for (steps, text) in [
        (&[(0, 0)][..], "the boot ROM does not answer (0x0)"),
        (&[(0, 3)], "the boot ROM does not answer (0x3)"),
        (&[(1, 0), (1, 3)], "the firmware does not start (0x3)"),
        (&[(1, 0), (0, 3)], "the firmware does not start (0x3)"),
    ] {
        // It waits until it is late.
        assert_eq!(result(steps, false).0, Ok(false));
        assert_eq!(result(steps, true).0.unwrap_err(), text);
    }
    // Only changes are worth a line.
    assert!(result(&[(0, 0), (0, 0)], true).1.is_empty());
    for steps in [&[(7, 0)][..], &[(7, 4)], &[(1, 0), (7, 3)]] {
        let refused = "the boot ROM refuses the firmware (0x7)";
        assert_eq!(result(steps, false).0.unwrap_err(), refused);
    }
}

#[test]
fn a_failed_download_names_its_reason() {
    let (_, fake) = download(Fault::None);
    let poll = |late| {
        let failure = loader::Progress::default().poll(&fake, late).unwrap_err();
        let log = fake.0.log.borrow();
        (failure.to_string(), log.last().unwrap().clone())
    };
    // A wrong table would end like this.
    fake.registers_set(Block::Dart, 0x100, 0x8010_0004);
    fake.registers_set(Block::Dart, 0x170, 0xf000_8000);
    fake.registers_set(Block::Dart, 0x174, 1);
    let (failure, line) = poll(true);
    assert_eq!(failure, "the boot ROM does not answer (0x0)");
    assert_eq!(
        line,
        "the DART stopped an access to 0x1f0008000 (0x80100004)"
    );
    // The chip is gone.
    let link = fake.get(Block::Port, 0x208) & !1;
    fake.registers_set(Block::Port, 0x208, link);
    assert_eq!(poll(false).0, "the link went down (0xc3002208)");
}

#[test]
fn a_download_needs_its_surroundings() {
    use Block::{Chip, Dart, Endpoint, Port, Root};
    for (block, offset, value, text) in [
        (Root, 0x24, 0x1_0001, "the bridge has no window (0x10001)"),
        (Endpoint, 0x10, 0xc, "the N1 refuses its address (0xc)"),
        (Endpoint, 0x20, 0xc, "the N1 refuses its address (0xc)"),
        (Port, 0x3004, 0, "the port refuses the stream (0x0)"),
        (Dart, 0x200, 1, "the boot loader has locked the DART (0x1)"),
        (Dart, 0x208, 2, "the boot loader has locked the DART (0x2)"),
        (Dart, 0xc00, 2, "the DART is in use (0x2)"),
        (Dart, 0x1004, 2, "the DART refuses a setting (0x2)"),
        (Dart, 0x1404, 0, "the DART refuses a setting (0x0)"),
        (Dart, 0x80, 1 << 31, "the DART stays busy (0x80000000)"),
        (Endpoint, 0x34, 0, "the N1 has no message interrupts"),
        // This list never ends.
        (Endpoint, 0x40, 0x4001, "the N1 has no message interrupts"),
        (Endpoint, 4, 0x10_0000, "the N1 stays passive (0x100000)"),
        (Chip, 0x8000, 4, "the boot ROM is not ready (0x4)"),
        (Chip, 0x8040, 1, "the boot ROM has already answered (0x1)"),
    ] {
        let (result, fake) = download(Fault::Fixed(block, offset, value));
        assert_eq!(result.unwrap_err().to_string(), text);
        assert!(!fake.0.asked.get());
        // Without a working DART the chip must not reach the memory.
        if matches!(block, Root | Port | Dart) {
            let writes = fake.written(Endpoint);
            assert!(writes.iter().all(|(offset, _)| *offset != 4));
        }
    }
}

#[test]
fn a_download_needs_a_link() {
    let fake = Fake::new(Fault::None);
    fake.run().unwrap();
    fake.registers_set(Block::Root, 0x80, 0x1011_0400);
    fake.0.writes.borrow_mut().clear();
    let file = firmware(5000);
    let result = loader::start(&fake, memory(&file), PHYSICAL, file.len());
    let text = "the link carries no data (0x10110400)";
    assert_eq!(result.unwrap_err().to_string(), text);
    assert!(fake.0.writes.borrow().is_empty());
}

#[test]
fn unusable_files_are_found_early() {
    for size in [0, 0x2f, (64 << 20) + 1, usize::MAX] {
        assert!(loader::memory_size(size).is_err(), "{size}");
    }
    let check = |file: &[u8]| loader::check_file(file).unwrap_err().to_string();
    let good = firmware(5000);
    assert_eq!(check(&[]), "this is not firmware for the N1");
    assert_eq!(check(&good[..0x27]), "this is not firmware for the N1");
    // Apple's own file has no manifest, and a copy can be incomplete.
    for (offset, value) in [(0x10, 0), (0x14, 0), (0x14, 101), (0x10, u32::MAX)] {
        let mut file = good.clone();
        file[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(check(&file), "the firmware has no manifest");
    }
    assert_eq!(check(&good[..4999]), "the firmware has no manifest");
}

fn run<T>(future: impl Future<Output = T>) -> T {
    let mut context = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut context) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("nothing wakes it up"),
    }
}

const ADDRESS: [u8; 6] = [0xa2, 0x15, 0x3c, 0x01, 0x80, 0xff];

/// Everything from the start of the machine to the radio.
fn launch(fault: Fault) -> (Result<Radio<'static, Fake>, String>, Fake) {
    let (result, fake) = download(fault);
    let host = Box::leak(Box::new(fake.clone()));
    assert_eq!(result, Ok(()));
    fake.registers_set(Block::Chip, 0x8000, 4);
    fake.0.chip.borrow_mut().loaded = true;
    fake.0.log.borrow_mut().clear();
    let memory = loader::split(fake.0.chip.borrow().memory.unwrap(), 5000);
    let text = |failure: Failure| failure.to_string();
    let connect = async {
        n1::restart_link(host)?;
        loader::reconnect(host, PHYSICAL).await
    };
    if let Err(failure) = run(connect) {
        return (Err(text(failure)), fake);
    }
    let start = async { Radio::start(ipc::start(host, memory).await?, &ADDRESS).await };
    let result = run(start).map_err(text);
    if result.is_err() {
        ipc::report(host);
    }
    (result, fake)
}

#[test]
fn the_radio_starts() {
    let (radio, fake) = launch(Fault::None);
    let mut radio = radio.unwrap();
    assert_eq!(
        *fake.0.log.borrow(),
        [
            "PCIe link is Gen1 x1",
            "found 106b:1902 (Wi-Fi) and 106b:1903 (Bluetooth)",
            "the control firmware runs",
            "the Wi-Fi firmware runs",
        ]
    );
    let commands = fake.0.chip.borrow().commands.clone();
    let expected = [(0, &[][..]), (1, &ADDRESS), (2, &[0, 11, 0, 0, 0])];
    for ((command, data), (number, expected)) in commands.iter().zip(expected) {
        assert_eq!((*command, &data[..]), (number, expected));
    }
    assert_eq!(commands.len(), 3);
    // Functions send their interrupts to memory as well.
    for (offset, value) in [(0x50, 0xa5_0005), (0x1050, 0xc9_0005), (0x2050, 0x80_0005)] {
        assert_eq!(fake.get(Block::Endpoint, offset), value);
    }
    for function in 0..2 {
        let config = |offset| u64::from(fake.get(Block::Endpoint, function * 0x1000 + offset));
        let messages = config(0x58) << 32 | config(0x54);
        assert!(fake.translate(function, messages).is_some());
    }

    // All rings work for longer than their number of entries.
    for round in 0..1000 {
        for ring in 2..=4 {
            for index in 0..[1, 7, 60][round % 3] {
                fake.deliver(ring, 1 << 31 | index, 0, 0, &[1; 2024]);
            }
        }
        fake.0.writes.borrow_mut().clear();
        // Only new entries are worth a message.
        for writes in [&[(0x1_1004, 1)][..], &[]] {
            assert_eq!(radio.poll(), Ok(()));
            assert_eq!(fake.written(Block::Chip), writes);
            fake.0.writes.borrow_mut().clear();
        }
        for ring in 0..=4 {
            let seen = fake.position(1, 2, ring);
            assert_eq!(seen, fake.position(1, 0, ring));
        }
    }
    // They can also be full.
    for (ring, entries) in [(2, 192), (3, 96), (4, 192)] {
        for _ in 1..entries {
            fake.deliver(ring, 1 << 31, 0, 0, &[]);
        }
    }
    assert_eq!(radio.poll(), Ok(()));
    fake.deliver(2, 1 << 31, 0, 0, &[]);
    // A crash of the firmware is not missed.
    fake.registers_set(Block::Chip, 0x1_0008, 3);
    let failure = radio.poll().unwrap_err().to_string();
    assert_eq!(failure, "the Wi-Fi firmware has stopped (0x3)");
    fake.registers_set(Block::Dart, 0x100, 0x8020_0004);
    fake.registers_set(Block::Dart, 0x170, 0x1234_4000);
    ipc::report(&fake);
    assert_eq!(
        fake.0.log.borrow()[4..],
        [
            "control stage 0x2, Wi-Fi stage 0x3",
            "the DART stopped an access to 0x12344000 (0x80200004)",
        ]
    );
    let link = fake.get(Block::Port, 0x208) & !1;
    fake.registers_set(Block::Port, 0x208, link);
    let failure = radio.poll().unwrap_err().to_string();
    assert_eq!(failure, "the link went down (0xc3002208)");
}

#[test]
fn the_start_of_the_firmware_has_limits() {
    for (fault, text) in [
        (
            Fault::Ignored(0x9070),
            "the control firmware does not start (0x1)",
        ),
        (
            Fault::Ignored(0x907c),
            "the firmware does not prepare its messages (0x0)",
        ),
        (
            Fault::Ignored(0x9000),
            "the firmware ignores a message (0x0)",
        ),
        (Fault::Ignored(0x900c), "the firmware does not answer"),
        (Fault::Hello(64, 0x100), "the firmware refuses us (0x100)"),
        (Fault::Hello(7, 0), "the firmware refuses us (0x0)"),
        (
            Fault::Stuck(Block::Chip, 0x1_0008),
            "the Wi-Fi firmware does not start (0x0)",
        ),
        (
            Fault::Halfway(0x907c),
            "the firmware does not exchange messages (0x1)",
        ),
        (
            Fault::Halfway(0x1_1028),
            "the firmware does not exchange messages (0x1)",
        ),
        (
            Fault::Ignored(0x1_1028),
            "the firmware does not prepare its messages (0x0)",
        ),
        (
            Fault::Ignored(0x1_1004),
            "the firmware ignores a message (0x0)",
        ),
        (Fault::NoReply(0), "the Wi-Fi firmware does not reply (0x0)"),
        (Fault::NoReply(2), "the Wi-Fi firmware does not reply (0x2)"),
        (Fault::Result(1, 0x16), "the Wi-Fi firmware refuses (0x16)"),
    ] {
        let (result, fake) = launch(fault);
        assert_eq!(result.err().unwrap(), text);
        let log = fake.0.log.borrow();
        let line = log.last().unwrap();
        assert!(line.starts_with("control stage 0x"), "{line}");
        assert!(fake.0.now.get() < 15_000_000);
    }
}

#[test]
fn the_link_restarts_in_order() {
    use Block::{Dart, Endpoint, Port, Root};
    for (fault, text) in [
        (
            Fault::Fixed(Endpoint, 0x78, 0x20_2810),
            "the DMA of the N1 stays active (0x202810)",
        ),
        (
            Fault::Stuck(Port, 0x88),
            "the N1 does not release the link (0x11)",
        ),
        (
            Fault::Fixed(Port, 0x820, 0x1_0001),
            "the port stays active (0x10001)",
        ),
        (
            Fault::Fixed(Root, 0x728, 0x14),
            "the link stays idle (0x14)",
        ),
        (
            Fault::Stuck(Block::Chip, 0x8000),
            "the control firmware does not load (0x0)",
        ),
        (
            Fault::Fixed(Endpoint, 0x1000, u32::MAX),
            "the N1 has no Wi-Fi function (0xffffffff)",
        ),
        (
            Fault::Fixed(Endpoint, 0x2000, 0x1902_106b),
            "the N1 has no Bluetooth function (0x1902106b)",
        ),
        (
            Fault::Fixed(Endpoint, 0x1010, 0xc),
            "the N1 refuses its address (0xc)",
        ),
        (
            Fault::Fixed(Dart, 0x1008, 2),
            "the DART refuses a setting (0x2)",
        ),
        (
            Fault::Fixed(Port, 0x300c, 0),
            "the port refuses the stream (0x0)",
        ),
    ] {
        let (result, fake) = launch(fault);
        assert_eq!(result.err().unwrap(), text);
        // No firmware has started.
        assert!(!fake
            .0
            .registers
            .borrow()
            .contains_key(&(Block::Chip as usize, 0x9070)));
    }
    // macOS has not seen that either, and goes on.
    let (result, fake) = launch(Fault::Awake);
    assert!(result.is_ok());
    assert_eq!(fake.0.log.borrow()[0], "the link stays awake (0xc3002209)");
}

#[test]
fn a_wrong_seed_is_found_early() {
    let check = |change: &dyn Fn(&mut [u8])| {
        let mut file = firmware(5000);
        change(&mut file);
        let result = loader::check_file(&file);
        result.map_err(|failure| failure.to_string())
    };
    assert_eq!(check(&|_| ()), Ok(()));
    // This table would be longer than the file.
    let mut file = firmware(SMALLEST);
    file[0x28..0x2c].copy_from_slice(&256u32.to_le_bytes());
    file[0x40..0x44].fill(0);
    assert!(loader::check_file(&file).is_err());
    let missing = "the firmware lacks a part (0x62746632)";
    let wrong = "the firmware has a wrong seed";
    for (offset, value, text) in [
        // The table of the file, and the entry for the seed.
        (0x28, 1, missing),
        (0x28, 257, missing),
        (0x28, u32::MAX, missing),
        (0x40, 0, missing),
        (0x44, 5000 - 0x6e, missing),
        (0x44, u32::MAX - 1, missing),
        (0x44, SEED as u32 + 1, missing),
        (0x48, 0, missing),
        (0x48, 0x2e, wrong),
        (0x48, 0x72, wrong),
        (0x48, 0x60, wrong),
        // The entries of the seed.
        (SEED + 0x24, 0, "the firmware lacks a part (0x6377736d)"),
        (SEED + 0x28, 3, wrong),
        (SEED + 0x60, 0, "the firmware lacks a part (0x6377736d)"),
        (
            SEED + 0x48,
            16 << 20,
            "the firmware needs more memory (0x1008280)",
        ),
        (
            SEED + 0x64,
            u32::MAX,
            "the firmware needs more memory (0x100002fff)",
        ),
    ] {
        let set = |file: &mut [u8]| file[offset..][..4].copy_from_slice(&u32::to_le_bytes(value));
        let found = check(&set).unwrap_err();
        assert!(found.starts_with(text), "{offset:#x}: {found}");
    }
}
