//! Host tests for restarting the Mac and turning it off. Run with
//! rustc --edition=2021 --test tools/shutdown.rs -o shutdown-test && ./shutdown-test

#[path = "../kernel/src/drivers/apple/rtkit.rs"]
mod rtkit;
#[path = "../kernel/src/drivers/apple/shutdown.rs"]
#[allow(dead_code)]
mod shutdown;
#[path = "../kernel/src/drivers/apple/smc.rs"]
mod smc;

use shutdown::Block;
use smc::Smc;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, VecDeque},
    fmt::Arguments,
    ops::Range,
    panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
    rc::Rc,
};

/// What goes wrong in a test.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    SmcStopped,
    /// Neither the SMC nor the watchdog works.
    Dead,
    /// The SMC refuses this plan, or agrees and then does nothing.
    Refused(&'static str),
    Ignored(&'static str),
    /// The queue for commands stays full.
    BusStuck,
    /// The power chip does not answer, or with these bits flipped.
    ChipSilent,
    ChipAnswers(u32),
    /// It answers, but without the data.
    ChipShort,
    /// It keeps the value of this register.
    Fixed(u16),
}

/// How a session ends. The driver does not get to run any further.
#[derive(Debug, PartialEq)]
enum End {
    Off,
    /// By the SMC or by the watchdog.
    Restart(&'static str),
}

struct Machine {
    fault: Fault,
    /// Microseconds.
    now: Cell<u64>,
    mailbox: RefCell<VecDeque<(u64, u8)>>,
    /// The value of a key in the memory of the SMC.
    value: Cell<u32>,
    open: Cell<bool>,
    plans: RefCell<Vec<String>>,
    /// When the SMC turns the Mac off.
    off: Cell<Option<u64>>,
    /// The registers of the power chip and the two queues of its bus.
    chip: RefCell<BTreeMap<u16, u8>>,
    /// A command that waits for its data.
    command: Cell<Option<u32>>,
    answers: RefCell<VecDeque<(u64, u32)>>,
    watchdog: RefCell<BTreeMap<usize, u32>>,
    log: RefCell<Vec<String>>,
}

#[derive(Clone)]
struct Fake(Rc<Machine>);

const SHARED: u64 = 0x2_8de9_0000;

impl Fake {
    fn new(fault: Fault) -> Self {
        // iBoot has counted two failed starts and a panic. The other flags
        // belong to someone else.
        let chip = [(0xf801, 0x2f), (0xf802, 0x12), (0xf80f, 0x41)].into();
        Self(Rc::new(Machine {
            fault,
            now: Cell::new(0),
            mailbox: RefCell::default(),
            value: Cell::new(0),
            open: Cell::new(false),
            plans: RefCell::default(),
            off: Cell::new(None),
            chip: RefCell::new(chip),
            command: Cell::new(None),
            answers: RefCell::default(),
            watchdog: RefCell::default(),
            log: RefCell::default(),
        }))
    }

    fn pass(&self, microseconds: u64) {
        self.0.now.set(self.0.now.get() + microseconds);
        if let Some(off) = self.0.off.get().filter(|off| *off <= self.0.now.get()) {
            self.0.now.set(off);
            // The flag decides at the very end.
            resume_unwind(Box::new(match self.chip(0xf80f) & 8 {
                0 => End::Restart("SMC"),
                _ => End::Off,
            }));
        }
    }

    fn chip(&self, register: u16) -> u8 {
        self.0.chip.borrow()[&register]
    }

    fn answer(&self, word: u32) {
        let due = self.0.now.get() + 30;
        self.0.answers.borrow_mut().push_back((due, word));
    }

    fn execute(&self, command: u32, data: Option<u32>) {
        let register = (command >> 16) as u16;
        let wrong = match self.0.fault {
            Fault::ChipSilent => return,
            Fault::ChipAnswers(bits) => bits,
            _ => 0,
        };
        match data {
            None => {
                self.answer((command & 0x7fff | 1 << 16) ^ wrong);
                if self.0.fault != Fault::ChipShort {
                    self.answer(self.chip(register) as u32);
                }
            }
            Some(data) => {
                self.answer((command & 0x7fff | 1 << 15) ^ wrong);
                if self.0.fault != Fault::Fixed(register) {
                    self.0.chip.borrow_mut().insert(register, data as u8);
                }
            }
        }
    }

    /// Restart or turn off. Returns the end or the failure.
    fn stop(&self, restart: bool) -> Result<End, String> {
        let run = || match Smc::open(self.clone()) {
            smc if restart => shutdown::restart(self, smc),
            Ok(smc) => shutdown::power_off(self, smc),
            Err(failure) => failure,
        };
        match catch_unwind(AssertUnwindSafe(run)) {
            Ok(failure) => Err(failure.to_string()),
            Err(end) => match end.downcast::<End>() {
                Ok(end) => Ok(*end),
                Err(panic) => resume_unwind(panic),
            },
        }
    }
}

impl shutdown::Host for Fake {
    fn read(&self, block: Block, offset: usize) -> u32 {
        self.pass(1);
        let mut answers = self.0.answers.borrow_mut();
        let arrived = answers.front().is_some_and(|a| a.0 <= self.0.now.get());
        match (block, offset) {
            (Block::Bus, 0x200) => {
                let sent = self.0.fault != Fault::BusStuck;
                (sent as u32) << 14 | (!arrived as u32) << 30
            }
            (Block::Bus, 0x220) => {
                assert!(arrived, "nothing to read");
                answers.pop_front().unwrap().1
            }
            _ => panic!("unexpected read {block:?} {offset:#x}"),
        }
    }

    fn write(&self, block: Block, offset: usize, value: u32) {
        match (block, offset) {
            (Block::Bus, 0x210) => match self.0.command.take() {
                Some(command) => self.execute(command, Some(value)),
                None => {
                    assert!(self.0.answers.borrow().is_empty(), "old answers");
                    match value & 0xffff {
                        0x8e38 => self.execute(value, None),
                        0x8e30 => self.0.command.set(Some(value)),
                        _ => panic!("unexpected command {value:#x}"),
                    }
                }
            },
            (Block::Watchdog, 0x10 | 0x14 | 0x1c) => {
                let mut watchdog = self.0.watchdog.borrow_mut();
                watchdog.insert(offset, value);
                if watchdog.get(&0x1c) == Some(&4) {
                    assert_eq!(watchdog[&0x10], 0);
                    assert!(watchdog[&0x14] < 24_000_000);
                    if self.0.fault != Fault::Dead {
                        drop(watchdog);
                        resume_unwind(Box::new(End::Restart("watchdog")));
                    }
                }
            }
            _ => panic!("unexpected write {block:?} {offset:#x}"),
        }
    }

    fn delay(&self, microseconds: u64) {
        self.pass(microseconds);
    }

    fn log(&self, text: Arguments) {
        self.0.log.borrow_mut().push(text.to_string());
    }
}

/// An SMC without any system endpoints. tools/n1.rs tests the rest.
impl rtkit::Mailbox for Fake {
    fn running(&self) -> bool {
        !matches!(self.0.fault, Fault::SmcStopped | Fault::Dead)
    }

    fn start(&self) {
        panic!("only the firmware starts the SMC");
    }

    fn writable(&self) -> bool {
        true
    }

    fn send(&self, message: u64, endpoint: u8) {
        let answer = match (endpoint, message >> 52, message & 0xffff_ffff) {
            (0, 6, 0x220) => 1 << 52 | 12 << 16 | 11,
            (0, 2, _) => 8 << 52 | 1 << 51 | 1 << 32 | 1,
            (0, 8, _) => 7 << 52 | 0x220,
            (0, 0xb, state) => {
                self.0.open.set(state == 0x20);
                message
            }
            (0, 5, _) => return,
            (0, 6, 0x10) => 7 << 52 | 0x10,
            (0x20, _, 0x17) => SHARED,
            (0x20, ..) => return self.plan(message),
            _ => panic!("unexpected message {message:#x}"),
        };
        self.0.mailbox.borrow_mut().push_back((answer, endpoint));
    }

    fn receive(&self) -> Option<(u64, u8)> {
        self.pass(1);
        self.0.mailbox.borrow_mut().pop_front()
    }
}

impl Fake {
    fn plan(&self, message: u64) {
        assert!(self.0.open.get());
        assert_eq!(message >> 32, 0x4d42_5345); // MBSE
        assert_eq!(message & 0xff_0fff, 0x4_0011);
        let plan = String::from_utf8(self.0.value.get().to_be_bytes().into()).unwrap();
        self.0.plans.borrow_mut().push(plan.clone());
        let refused = matches!(self.0.fault, Fault::Refused(p) if p == plan);
        let code = if refused { 0x84 } else { 4 << 16 };
        self.0
            .mailbox
            .borrow_mut()
            .push_back((message & 0xf000 | code, 0x20));
        let ignored = matches!(self.0.fault, Fault::Ignored(p) if p == plan);
        if refused || ignored {
            return;
        }
        let now = self.0.now.get();
        match plan.as_str() {
            // It takes a while.
            "off1" => self.0.off.set(Some(now + 3_000_000)),
            "phra" => {
                assert_eq!(self.chip(0xf80f) & 8, 0);
                self.0.off.set(Some(now + 500_000));
            }
            _ => (),
        }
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
        self.pass(microseconds);
    }

    fn memory(&self) -> Range<u64> {
        SHARED..SHARED + 4
    }

    fn store(&self, address: u64, value: u32) {
        assert_eq!(address, SHARED);
        self.0.value.set(value);
    }
}

#[test]
fn power_off() {
    let fake = Fake::new(Fault::None);
    // Words that the boot loader did not read.
    fake.answer(0x1234);
    fake.answer(0x5678);
    fake.pass(100);
    assert_eq!(fake.stop(false), Ok(End::Off));
    assert_eq!(*fake.0.plans.borrow(), ["offw", "off1"]);
    assert_eq!([0xf801, 0xf80f].map(|r| fake.chip(r)), [0, 0x49]);
    assert!(fake.0.log.borrow().is_empty());
}

#[test]
fn restart() {
    let fake = Fake::new(Fault::None);
    // An earlier attempt to turn the Mac off has failed.
    fake.0.chip.borrow_mut().insert(0xf80f, 0x49);
    assert_eq!(fake.stop(true), Ok(End::Restart("SMC")));
    assert_eq!(*fake.0.plans.borrow(), ["rest", "phra"]);
    assert_eq!([0xf801, 0xf80f].map(|r| fake.chip(r)), [0, 0x41]);
    assert!(fake.0.log.borrow().is_empty());
}

#[test]
fn restart_without_the_smc() {
    for (fault, text) in [
        (Fault::SmcStopped, "the SMC does not run"),
        (Fault::Refused("phra"), "the SMC refused a value (0x84)"),
        (Fault::Ignored("phra"), "the SMC does not restart the Mac"),
    ] {
        let fake = Fake::new(fault);
        assert_eq!(fake.stop(true), Ok(End::Restart("watchdog")));
        assert_eq!(*fake.0.log.borrow(), [text, "restarting with the watchdog"]);
        assert!(!fake.0.open.get());
        assert_eq!(fake.chip(0xf801), 0);
    }
    let error = "the watchdog does not restart the Mac";
    assert_eq!(Fake::new(Fault::Dead).stop(true), Err(error.into()));
    // It can still agree to the next step.
    let fake = Fake::new(Fault::Refused("rest"));
    assert_eq!(fake.stop(true), Ok(End::Restart("SMC")));
    assert_eq!(*fake.0.log.borrow(), ["the SMC refused a value (0x84)"]);
}

#[test]
fn restart_without_the_power_chip() {
    let fake = Fake::new(Fault::ChipSilent);
    assert_eq!(fake.stop(true), Ok(End::Restart("SMC")));
    assert_eq!(*fake.0.log.borrow(), ["the power chip does not answer"]);
    assert!(fake.0.now.get() < 2_000_000);
}

#[test]
fn a_failure_keeps_the_mac_on() {
    for (fault, text) in [
        (Fault::SmcStopped, "the SMC does not run"),
        (Fault::Refused("offw"), "the SMC refused a value (0x84)"),
        (Fault::Refused("off1"), "the SMC refused a value (0x84)"),
        (Fault::Ignored("off1"), "the SMC does not turn the Mac off"),
        (Fault::BusStuck, "the power chip does not answer"),
        (Fault::ChipSilent, "the power chip does not answer"),
        (Fault::ChipShort, "the power chip does not answer"),
        // Another register answers.
        (
            Fault::ChipAnswers(1),
            "wrong answer from the power chip (0x10e39)",
        ),
        (
            Fault::ChipAnswers(1 << 16),
            "the power chip sends nothing (0xe38)",
        ),
        (
            Fault::ChipAnswers(1 << 15),
            "the power chip refuses a value (0xe30)",
        ),
        (Fault::Fixed(0xf801), "the power chip keeps a value (0x2f)"),
        (Fault::Fixed(0xf80f), "the power chip keeps a value (0x41)"),
    ] {
        let fake = Fake::new(fault);
        assert_eq!(fake.stop(false), Err(text.into()));
        // The next start would end at once with this flag.
        assert_eq!(fake.chip(0xf80f), 0x41);
        assert!(!fake.0.open.get());
        assert!(fake.0.watchdog.borrow().is_empty());
        // The Mac would start again without the flag.
        let asked = fake.0.plans.borrow().iter().any(|plan| plan == "off1");
        let wanted = matches!(fault, Fault::Refused("off1") | Fault::Ignored(_));
        assert_eq!(asked, wanted);
    }
}

#[test]
fn failed_starts_do_not_add_up() {
    let fake = Fake::new(Fault::None);
    for text in [
        "iBoot counted 2 failed starts and 1 panics",
        "iBoot counted 0 failed starts and 0 panics",
    ] {
        assert_eq!(shutdown::reset_counters(&fake), Ok(()));
        assert_eq!(fake.0.log.borrow().last().unwrap(), text);
        assert_eq!(fake.chip(0xf802), 0);
    }
    // The rest stays as it is, and a broken chip does not hold up the start.
    assert_eq!([0xf801, 0xf80f].map(|r| fake.chip(r)), [0x2f, 0x41]);
    for (fault, text) in [
        (Fault::ChipSilent, "the power chip does not answer"),
        (Fault::Fixed(0xf802), "the power chip keeps a value (0x12)"),
    ] {
        let fake = Fake::new(fault);
        let failure = shutdown::reset_counters(&fake).unwrap_err();
        assert_eq!(failure.to_string(), text);
        assert!(fake.0.now.get() < 100_000);
    }
}

#[test]
fn a_later_attempt_works() {
    let fake = Fake::new(Fault::Ignored("off1"));
    assert!(fake.stop(false).is_err());
    assert_eq!(fake.stop(true), Ok(End::Restart("SMC")));
    assert_eq!(*fake.0.plans.borrow(), ["offw", "off1", "rest", "phra"]);
}
