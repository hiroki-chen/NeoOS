//! RTKit, the operating system of Apple's coprocessors. This is the part that
//! all of them share: the power-up handshake on the mailbox.
//!
//! This file only depends on core so that the tests in tools can use it on
//! the host. All times are in milliseconds.

pub trait Mailbox {
    /// The coprocessor executes its firmware.
    fn running(&self) -> bool;
    fn start(&self);
    /// There is room for a message.
    fn writable(&self) -> bool;
    fn send(&self, message: u64, endpoint: u8);
    /// The next message and the endpoint it came from.
    fn receive(&self) -> Option<(u64, u8)>;
}

// Management messages use endpoint 0 and have their type in bits 52 to 59.
const HELLO: u64 = 1;
const HELLO_ACK: u64 = 2;
const START_ENDPOINT: u64 = 5;
const IOP_POWER: u64 = 6;
const IOP_POWER_ACK: u64 = 7;
const ENDPOINTS: u64 = 8;
const AP_POWER: u64 = 0xb;
const LAST_ENDPOINTS: u64 = 1 << 51;
const POWER_ON: u64 = 0x20;
const POWER_INIT: u64 = 0x220;
const POWER_QUIET: u64 = 0x10;

/// The requests that end a session, and the answer to each.
pub const SHUTDOWN: [(u64, u64); 2] = [
    (AP_POWER << 52 | POWER_QUIET, AP_POWER << 52 | POWER_QUIET),
    (
        IOP_POWER << 52 | POWER_QUIET,
        IOP_POWER_ACK << 52 | POWER_QUIET,
    ),
];

const TIMEOUT: u64 = 2000;

fn manage(mailbox: &impl Mailbox, kind: u64, body: u64) {
    mailbox.send(kind << 52 | body, 0);
}

/// Compare the type and the power state. The latter has flags in its upper
/// byte.
pub fn confirms(message: u64, answer: u64) -> bool {
    (message ^ answer) & (0xff << 52 | 0xff) == 0
}

/// Open an endpoint of the firmware. Those below 32 belong to RTKit itself. The
/// others need a complete handshake.
pub fn start_endpoint(mailbox: &impl Mailbox, endpoint: u8) {
    manage(mailbox, START_ENDPOINT, (endpoint as u64) << 32 | 2);
}

/// Each state waits for the message of the same name.
#[derive(Clone, Copy, PartialEq)]
enum State {
    Hello,
    Endpoints,
    IopPower,
    ApPower,
}

pub struct Handshake {
    state: State,
    due: u64,
    /// A bit for each of the first 64 endpoints that the firmware has.
    endpoints: u64,
}

impl Handshake {
    /// Wake the coprocessor up. The mailbox must be writable.
    pub fn new(mailbox: &impl Mailbox, now: u64) -> Self {
        if !mailbox.running() {
            mailbox.start();
        }
        manage(mailbox, IOP_POWER, POWER_INIT);
        Self {
            state: State::Hello,
            due: now + TIMEOUT,
            endpoints: 0,
        }
    }

    /// The endpoints of the firmware, once the list is complete.
    pub fn endpoints(&self) -> Option<u64> {
        let complete = !matches!(self.state, State::Hello | State::Endpoints);
        complete.then_some(self.endpoints)
    }

    /// Handle a message to endpoint 0, which may need an answer. Returns true
    /// once the coprocessor is online.
    pub fn receive(&mut self, mailbox: &impl Mailbox, message: u64) -> Result<bool, &'static str> {
        // The power states have flags in the upper byte.
        let power = message & 0xff;
        match (self.state, message >> 52 & 0xff) {
            (State::Hello, HELLO) => {
                let (low, high) = (message & 0xffff, message >> 16 & 0xffff);
                let version = high.min(12);
                if version < low.max(11) {
                    return Err("unknown coprocessor protocol");
                }
                manage(mailbox, HELLO_ACK, version << 16 | version);
                self.state = State::Endpoints;
            }
            (State::Endpoints, ENDPOINTS) => {
                // Each message covers 32 endpoints.
                let page = message >> 32 & 7;
                if page < 2 {
                    self.endpoints |= (message & 0xffff_ffff) << (32 * page);
                }
                let last = message & LAST_ENDPOINTS;
                let more = if last == 0 { 1 } else { 0 };
                manage(mailbox, ENDPOINTS, page << 32 | last | more);
                if last != 0 {
                    self.state = State::IopPower;
                }
            }
            (State::IopPower, IOP_POWER_ACK) if power == POWER_ON => {
                manage(mailbox, AP_POWER, POWER_ON);
                self.state = State::ApPower;
            }
            (State::ApPower, AP_POWER) if power == POWER_ON => return Ok(true),
            _ => (),
        }
        Ok(false)
    }

    /// Names the message that did not arrive in time.
    pub fn check(&self, now: u64) -> Result<(), &'static str> {
        if now < self.due {
            return Ok(());
        }
        Err(match self.state {
            State::Hello => "the coprocessor does not start",
            State::Endpoints => "no endpoints from the coprocessor",
            _ => "the coprocessor does not confirm its power state",
        })
    }
}
