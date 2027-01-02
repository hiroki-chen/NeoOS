//! Client of the SMC, the coprocessor that controls fans, batteries and power
//! lines. Everything it manages is a key with a name of four characters.
//!
//! The protocol follows src/smc.c and src/rtkit.c of m1n1
//! (github.com/AsahiLinux/m1n1), which are licensed under GPL-2.0-or-later.
//!
//! This file only depends on core so that tools/n1.rs can test it on the host.
use super::rtkit::{self, Handshake, Mailbox};
use core::{fmt, mem, ops::Range};

pub trait Host {
    type Mailbox: Mailbox;
    fn mailbox(&self) -> &Self::Mailbox;
    /// Milliseconds since some point in the past.
    fn now(&self) -> u64;
    fn delay(&self, microseconds: u64);
    /// The physical addresses of the memory in the SMC.
    fn memory(&self) -> Range<u64>;
    /// Write to an aligned address in this range.
    fn store(&self, address: u64, value: u32);
}

/// The step that failed and the value that shows it, if there is one.
#[derive(Debug, PartialEq)]
pub struct Failure(pub &'static str, pub Option<u64>);

impl From<&'static str> for Failure {
    fn from(step: &'static str) -> Self {
        Self(step, None)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.1 {
            Some(value) => write!(f, "{} ({value:#x})", self.0),
            None => f.write_str(self.0),
        }
    }
}

// The endpoints of RTKit itself.
const CRASH_LOG: u8 = 1;
const SYSTEM_LOG: u8 = 2;
const REPORTS: u8 = 4;
const SYSTEM: [u8; 5] = [CRASH_LOG, SYSTEM_LOG, 3, REPORTS, 8];
/// The endpoint for keys.
const KEYS: u8 = 0x20;

// Bits 0 to 7 hold the command, or the result in an answer. Then follow a
// sequence number of four bits, the size in the third byte and the key.
const WRITE_KEY: u64 = 0x11;
const SHARE_MEMORY: u64 = 0x17;
const NOTIFICATION: u64 = 0x18;

/// Limits every exchange as a whole, however many messages arrive meanwhile.
const TIMEOUT: u64 = 2000;

pub struct Smc<H> {
    host: H,
    /// Where the SMC expects the values of keys.
    memory: u64,
    sequence: u64,
    /// The endpoints of RTKit are open. What they sent before is from an
    /// earlier session.
    open: bool,
    /// The SMC has announced its buffer for crash reports.
    crash_log: bool,
}

impl<H: Host> Smc<H> {
    pub fn open(host: H) -> Result<Self, Failure> {
        let mut smc = Self {
            host,
            memory: 0,
            sequence: 0,
            open: false,
            crash_log: false,
        };
        // The firmware starts it, and only the firmware can.
        if !smc.host.mailbox().running() {
            return Err("the SMC does not run".into());
        }
        let due = smc.due();
        smc.writable(due)?;
        // The handshake skips messages that the boot loader did not read.
        let mut shake = Handshake::new(smc.host.mailbox(), smc.host.now());
        let endpoints = loop {
            match shake.endpoints() {
                Some(endpoints) => break endpoints,
                None => smc.advance(&mut shake, due)?,
            };
        };
        if endpoints >> KEYS & 1 == 0 {
            return Err(Failure("the SMC offers no keys", Some(endpoints)));
        }
        smc.open = true;
        // Firmware may refuse to power up until all of these are open.
        for endpoint in SYSTEM {
            if endpoints >> endpoint & 1 != 0 {
                smc.writable(due)?;
                rtkit::start_endpoint(smc.host.mailbox(), endpoint);
            }
        }
        while !smc.advance(&mut shake, due)? {}
        if let Err(failure) = smc.share_memory() {
            // The first failure says more than one of this.
            let _ = smc.close();
            return Err(failure);
        }
        Ok(smc)
    }

    fn share_memory(&mut self) -> Result<(), Failure> {
        let due = self.due();
        self.writable(due)?;
        rtkit::start_endpoint(self.host.mailbox(), KEYS);
        self.send(SHARE_MEMORY, KEYS, due)?;
        // This answer is nothing but the address.
        self.memory = self.answer(due)?;
        let range = self.host.memory();
        let end = self.memory.saturating_add(4);
        if self.memory % 4 != 0 || self.memory < range.start || end > range.end {
            return Err(Failure("the SMC shares unknown memory", Some(self.memory)));
        }
        Ok(())
    }

    /// Leave the SMC the way the boot loader did, ready for the next session.
    /// Without this it may not get through a restart of the Mac.
    pub fn close(mut self) -> Result<(), Failure> {
        let due = self.due();
        for (request, answer) in rtkit::SHUTDOWN {
            self.send(request, 0, due)?;
            loop {
                if self.host.now() >= due {
                    return Err("the SMC does not end the session".into());
                }
                match self.receive(due)? {
                    Some((message, 0)) if rtkit::confirms(message, answer) => break,
                    _ => (),
                }
            }
        }
        Ok(())
    }

    fn due(&self) -> u64 {
        self.host.now() + TIMEOUT
    }

    fn writable(&self, due: u64) -> Result<(), Failure> {
        while !self.host.mailbox().writable() {
            if self.host.now() >= due {
                return Err("the SMC does not take messages".into());
            }
            self.host.delay(100);
        }
        Ok(())
    }

    fn send(&self, message: u64, endpoint: u8, due: u64) -> Result<(), Failure> {
        self.writable(due)?;
        self.host.mailbox().send(message, endpoint);
        Ok(())
    }

    /// Take a message if there is one. Those of RTKit itself are handled here.
    fn receive(&mut self, due: u64) -> Result<Option<(u64, u8)>, Failure> {
        let Some((message, endpoint)) = self.host.mailbox().receive() else {
            self.host.delay(100);
            return Ok(None);
        };
        match (endpoint, message >> 52 & 0xff) {
            (1..=31, _) if !self.open => (),
            // A line of the log and two kinds of reports have to be sent back.
            (SYSTEM_LOG, 5) | (REPORTS, 8 | 0xc) => self.send(message, endpoint, due)?,
            // The SMC has its own buffers. It names the one for crash reports
            // again when it has written one.
            (CRASH_LOG, 1) if mem::replace(&mut self.crash_log, true) => {
                return Err("the SMC has crashed".into());
            }
            (CRASH_LOG | SYSTEM_LOG | REPORTS, 1) if message & 0x3ff_ffff_ffff == 0 => {
                return Err("the SMC asks for a buffer".into());
            }
            (1..=31, _) => (),
            _ => return Ok(Some((message, endpoint))),
        }
        Ok(None)
    }

    /// One step of the handshake. Returns true at its end.
    fn advance(&mut self, shake: &mut Handshake, due: u64) -> Result<bool, Failure> {
        shake.check(self.host.now())?;
        match self.receive(due)? {
            Some((message, 0)) => {
                self.writable(due)?;
                Ok(shake.receive(self.host.mailbox(), message)?)
            }
            _ => Ok(false),
        }
    }

    /// The next message about keys that is not a notification.
    fn answer(&mut self, due: u64) -> Result<u64, Failure> {
        while self.host.now() < due {
            match self.receive(due)? {
                Some((message, KEYS)) if message & 0xff != NOTIFICATION => return Ok(message),
                _ => (),
            }
        }
        Err("no answer from the SMC".into())
    }

    pub fn write(&mut self, key: &[u8; 4], value: u32) -> Result<(), Failure> {
        self.host.store(self.memory, value);
        self.sequence = (self.sequence + 1) % 16;
        let key = u32::from_be_bytes(*key) as u64;
        let message = key << 32 | 4 << 16 | self.sequence << 12 | WRITE_KEY;
        let due = self.due();
        self.send(message, KEYS, due)?;
        loop {
            let answer = self.answer(due)?;
            if answer >> 12 & 15 != self.sequence {
                continue;
            }
            return match answer & 0xff {
                0 => Ok(()),
                code => Err(Failure("the SMC refused a value", Some(code))),
            };
        }
    }
}
