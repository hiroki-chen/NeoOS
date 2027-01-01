//! Client of the SMC, the coprocessor that controls fans, batteries and power
//! lines. Everything it manages is a key with a name of four characters.
//!
//! The protocol follows src/smc.c of m1n1 (github.com/AsahiLinux/m1n1), which
//! is licensed under GPL-2.0-or-later.
//!
//! This file only depends on core so that tools/n1.rs can test it on the host.
use super::rtkit::{self, Handshake, Mailbox};
use core::fmt;

pub trait Host {
    type Mailbox: Mailbox;
    fn mailbox(&self) -> &Self::Mailbox;
    /// Milliseconds since some point in the past.
    fn now(&self) -> u64;
    fn delay(&self, microseconds: u64);
    /// Write to the memory of the SMC. Returns false for any other address.
    fn store(&self, address: u64, value: u32) -> bool;
}

/// The step that failed and the value that shows it, if there is one.
#[derive(Debug, PartialEq)]
pub struct Failure(pub &'static str, pub Option<u32>);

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

const ENDPOINT: u8 = 0x20;

// Bits 0 to 7 hold the command, or the result in an answer. Then follow a
// sequence number of four bits, the size in the third byte and the key.
const WRITE_KEY: u64 = 0x11;
const SHARE_MEMORY: u64 = 0x17;
const NOTIFICATION: u64 = 0x18;

const TIMEOUT: u64 = 2000;

pub struct Smc<H> {
    host: H,
    /// Where the SMC expects the values of keys.
    memory: u64,
    sequence: u64,
}

impl<H: Host> Smc<H> {
    pub fn open(host: H) -> Result<Self, Failure> {
        let mut smc = Self {
            host,
            memory: 0,
            sequence: 0,
        };
        // The firmware starts it, and only the firmware can.
        if !smc.host.mailbox().running() {
            return Err("the SMC does not run".into());
        }
        // The boot loader may have left answers that it did not read.
        smc.idle();
        smc.writable()?;
        let mut shake = Handshake::new(smc.host.mailbox(), smc.host.now());
        loop {
            smc.writable()?;
            if let Some((message, endpoint)) = smc.host.mailbox().receive() {
                if endpoint == 0 && shake.receive(smc.host.mailbox(), message)? {
                    break;
                }
                continue;
            }
            shake.check(smc.host.now())?;
            smc.host.delay(100);
        }
        smc.writable()?;
        rtkit::start_endpoint(smc.host.mailbox(), ENDPOINT);
        smc.writable()?;
        smc.host.mailbox().send(SHARE_MEMORY, ENDPOINT);
        // This answer is nothing but the address.
        smc.memory = smc.receive()?;
        Ok(smc)
    }

    fn writable(&self) -> Result<(), Failure> {
        let due = self.host.now() + TIMEOUT;
        while !self.host.mailbox().writable() {
            if self.host.now() >= due {
                return Err("the SMC does not take messages".into());
            }
            self.host.delay(100);
        }
        Ok(())
    }

    /// The next message that is not a notification.
    fn receive(&self) -> Result<u64, Failure> {
        let due = self.host.now() + TIMEOUT;
        loop {
            match self.host.mailbox().receive() {
                Some((message, ENDPOINT)) if message & 0xff != NOTIFICATION => return Ok(message),
                Some(_) => (),
                None if self.host.now() >= due => return Err("no answer from the SMC".into()),
                None => self.host.delay(100),
            }
        }
    }

    pub fn write(&mut self, key: &[u8; 4], value: u32) -> Result<(), Failure> {
        if !self.host.store(self.memory, value) {
            let address = Some(self.memory as u32);
            return Err(Failure("the SMC shares unknown memory", address));
        }
        self.sequence = (self.sequence + 1) % 16;
        let key = u32::from_be_bytes(*key) as u64;
        let message = key << 32 | 4 << 16 | self.sequence << 12 | WRITE_KEY;
        self.writable()?;
        self.host.mailbox().send(message, ENDPOINT);
        loop {
            let answer = self.receive()?;
            if answer >> 12 & 15 != self.sequence {
                continue;
            }
            return match answer as u32 & 0xff {
                0 => Ok(()),
                code => Err(Failure("the SMC refused a value", Some(code))),
            };
        }
    }

    /// Take unexpected messages, so that the SMC never waits for space.
    pub fn idle(&self) {
        for _ in 0..16 {
            if self.host.mailbox().receive().is_none() {
                break;
            }
        }
    }
}
