//! Restarting the Mac and turning it off. The SMC does both. iBoot learns from
//! the scratch registers of the power chip whether the system ended on purpose,
//! and whether the Mac stays off.
//!
//! The registers and the order follow src/local_power.c, src/spmi.c and
//! src/wdt.c of our m1n1 fork, which are licensed under GPL-2.0-or-later. What
//! iBoot expects is known from drivers/power/reset/macsmc-reboot.c of Asahi
//! Linux (GPL-2.0-only OR MIT).
//!
//! This file only depends on core so that tools/shutdown.rs can test it on the
//! host.
use super::smc::{self, Failure, Smc};
use core::{convert::Infallible, fmt::Arguments};

/// The register ranges, in the order of the device tree.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Block {
    Watchdog,
    /// The SPMI controller that leads to the power chip.
    Bus,
}

pub const BLOCKS: usize = 2;

pub trait Host {
    fn read(&self, block: Block, offset: usize) -> u32;
    fn write(&self, block: Block, offset: usize, value: u32);
    fn delay(&self, microseconds: u64);
    fn log(&self, text: Arguments);
}

/// This key takes the plans of the system, each a name of four characters.
const PLAN: &[u8; 4] = b"MBSE";
const OFF_SOON: u32 = u32::from_be_bytes(*b"offw");
const OFF: u32 = u32::from_be_bytes(*b"off1");
const RESTART_SOON: u32 = u32::from_be_bytes(*b"rest");
const RESTART: u32 = u32::from_be_bytes(*b"phra");

/// The Mac can take seconds to go off after the SMC has agreed.
const PATIENCE: u64 = 10_000_000;

// The registers of the bus. All of its words go through two queues.
const STATUS: usize = 0x200;
const SEND_EMPTY: u32 = 1 << 14;
const RECEIVE_EMPTY: u32 = 1 << 30;
const COMMAND: usize = 0x210;
const ANSWER: usize = 0x220;

// Commands with an address of 16 bits that move a single byte.
const WRITE: u32 = 0x30;
const READ: u32 = 0x38;
const LAST: u32 = 1 << 15;
const POWER_CHIP: u32 = 0xe;

// An answer repeats the lower 15 bits of the command.
const ACKNOWLEDGED: u32 = 1 << 15;
/// The parity of the first byte was right.
const RECEIVED: u32 = 1 << 16;

// The scratch registers.
/// How far the last start got. Zero means that the system ended on purpose.
const BOOT_STAGE: u16 = 0xf801;
/// Counters of failed starts, in the lower half, and of panics. iBoot wants to
/// reinstall macOS when they get too high.
const BOOT_ERRORS: u16 = 0xf802;
const FLAGS: u16 = 0xf80f;
/// Without this the Mac starts again after it has turned off.
const STAY_OFF: u8 = 1 << 3;

struct PowerChip<'a, H>(&'a H);

impl<H: Host> PowerChip<'_, H> {
    /// Wait until a queue is empty, or until it is not.
    fn wait(&self, queue: u32, empty: bool) -> Result<(), Failure> {
        for _ in 0..5000 {
            if (self.0.read(Block::Bus, STATUS) & queue != 0) == empty {
                return Ok(());
            }
            self.0.delay(10);
        }
        Err("the power chip does not answer".into())
    }

    fn receive(&self) -> Result<u32, Failure> {
        self.wait(RECEIVE_EMPTY, false)?;
        Ok(self.0.read(Block::Bus, ANSWER))
    }

    /// Returns the first word of the answer.
    fn command(&self, code: u32, register: u16, data: Option<u8>) -> Result<u32, Failure> {
        self.wait(SEND_EMPTY, true)?;
        // Words that nobody has read would pass for the answer. The queue
        // holds fewer than this.
        for _ in 0..64 {
            if self.0.read(Block::Bus, STATUS) & RECEIVE_EMPTY != 0 {
                break;
            }
            self.0.read(Block::Bus, ANSWER);
        }
        let command = (register as u32) << 16 | LAST | POWER_CHIP << 8 | code;
        self.0.write(Block::Bus, COMMAND, command);
        if let Some(data) = data {
            self.0.write(Block::Bus, COMMAND, data as u32);
        }
        let answer = self.receive()?;
        if (answer ^ command) & 0x7fff != 0 {
            return Err(Failure(
                "wrong answer from the power chip",
                Some(answer as u64),
            ));
        }
        Ok(answer)
    }

    fn read(&self, register: u16) -> Result<u8, Failure> {
        let answer = self.command(READ, register, None)?;
        if answer & RECEIVED == 0 {
            return Err(Failure("the power chip sends nothing", Some(answer as u64)));
        }
        Ok(self.receive()? as u8)
    }

    /// Change some bits of a register and check the result.
    fn update(&self, register: u16, mask: u8, bits: u8) -> Result<(), Failure> {
        let value = self.read(register)? & !mask | bits;
        let answer = self.command(WRITE, register, Some(value))?;
        if answer & ACKNOWLEDGED == 0 {
            return Err(Failure(
                "the power chip refuses a value",
                Some(answer as u64),
            ));
        }
        match self.read(register)? {
            found if found & mask == bits => Ok(()),
            found => Err(Failure("the power chip keeps a value", Some(found as u64))),
        }
    }

    /// Tell iBoot that the system ends on purpose.
    fn prepare(&self, off: bool) -> Result<(), Failure> {
        self.update(BOOT_STAGE, 0xff, 0)?;
        self.update(FLAGS, STAY_OFF, if off { STAY_OFF } else { 0 })
    }
}

/// Tell iBoot that this start has worked, so that failed ones do not add up
/// until it refuses to start anything but the recovery.
pub fn reset_counters<H: Host>(host: &H) -> Result<(), Failure> {
    let chip = PowerChip(host);
    let count = chip.read(BOOT_ERRORS)?;
    host.log(format_args!(
        "iBoot counted {} failed starts and {} panics",
        count & 15,
        count >> 4
    ));
    if count != 0 {
        chip.update(BOOT_ERRORS, 0xff, 0)?;
    }
    Ok(())
}

/// Turn the Mac off. Only returns if this fails.
pub fn power_off<H: Host, S: smc::Host>(host: &H, mut smc: Smc<S>) -> Failure {
    let chip = PowerChip(host);
    let mut request = || -> Result<Infallible, Failure> {
        smc.write(PLAN, OFF_SOON)?;
        chip.prepare(true)?;
        smc.write(PLAN, OFF)?;
        host.delay(PATIENCE);
        Err("the SMC does not turn the Mac off".into())
    };
    let Err(failure) = request();
    // The next start must not end here.
    let _ = chip.update(FLAGS, STAY_OFF, 0);
    let _ = smc.close();
    failure
}

/// Restart the Mac, without the SMC if necessary. Only returns if this fails.
pub fn restart<H: Host, S: smc::Host>(host: &H, smc: Result<Smc<S>, Failure>) -> Failure {
    let warn = |failure: Failure| host.log(format_args!("{failure}"));
    let mut smc = smc.map_err(warn).ok();
    if let Some(smc) = &mut smc {
        smc.write(PLAN, RESTART_SOON).unwrap_or_else(warn);
    }
    PowerChip(host).prepare(false).unwrap_or_else(warn);
    if let Some(mut smc) = smc {
        match smc.write(PLAN, RESTART) {
            Ok(()) => {
                host.delay(PATIENCE);
                warn("the SMC does not restart the Mac".into());
            }
            Err(failure) => warn(failure),
        }
        let _ = smc.close();
    }
    // iBoot counts this as a failed start, but the Mac does start.
    host.log(format_args!("restarting with the watchdog"));
    host.write(Block::Watchdog, 0x14, 0x10_0000);
    host.write(Block::Watchdog, 0x10, 0);
    host.write(Block::Watchdog, 0x1c, 1 << 2);
    host.delay(1_000_000);
    "the watchdog does not restart the Mac".into()
}
