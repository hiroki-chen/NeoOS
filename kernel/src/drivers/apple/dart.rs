//! The DART between the N1 and the memory. It translates every address that
//! the chip accesses, and refuses those that are not in our tables.
//!
//! The registers and the format of the tables follow src/dart.c and
//! src/dart_t8110.h of m1n1, which are licensed under GPL-2.0-or-later.
//!
//! This file only depends on core so that tools/n1.rs can test it on the host.
use super::{
    n1::{Block, Host, Registers},
    smc::Failure,
};

pub const PAGE: usize = 1 << 14;
/// Entries per table, and the bytes that one table of the lower level covers.
const ENTRIES: usize = PAGE / 8;
pub const SPAN: usize = ENTRIES * PAGE;

const VALID: u64 = 1;
/// The last of the four parts of a page that the chip may access.
const END: u64 = 0xfff << 40;

const TRANSLATE: u32 = 1;
const CONTROL: usize = 0x1000;
const ROOT: usize = 0x1400;
const ENABLE: usize = 0xc00;
const COMMAND: usize = 0x80;
const BUSY: u32 = 1 << 31;
const ERROR: usize = 0x100;
const ERROR_ADDRESS: usize = 0x170;
/// Registers that no longer accept writes.
const LOCKS: [usize; 2] = [0x200, 0x208];

fn entry(physical: u64) -> u64 {
    (physical / PAGE as u64) << 10 | VALID
}

/// How many tables a mapping needs. It must start at a multiple of SPAN.
pub const fn tables(len: usize) -> usize {
    1 + len.div_ceil(SPAN)
}

/// Map `len` bytes at the address `bus` to `physical`. The tables are empty
/// and contiguous, and start at the physical address `root`.
pub fn map(tables: &mut [u64], root: u64, bus: u64, physical: u64, len: usize) {
    let first = bus as usize / SPAN;
    for index in 0..len.div_ceil(SPAN) {
        tables[first + index] = entry(root + ((1 + index) * PAGE) as u64);
    }
    for index in 0..len.div_ceil(PAGE) {
        tables[ENTRIES + index] = entry(physical + (index * PAGE) as u64) | END;
    }
}

/// Let a stream use the tables at the physical address `root`.
pub fn enable<H: Host>(registers: &Registers<H>, stream: usize, root: u64) -> Result<(), Failure> {
    let block = Block::Dart;
    for lock in LOCKS {
        let locked = "the boot loader has locked the DART";
        registers.wait(locked, (block, lock), (u32::MAX, 0), 0)?;
    }
    let streams = (block, ENABLE);
    registers.wait("the DART is in use", streams, (1 << stream, 0), 0)?;
    for (offset, value) in [
        (ROOT + 4 * stream, ((root / PAGE as u64) as u32) << 2 | 1),
        (CONTROL + 4 * stream, TRANSLATE),
    ] {
        registers.write(block, offset, value);
        let taken = (u32::MAX, value);
        registers.wait("the DART refuses a setting", (block, offset), taken, 0)?;
    }
    registers.write(block, ENABLE, 1 << stream);
    // The command zero discards all earlier translations.
    registers.write(block, COMMAND, 0);
    registers.wait("the DART stays busy", (block, COMMAND), (BUSY, 0), 10)
}

/// Log the last access that the DART refused.
pub fn report<H: Host>(registers: &Registers<H>) {
    let read = |offset| registers.read(Block::Dart, offset);
    let error = read(ERROR);
    let address = u64::from(read(ERROR_ADDRESS + 4)) << 32 | u64::from(read(ERROR_ADDRESS));
    if error & BUSY != 0 {
        registers.0.log(format_args!(
            "the DART stopped an access to {address:#x} ({error:#x})"
        ));
    }
}
