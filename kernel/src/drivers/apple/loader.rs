//! Hands the firmware to the boot ROM of the N1, which waits for it after
//! n1::bring_up(). The ROM fetches the file from memory by itself and checks
//! its signature.
//!
//! What the ROM expects was learned from the Linux driver in
//! contrib/validated/aurora/series/patches/0036 and from the report in
//! contrib/pending/wireless/aurora-n1/w3 of
//! github.com/rolotrealanis98/m5pro-linux. No code comes from there.
//!
//! This file only depends on core so that tools/n1.rs can test it on the host.
use super::{
    dart::{self, PAGE},
    n1::{Block, Host, Registers},
    smc::Failure,
};

/// The address of our memory for the chip. It is outside of the window of the
/// bridge, and the DART needs a multiple of dart::SPAN.
const BUS: u64 = 0xf000_0000;
/// The stream of the first function. The boot loader bypasses others.
const STREAM: usize = 1;

// The memory holds the tables of the DART, a page for the descriptor, a page
// for message interrupts and then the file. The chip cannot see the tables.
const TABLES: usize = dart::tables(2 * PAGE + LARGEST);
const DESCRIPTOR: usize = TABLES * PAGE;
const MESSAGES: usize = DESCRIPTOR + PAGE;
/// Where the file starts.
pub const FILE: usize = MESSAGES + PAGE;
const LARGEST: usize = 64 << 20;

/// The descriptor takes the length in units of this.
const UNIT: usize = 4096;
const DESCRIPTOR_SIZE: u32 = 0x20;
const MAGIC: &[u8] = b"rkosftab";

// Registers of the boot ROM.
const STAGE: usize = 0x8000;
const LOADED: u32 = 4;
const ANSWER: usize = 0x8040;
const ACCEPTED: u32 = 1;
const PLATFORM: usize = 0x807c;
/// The board and the chip of the Mac.
const J716S: u32 = 0xc_6050;
const START: usize = 0x9000;

// Configuration space.
const COMMAND: usize = 4;
const MEMORY_AND_DMA: u32 = 6;
const CAPABILITIES: usize = 0x34;
const MESSAGE_INTERRUPTS: u32 = 5;

/// The physically contiguous memory for a file of this size.
pub fn memory_size(file: usize) -> Result<usize, Failure> {
    if !(0x30..=LARGEST).contains(&file) {
        return Err(Failure("the firmware has a wrong size", Some(file as u64)));
    }
    Ok(FILE + file.next_multiple_of(PAGE))
}

/// The ROM only reports that it refuses a file. Find the usual reason first.
pub fn check_file(file: &[u8]) -> Result<(), Failure> {
    let word = |offset: usize| {
        let bytes = file[offset..offset + 4].try_into();
        u32::from_le_bytes(bytes.unwrap()) as usize
    };
    if file.get(0x20..0x28) != Some(MAGIC) {
        return Err("this is not firmware for the N1".into());
    }
    let (manifest, size) = (word(0x10), word(0x14));
    if manifest == 0 || size == 0 || manifest.saturating_add(size) > file.len() {
        return Err("the firmware has no manifest".into());
    }
    Ok(())
}

impl<H: Host> Registers<'_, H> {
    /// Give the chip its addresses. Nothing else is on this bus.
    fn open_window(&self) -> Result<(), Failure> {
        let root = Block::Root;
        // The bridge passes on 33 MiB from 0x8000_0000, which the processor
        // sees at 0xb_8000_0000. macOS does the same.
        self.write(root, 0x20, 0xfff0);
        self.write(root, 0x28, 0);
        self.write(root, 0x2c, 0);
        self.write(root, 0x24, 0x8200_8000);
        let range = (0xfff0_fff0, 0x8200_8000);
        self.wait("the bridge has no window", (root, 0x24), range, 0)?;
        // The large area first, because its size is also its alignment.
        for (bar, address) in [(0x20, 0x8000_0000), (0x10, 0x8200_0000)] {
            self.write(Block::Endpoint, bar, address);
            let place = (Block::Endpoint, bar);
            self.wait("the N1 refuses its address", place, (!15, address), 0)?;
            // This is the upper half of a 64-bit address.
            if self.read(Block::Endpoint, bar) & 6 == 4 {
                self.write(Block::Endpoint, bar + 4, 0);
            }
        }
        // The chip gets its stream by its bus number.
        let stream = 1 << 31 | (STREAM as u32) << 16 | 0x100;
        self.write(Block::Port, 0x3004, stream);
        let place = (Block::Port, 0x3004);
        self.wait("the port refuses the stream", place, (u32::MAX, stream), 0)?;
        self.write(root, COMMAND, MEMORY_AND_DMA);
        Ok(())
    }

    /// Send the message interrupts of the chip to our memory. There is no
    /// driver for the interrupt controller yet, and the ROM may wait until it
    /// can send one.
    fn redirect_messages(&self) -> Result<(), Failure> {
        let read = |offset| self.read(Block::Endpoint, offset);
        let mut offset = read(CAPABILITIES) as usize & 0xfc;
        // The list cannot be longer than the space for it.
        for _ in 0..48 {
            if offset < 0x40 {
                break;
            }
            let capability = read(offset);
            if capability & 0xff != MESSAGE_INTERRUPTS {
                offset = capability as usize >> 8 & 0xfc;
                continue;
            }
            let address = BUS + (MESSAGES - DESCRIPTOR) as u64;
            self.write(Block::Endpoint, offset + 4, address as u32);
            // The data follows the address, which can have two halves.
            let mut data = offset + 8;
            if capability & 1 << 23 != 0 {
                self.write(Block::Endpoint, data, (address >> 32) as u32);
                data += 4;
            }
            self.change(Block::Endpoint, data, 0xffff, 0);
            // As many as the chip wants, but at most four.
            let count = (capability >> 17 & 7).min(2);
            let enabled = capability & !(7 << 20) | count << 20 | 1 << 16;
            self.write(Block::Endpoint, offset, enabled);
            return Ok(());
        }
        Err("the N1 has no message interrupts".into())
    }
}

/// Start the download. `memory` is zero except for the file of `size` bytes
/// at the offset FILE. The chip can access it until the next reset, so the
/// memory must not be used again, not even after a failure.
pub fn start<H: Host>(
    host: &H,
    memory: &mut [u64],
    physical: u64,
    size: usize,
) -> Result<(), Failure> {
    let (registers, visible) = (Registers(host), physical + DESCRIPTOR as u64);
    let end = memory_size(size)?;
    assert!(memory.len() * 8 == end && physical.is_multiple_of(PAGE as u64));
    memory[DESCRIPTOR / 8] = BUS + (FILE - DESCRIPTOR) as u64;
    memory[DESCRIPTOR / 8 + 1] = size.next_multiple_of(UNIT) as u64;
    dart::map(memory, physical, BUS, visible, end - DESCRIPTOR);

    registers.check_link()?;
    registers.open_window()?;
    // This also waits until the tables have reached the memory.
    host.delay(1);
    dart::enable(&registers, STREAM, physical)?;
    registers.redirect_messages()?;
    registers.write(Block::Endpoint, COMMAND, MEMORY_AND_DMA);
    let command = (Block::Endpoint, COMMAND);
    let active = (MEMORY_AND_DMA, MEMORY_AND_DMA);
    registers.wait("the N1 stays passive", command, active, 0)?;

    let rom = Block::Rom;
    for (step, offset) in [
        ("the boot ROM is not ready", STAGE),
        ("the boot ROM has already answered", ANSWER),
    ] {
        registers.wait(step, (rom, offset), (u32::MAX, 0), 0)?;
    }
    for (offset, value) in [
        (PLATFORM, J716S),
        (0x803c, 0),
        (0x8044, BUS as u32),
        (0x8048, (BUS >> 32) as u32),
        (0x804c, DESCRIPTOR_SIZE),
    ] {
        registers.write(rom, offset, value);
    }
    // The chip may look at all of this as soon as it is told to start.
    host.delay(1);
    registers.write(rom, START, 1);
    Ok(())
}

/// What the boot ROM has reported since start().
#[derive(Default)]
pub struct Progress {
    answer: u32,
    stage: u32,
    accepted: bool,
}

impl Progress {
    /// Find out if the firmware has arrived. This may take seconds, so call it
    /// from time to time. `late` turns a missing answer into a failure.
    pub fn poll<H: Host>(&mut self, host: &H, late: bool) -> Result<bool, Failure> {
        let registers = Registers(host);
        registers.check_link()?;
        let answer = registers.read(Block::Rom, ANSWER);
        let stage = registers.read(Block::Rom, STAGE);
        if (answer, stage) != (self.answer, self.stage) {
            host.log(format_args!("answer {answer:#x}, stage {stage:#x}"));
            (self.answer, self.stage) = (answer, stage);
        }
        // A Mac has shown the last stage without an answer. The firmware that
        // runs by then may have cleared it, so do not expect both together.
        self.accepted |= answer == ACCEPTED;
        let failure = match (answer, stage) {
            (0 | ACCEPTED, LOADED) => return Ok(true),
            (0 | ACCEPTED, _) if !late => return Ok(false),
            (0 | ACCEPTED, _) if self.accepted => {
                Failure("the firmware does not start", Some(stage.into()))
            }
            (0, _) => Failure("the boot ROM does not answer", Some(stage.into())),
            _ => Failure("the boot ROM refuses the firmware", Some(answer.into())),
        };
        if let Some((error, address)) = dart::fault(&registers) {
            host.log(format_args!(
                "the DART stopped an access to {address:#x} ({error:#x})"
            ));
        }
        Err(failure)
    }
}
