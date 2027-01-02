//! Hands the firmware to the boot ROM of the N1, which waits for it after
//! n1::bring_up(). The ROM fetches the file from memory by itself and checks
//! its signature. After n1::restart_link() the chip consists of three
//! functions, which control it and provide Wi-Fi and Bluetooth.
//!
//! What the ROM expects was learned from the Linux driver in
//! contrib/validated/aurora/series/patches/0036 and from the report in
//! contrib/pending/wireless/aurora-n1/w3 of
//! github.com/rolotrealanis98/m5pro-linux. No code comes from there.
//!
//! This file only depends on core so that tools/n1.rs can test it on the host.
use super::{
    dart::{self, PAGE},
    ipc::{self, Area, Function},
    n1::{Block, Host, Registers, COMMAND, DMA, FUNCTION, MEMORY, MESSAGE_INTERRUPTS},
    smc::Failure,
};
use core::sync::atomic::AtomicU16;

/// The address of our memory for the chip. It is outside of the window of the
/// bridge, and the DART needs a multiple of dart::SPAN.
const BUS: u64 = 0xf000_0000;
/// The registers of the first function, as the chip sees their address.
const REGISTERS: u32 = 0x8200_0000;
/// The functions that the firmware adds, and the failure without them.
const FUNCTIONS: [(u32, &str); 2] = [
    (0x1902_106b, "the N1 has no Wi-Fi function"),
    (0x1903_106b, "the N1 has no Bluetooth function"),
];

// The memory holds the tables of the DART, a page for the descriptor, a page
// for message interrupts, the file, and what the firmware shares with us. The
// chip cannot see the tables.
const TABLES: usize = dart::tables(2 * PAGE + LARGEST + ipc::MEMORY);
const DESCRIPTOR: usize = TABLES * PAGE;
const MESSAGES: usize = DESCRIPTOR + PAGE;
/// Where the file starts.
pub const FILE: usize = MESSAGES + PAGE;
const LARGEST: usize = 64 << 20;

/// The descriptor takes the length in units of this.
const UNIT: usize = 4096;
pub const DESCRIPTOR_SIZE: u32 = 0x20;
const MAGIC: &[u8] = b"rkosftab";

// Registers of the boot ROM.
pub const STAGE: usize = 0x8000;
const LOADED: u32 = 4;
const ANSWER: usize = 0x8040;
const ACCEPTED: u32 = 1;
const PLATFORM: usize = 0x807c;
/// The board and the chip of the Mac.
const J716S: u32 = 0xc_6050;
/// Where the descriptor is, and its size.
pub const DESCRIPTOR_ADDRESS: usize = 0x8044;
const START: usize = 0x9000;

/// The physically contiguous memory for a file of this size.
pub fn memory_size(file: usize) -> Result<usize, Failure> {
    if !(0x30..=LARGEST).contains(&file) {
        return Err(Failure("the firmware has a wrong size", Some(file as u64)));
    }
    Ok(FILE + file.next_multiple_of(PAGE) + ipc::MEMORY)
}

/// The parts of the memory that are left after start(): the descriptor, the
/// file, and the rest, which is still unused.
pub fn split(memory: &'static [AtomicU16], file: usize) -> [Area; 3] {
    let visible = Area::new(&memory[DESCRIPTOR / 2..], BUS);
    let (file, rest) = (FILE - DESCRIPTOR, file.next_multiple_of(PAGE));
    [
        visible.part(0, PAGE),
        visible.part(file, rest),
        visible.part(file + rest, ipc::MEMORY),
    ]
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
    ipc::find_seed(file.len(), word)?;
    Ok(())
}

impl<H: Host> Registers<'_, H> {
    /// Open the way to the chip. Nothing else is on this bus.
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
        self.write(root, COMMAND, MEMORY | DMA);
        // This area has 32 MiB, which is also its alignment.
        self.assign(0, 0x20, 0x8000_0000)
    }

    fn assign(&self, function: usize, bar: usize, address: u32) -> Result<(), Failure> {
        let bar = function * FUNCTION + bar;
        self.write(Block::Endpoint, bar, address);
        let place = (Block::Endpoint, bar);
        self.wait("the N1 refuses its address", place, (!15, address), 0)?;
        // This is the upper half of a 64-bit address.
        if self.read(Block::Endpoint, bar) & 6 == 4 {
            self.write(Block::Endpoint, bar + 4, 0);
        }
        Ok(())
    }

    /// Give a function its registers and the access to our memory. `tables` is
    /// the address of the tables, unless the DART already knows it. The
    /// function can send 2^`messages` different interrupts.
    fn open(&self, function: usize, tables: Option<u64>, messages: u32) -> Result<(), Failure> {
        self.wake(function);
        let registers = REGISTERS + (function << 16) as u32;
        self.assign(function, 0x10, registers)?;
        // The chip gets its stream by its bus number.
        let stream = function + 1;
        let place = (Block::Port, 0x3000 + 4 * stream);
        let entry = (1 << 31 | stream << 16 | 0x100 | function) as u32;
        self.write(place.0, place.1, entry);
        self.wait("the port refuses the stream", place, (u32::MAX, entry), 0)?;
        if let Some(tables) = tables {
            // This also waits until the tables have reached the memory.
            self.0.delay(1);
            dart::enable(self, stream, tables)?;
        }
        if messages > 0 {
            self.redirect_messages(function, messages)?;
        }
        let command = (Block::Endpoint, function * FUNCTION + COMMAND);
        let active = (MEMORY | DMA, MEMORY | DMA);
        self.write(command.0, command.1, active.1);
        self.wait("the N1 stays passive", command, active, 0)
    }

    /// Send the message interrupts of a function to our memory. There is no
    /// driver for the interrupt controller yet, and the firmware may wait
    /// until it can send one.
    fn redirect_messages(&self, function: usize, count: u32) -> Result<(), Failure> {
        let found = self.capability(function, MESSAGE_INTERRUPTS);
        let (offset, capability) = found.ok_or("the N1 has no message interrupts")?;
        let offset = function * FUNCTION + offset;
        let address = BUS + (MESSAGES - DESCRIPTOR) as u64;
        self.write(Block::Endpoint, offset + 4, address as u32);
        // The data follows the address, which can have two halves.
        let mut data = offset + 8;
        if capability & 1 << 23 != 0 {
            self.write(Block::Endpoint, data, (address >> 32) as u32);
            data += 4;
        }
        self.change(Block::Endpoint, data, 0xffff, 0);
        // At most as many as the chip wants.
        let count = (capability >> 17 & 7).min(count);
        let enabled = capability & !(7 << 20) | count << 20 | 1 << 16;
        self.write(Block::Endpoint, offset, enabled);
        Ok(())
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
    registers.open(0, Some(physical), 2)?;

    let rom = Block::Chip;
    for (step, offset) in [
        ("the boot ROM is not ready", STAGE),
        ("the boot ROM has already answered", ANSWER),
    ] {
        registers.wait(step, (rom, offset), (u32::MAX, 0), 0)?;
    }
    for (offset, value) in [
        (PLATFORM, J716S),
        (0x803c, 0),
        (DESCRIPTOR_ADDRESS, BUS as u32),
        (DESCRIPTOR_ADDRESS + 4, (BUS >> 32) as u32),
        (DESCRIPTOR_ADDRESS + 8, DESCRIPTOR_SIZE),
    ] {
        registers.write(rom, offset, value);
    }
    // The chip may look at all of this as soon as it is told to start.
    host.delay(1);
    registers.write(rom, START, 1);
    Ok(())
}

/// Give the chip its addresses again after n1::restart_link(), and wait for the
/// functions that its firmware adds. `physical` is the one from start().
pub async fn reconnect<H: Host>(host: &H, physical: u64) -> Result<(), Failure> {
    let registers = Registers(host);
    registers.check_link()?;
    registers.open_window()?;
    registers.open(0, None, 2)?;
    // Before that, the chip only has this one.
    let (step, control) = ("the control firmware does not load", Function::new(host, 0));
    let ready = control.reach(step, STAGE, 1, 5000).await;
    ready.inspect_err(|_| dart::report(&registers))?;
    for (function, (id, missing)) in (1..).zip(FUNCTIONS) {
        let place = (Block::Endpoint, function * FUNCTION);
        registers.wait(missing, place, (u32::MAX, id), 100)?;
        // Nobody uses Bluetooth yet.
        let messages = if function == 1 { 4 } else { 0 };
        registers.open(function, Some(physical), messages)?;
    }
    host.log(format_args!(
        "found 106b:1902 (Wi-Fi) and 106b:1903 (Bluetooth)"
    ));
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
        let answer = registers.read(Block::Chip, ANSWER);
        let stage = registers.read(Block::Chip, STAGE);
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
        dart::report(&registers);
        Err(failure)
    }
}
