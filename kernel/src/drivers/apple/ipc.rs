//! Starts the firmware of the N1 after loader::reconnect(), and exchanges
//! messages with it. Apple calls this transport ACIPC.
//!
//! The chip has a control firmware, which starts the ones for Wi-Fi and
//! Bluetooth. Each has registers of its own, and shares a context with us. That
//! consists of a header, rings of descriptors, and four arrays with the
//! positions in all rings. The first ring carries messages, which open others.
//!
//! The layouts and the order were learned from the Linux driver in
//! drivers/net/wireless/apple/centauri of github.com/aurora-silicon/linux at
//! 33bec4016c46, and from the patches to it in
//! contrib/validated/aurora/series of github.com/rolotrealanis98/m5pro-linux,
//! which were tested on the J716s. No code comes from there.
//!
//! This file only depends on core so that tools/n1.rs can test it on the host.
use super::{
    dart::{self, PAGE},
    loader::{DESCRIPTOR_ADDRESS, DESCRIPTOR_SIZE, STAGE},
    n1::{Block, Host, Registers, FUNCTION},
    smc::Failure,
};
use core::sync::atomic::{AtomicU16, Ordering};

/// How much of the memory all of this takes.
pub const MEMORY: usize = 56 << 20;
/// The most that the working memory of the firmware may need.
const LARGEST: usize = 16 << 20;
/// The time between two looks at something that the chip changes.
const INTERVAL: u64 = 10;

/// Memory that the chip also accesses, and its address for the chip. The chip
/// can change it at any time. Offsets are even.
#[derive(Clone, Copy)]
pub struct Area {
    words: &'static [AtomicU16],
    pub bus: u64,
}

impl Area {
    pub fn new(words: &'static [AtomicU16], bus: u64) -> Self {
        Self { words, bus }
    }

    pub fn size(&self) -> usize {
        self.words.len() * 2
    }

    pub fn part(&self, offset: usize, size: usize) -> Self {
        assert!(offset.is_multiple_of(2) && size.is_multiple_of(2));
        Self {
            words: &self.words[offset / 2..][..size / 2],
            bus: self.bus + offset as u64,
        }
    }

    pub fn get16(&self, offset: usize) -> u16 {
        debug_assert!(offset.is_multiple_of(2));
        u16::from_le(self.words[offset / 2].load(Ordering::Relaxed))
    }

    pub fn get32(&self, offset: usize) -> u32 {
        u32::from(self.get16(offset + 2)) << 16 | u32::from(self.get16(offset))
    }

    pub fn set16(&self, offset: usize, value: u16) {
        debug_assert!(offset.is_multiple_of(2));
        self.words[offset / 2].store(value.to_le(), Ordering::Relaxed);
    }

    pub fn set32(&self, offset: usize, value: u32) {
        self.set16(offset, value as u16);
        self.set16(offset + 2, (value >> 16) as u16);
    }

    pub fn set64(&self, offset: usize, value: u64) {
        self.set32(offset, value as u32);
        self.set32(offset + 4, (value >> 32) as u32);
    }

    /// Store bytes, and a zero behind them if their number is odd.
    pub fn store(&self, offset: usize, bytes: &[u8]) {
        for (index, pair) in bytes.chunks(2).enumerate() {
            let high = pair.get(1).copied().unwrap_or(0);
            self.set16(offset + 2 * index, u16::from_le_bytes([pair[0], high]));
        }
    }

    pub fn clear(&self) {
        for word in self.words {
            word.store(0, Ordering::Relaxed);
        }
    }

    fn copy_from(&self, source: &Self) {
        for (target, word) in self.words.iter().zip(source.words) {
            target.store(word.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }

    /// Write a descriptor of 16 bytes for `size` bytes at the address `bus`. The
    /// number comes back when the chip is done with it.
    pub fn describe(&self, offset: usize, bus: u64, size: usize, number: u16) {
        self.set32(offset, (size as u32) << 8 | 1);
        self.set64(offset + 4, bus);
        self.set32(offset + 12, number.into());
    }
}

/// Hands out parts of the memory, each aligned to a page.
pub struct Arena(Area);

impl Arena {
    pub fn new(area: Area) -> Self {
        Self(area)
    }

    fn take(&mut self, size: usize) -> Result<Area, Failure> {
        let size = size.next_multiple_of(PAGE);
        let Some(left) = self.0.size().checked_sub(size) else {
            return Err(Failure("the firmware needs more memory", Some(size as u64)));
        };
        let area = self.0.part(0, size);
        self.0 = self.0.part(size, left);
        Ok(area)
    }
}

/// Find a part in the table of contents that starts a file of this size.
/// `word` reads from the file. Return its offset and size.
fn find(
    size: usize,
    word: impl Fn(usize) -> usize,
    tag: &[u8; 4],
) -> Result<(usize, usize), Failure> {
    let failure = Failure("the firmware lacks a part", Some(name(tag).into()));
    let valid = |end: usize| end <= size;
    if !valid(0x30) || word(0x24) != name(b"ftab") as usize {
        return Err(failure);
    }
    let count = word(0x28);
    if count > 256 || !valid(0x30 + 16 * count) {
        return Err(failure);
    }
    for entry in (0..count).map(|index| 0x30 + 16 * index) {
        if word(entry) == name(tag) as usize {
            let (offset, size) = (word(entry + 4), word(entry + 8));
            let even = offset.is_multiple_of(2) && size.is_multiple_of(2);
            if size > 0 && even && valid(offset.saturating_add(size)) {
                return Ok((offset, size));
            }
        }
    }
    Err(failure)
}

/// The number that stands for four characters.
fn name(tag: &[u8; 4]) -> u32 {
    u32::from_le_bytes(*tag)
}

/// The table of contents of the working memory, which the firmware comes with.
const SEED: &[u8; 4] = b"2ftb";
/// Parts of it that move to memory of their own, and the functions that get
/// them.
const SWAP: [(&[u8; 4], usize); 3] = [(b"mswc", 0), (b"mswb", 2), (b"msww", 1)];

/// Where the seed is in the firmware, its size, and how much working memory it
/// describes.
pub fn find_seed(
    size: usize,
    word: impl Fn(usize) -> usize,
) -> Result<(usize, usize, usize), Failure> {
    let (start, size) = find(size, &word, SEED)?;
    let word = |offset| word(start + offset);
    // It must be a table without the contents. The parts are only reserved.
    let count = if size < 0x30 { 0 } else { word(0x28) };
    if count > 256 || size != 0x30 + 16 * count {
        return Err(Failure("the firmware has a wrong seed", Some(size as u64)));
    }
    let mut need = size;
    for entry in (0..count).map(|index| 0x30 + 16 * index) {
        need = need.max(word(entry + 4).saturating_add(word(entry + 8)));
    }
    if need > LARGEST {
        let step = "the firmware needs more memory";
        return Err(Failure(step, Some(need as u64)));
    }
    for (tag, _) in SWAP {
        find(need, word, tag)?;
    }
    Ok((start, size, need))
}

/// The registers of one function of the chip, which must have an address.
pub struct Function<'a, H> {
    pub host: &'a H,
    number: usize,
}

impl<'a, H: Host> Function<'a, H> {
    pub fn new(host: &'a H, number: usize) -> Self {
        Self { host, number }
    }

    pub fn read(&self, offset: usize) -> Result<u32, Failure> {
        let registers = Registers(self.host);
        registers.check_link()?;
        Ok(registers.read(Block::Chip, (self.number << 16) + offset))
    }

    /// Write after everything that is already in the memory.
    pub fn write(&self, offset: usize, value: u32) -> Result<(), Failure> {
        let registers = Registers(self.host);
        registers.check_link()?;
        self.host.sync();
        registers.write(Block::Chip, (self.number << 16) + offset, value);
        Ok(())
    }

    /// Write both halves of an address.
    pub fn write_address(&self, offset: usize, bus: u64) -> Result<(), Failure> {
        self.write(offset, bus as u32)?;
        self.write(offset + 4, (bus >> 32) as u32)
    }

    /// Wait until `done` has a result, but at most for this time.
    pub async fn until<T>(
        &self,
        milliseconds: u64,
        mut done: impl FnMut() -> Result<Option<T>, Failure>,
    ) -> Result<Option<T>, Failure> {
        for _ in 0..=milliseconds / INTERVAL {
            let result = done()?;
            // What belongs to this result must be read later.
            self.host.sync();
            if result.is_some() {
                return Ok(result);
            }
            self.host.sleep(INTERVAL).await;
        }
        Ok(None)
    }

    /// Wait until a register has this value.
    pub async fn reach(
        &self,
        step: &'static str,
        offset: usize,
        value: u32,
        milliseconds: u64,
    ) -> Result<(), Failure> {
        let mut last = 0;
        let reached = self.until(milliseconds, || {
            last = self.read(offset)?;
            Ok((last == value).then_some(()))
        });
        let reached = reached.await?;
        reached.ok_or(Failure(step, Some(last.into())))
    }

    /// Tell the function where its memory is, which must be complete by now.
    fn hand_over(&self, memory: &Area, size: usize) -> Result<(), Failure> {
        let registers = Registers(self.host);
        registers.check_link()?;
        self.host.sync();
        for (offset, value) in [
            (0xf88, memory.bus as u32),
            (0xf8c, (memory.bus >> 32) as u32),
            (0xf90, size as u32),
        ] {
            let offset = self.number * FUNCTION + offset;
            registers.write(Block::Endpoint, offset, value);
        }
        Ok(())
    }
}

/// The registers that start the exchange with a firmware.
struct Handshake {
    status: usize,
    address: usize,
    command: usize,
}

const CONTROL: Handshake = Handshake {
    status: 0x8050,
    address: 0x8054,
    command: 0x907c,
};
const WIFI: Handshake = Handshake {
    status: 0xc,
    address: 0x10,
    command: 0x1028,
};

/// A firmware that runs.
pub const ACTIVE: u32 = 2;
/// Where the firmware for Wi-Fi reports its state.
pub const WIFI_STAGE: usize = 8;

/// The arrays of positions, in their order in the context. The chip fills
/// completion rings and empties transfer rings, and we do the opposite.
#[derive(Clone, Copy)]
pub enum Positions {
    /// What the chip has written to the completion rings.
    Completed,
    /// What it has read from the transfer rings.
    Taken,
    /// What we have read from the completion rings.
    Seen,
    /// What we have written to the transfer rings.
    Sent,
}

/// The memory that we share with one firmware.
pub struct Context {
    header: Area,
    payloads: Area,
    positions: [usize; 4],
    /// The descriptors of messages.
    ring: usize,
    /// How many messages the chip has got.
    sent: u16,
}

/// The ring for messages has this many entries, one of which stays empty.
const MESSAGES: u16 = 16;
const MESSAGE_SIZE: usize = 512;

impl Context {
    /// `scratch` is memory for the firmware.
    fn new(
        arena: &mut Arena,
        transfers: u16,
        completions: u16,
        scratch: Option<Area>,
    ) -> Result<Self, Failure> {
        let (header, payloads) = (arena.take(2 * PAGE)?, arena.take(PAGE)?);
        let mut end = 0x78;
        let positions = [completions, transfers, completions, transfers].map(|count| {
            let start = end;
            end += 2 * usize::from(count);
            start
        });
        let ring = end.next_multiple_of(16);
        // The completions of messages follow, which nobody reads.
        let completed = ring + 16 * usize::from(MESSAGES);
        let free = completed + 16 * usize::from(MESSAGES);

        let bus = |offset: usize| header.bus + offset as u64;
        header.set16(0, 0x300);
        header.set16(2, 0x68);
        header.set64(8, bus(0x68));
        for (index, offset) in positions.into_iter().enumerate() {
            header.set64(0x10 + 8 * index, bus(offset));
        }
        header.set16(0x30, completions);
        header.set16(0x32, transfers);
        header.set64(0x34, bus(completed));
        header.set64(0x3c, bus(ring));
        header.set16(0x44, MESSAGES);
        header.set16(0x46, MESSAGES);
        header.set64(0x58, scratch.map_or(bus(free), |area| area.bus));
        header.set64(0x60, scratch.map_or(0, |area| area.size() as u64));
        Ok(Self {
            header,
            payloads,
            positions,
            ring,
            sent: 0,
        })
    }

    pub fn position(&self, array: Positions, ring: usize) -> u16 {
        self.header.get16(self.positions[array as usize] + 2 * ring)
    }

    pub fn set_position(&self, array: Positions, ring: usize, value: u16) {
        let offset = self.positions[array as usize] + 2 * ring;
        self.header.set16(offset, value);
    }

    /// Tell a firmware about this context.
    async fn connect<H: Host>(
        &self,
        function: &Function<'_, H>,
        registers: &Handshake,
    ) -> Result<(), Failure> {
        let step = "the firmware does not prepare its messages";
        function.write(registers.command, 1)?;
        function.reach(step, registers.status, 1, 2000).await?;
        function.write_address(registers.address, self.header.bus)?;
        let step = "the firmware does not exchange messages";
        function.write(registers.command, 2)?;
        function.reach(step, registers.status, 2, 2000).await
    }

    /// Put a message into the first ring. Return how many there are now.
    pub fn push(&mut self, message: &[u8]) -> Result<u16, Failure> {
        assert!(message.len() <= MESSAGE_SIZE);
        if self.sent == MESSAGES - 1 {
            return Err("there are too many messages".into());
        }
        let (number, index) = (self.sent + 1, usize::from(self.sent));
        // The first place for a payload stays free.
        let payload = self.payloads.part(MESSAGE_SIZE * (index + 1), MESSAGE_SIZE);
        payload.store(0, message);
        let (bus, size) = (payload.bus, message.len());
        self.header
            .describe(self.ring + 16 * index, bus, size, number);
        self.sent = number;
        Ok(number)
    }

    /// Wait until the chip has read all messages.
    pub async fn flush<H: Host>(&self, function: &Function<'_, H>) -> Result<(), Failure> {
        let taken = || self.position(Positions::Taken, 0);
        let done = || Ok((taken() == self.sent).then_some(()));
        let step = "the firmware ignores a message";
        let done = function.until(2000, done).await?;
        done.ok_or_else(|| Failure(step, Some(taken().into())))
    }
}

/// Change the bytes of a message from an offset on.
pub fn put(message: &mut [u8], offset: usize, bytes: &[u8]) {
    message[offset..][..bytes.len()].copy_from_slice(bytes);
}

/// The message that opens a transfer ring at the address `bus`.
pub fn open_ring(ring: u16, bus: u64) -> [u8; 0x34] {
    let mut message = [0; 0x34];
    message[0] = 1;
    put(&mut message, 4, &ring.to_le_bytes());
    put(&mut message, 8, &bus.to_le_bytes());
    put(&mut message, 0x10, &u64::MAX.to_le_bytes());
    put(&mut message, 0x1c, &ring.to_le_bytes());
    put(&mut message, 0x1e, &0x40u16.to_le_bytes());
    message
}

/// The control firmware and its rings, which have 16 entries each.
struct Control<'a, H> {
    function: Function<'a, H>,
    context: Context,
}

/// Writing to these tells the control firmware about a ring.
const DOORBELLS: usize = 0x9000;
/// Starts the firmware that the boot ROM has loaded.
const START: usize = 0x9070;

impl<H: Host> Control<'_, H> {
    async fn send(&mut self, message: &[u8]) -> Result<(), Failure> {
        let number = self.context.push(message)?;
        self.function.write(DOORBELLS, number.into())?;
        self.context.flush(&self.function).await
    }

    /// Open a ring whose entries have `size` bytes of data after the descriptor.
    async fn open(&mut self, arena: &mut Arena, ring: u16, size: usize) -> Result<Area, Failure> {
        let area = arena.take(usize::from(MESSAGES) * (16 + size))?;
        let mut message = open_ring(ring, area.bus);
        // In units of 4 << 4 bytes.
        put(&mut message, 2, &[(size / 64) as u8, 4 << 4]);
        put(&mut message, 0x18, &MESSAGES.to_le_bytes());
        put(&mut message, 0x1a, &[0xff, 0xff]);
        self.send(&message).await?;
        Ok(area)
    }

    /// Open the channel for commands and say hello. The firmware for Wi-Fi only
    /// starts afterwards.
    async fn greet(&mut self, arena: &mut Arena) -> Result<(), Failure> {
        const SIZE: usize = 1024;
        const REQUESTS: u16 = 3;
        const REPLIES: u16 = 4;
        const TRACES: u16 = 5;
        self.send(&[9, 0, 0xff, 0xff]).await?;
        let replies = self.open(arena, REPLIES, SIZE).await?;
        let requests = self.open(arena, REQUESTS, SIZE).await?;
        let traces = self.open(arena, TRACES, 256).await?;
        for (ring, area, size) in [(REPLIES, replies, SIZE), (TRACES, traces, 256)] {
            for index in 0..MESSAGES - 1 {
                let entry = usize::from(index) * (16 + size);
                area.describe(entry, 0, size, index + 1);
            }
            let doorbell = DOORBELLS + 4 * usize::from(ring);
            self.function.write(doorbell, (MESSAGES - 1).into())?;
        }
        requests.describe(0, 0, 64, 1);
        // The rest of this request is zero.
        requests.set16(16, 64);
        let doorbell = DOORBELLS + 4 * usize::from(REQUESTS);
        self.function.write(doorbell, 1)?;

        let taken = || self.context.position(Positions::Taken, REPLIES.into());
        let answered = || Ok((taken() != 0).then_some(()));
        let answered = self.function.until(2000, answered).await?;
        answered.ok_or("the firmware does not answer")?;
        let (size, result) = (replies.get32(0) >> 8, replies.get16(18));
        if size < 8 || result != 0 {
            return Err(Failure("the firmware refuses us", Some(result.into())));
        }
        Ok(())
    }
}

/// The firmware for Wi-Fi.
pub struct Wifi<'a, H> {
    pub function: Function<'a, H>,
    pub context: Context,
    /// Memory for its rings and data, except for SCRATCH.
    pub window: Area,
}

const WINDOW: usize = 32 << 20;
/// The part of the window that belongs to the firmware, as offset and size.
pub const SCRATCH: (usize, usize) = (8 << 20, 5 << 20);

/// Start the control firmware and the one for Wi-Fi. `memory` is the result of
/// loader::split().
pub async fn start<H: Host>(host: &H, memory: [Area; 3]) -> Result<Wifi<'_, H>, Failure> {
    let [descriptor, file, rest] = memory;
    let (function, mut arena) = (Function::new(host, 0), Arena::new(rest));
    let (offset, size, need) = find_seed(file.size(), |offset| file.get32(offset) as usize)?;
    let working = arena.take(need)?;
    working.copy_from(&file.part(offset, size));
    function.hand_over(&working, need)?;
    let context = Context::new(&mut arena, 13, 1, None)?;
    // The chip fetches the firmware again, this time from its seed on.
    function.write_address(DESCRIPTOR_ADDRESS, descriptor.bus)?;
    function.write(DESCRIPTOR_ADDRESS + 8, DESCRIPTOR_SIZE)?;
    function.write(0x8074, name(SEED))?;
    function.write(START, 1)?;
    let step = "the control firmware does not start";
    function.reach(step, STAGE, ACTIVE, 3000).await?;
    context.connect(&function, &CONTROL).await?;
    host.log(format_args!("the control firmware runs"));

    // By now it has filled these parts of its memory.
    for (tag, number) in SWAP {
        let (offset, size) = find(need, |offset| working.get32(offset) as usize, tag)?;
        let own = arena.take(size)?;
        own.copy_from(&working.part(offset, size));
        Function::new(host, number).hand_over(&own, size)?;
    }
    let mut control = Control { function, context };
    control.greet(&mut arena).await?;

    let function = Function::new(host, 1);
    let step = "the Wi-Fi firmware does not start";
    function.reach(step, WIFI_STAGE, ACTIVE, 2000).await?;
    let window = arena.take(WINDOW)?;
    let scratch = window.part(SCRATCH.0, SCRATCH.1);
    let context = Context::new(&mut arena, 192, 234, Some(scratch))?;
    function.write_address(0x18, window.bus)?;
    function.write(0x20, WINDOW as u32)?;
    context.connect(&function, &WIFI).await?;
    host.log(format_args!("the Wi-Fi firmware runs"));
    Ok(Wifi {
        function,
        context,
        window,
    })
}

/// Log what helps to find out why something has failed. The functions must
/// have their addresses.
pub fn report<H: Host>(host: &H) {
    let registers = Registers(host);
    let state = |number, offset| Function::new(host, number).read(offset);
    // Without a link there is nothing to see.
    let (Ok(control), Ok(wifi)) = (state(0, STAGE), state(1, WIFI_STAGE)) else {
        return;
    };
    host.log(format_args!(
        "control stage {control:#x}, Wi-Fi stage {wifi:#x}"
    ));
    dart::report(&registers);
}
