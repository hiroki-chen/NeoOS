//! What the firmware of the N1 does with the memory and the registers, for the
//! tests in n1.rs. It refuses everything that differs from the protocol that
//! was traced on the real machine.
use super::{dart, Block, Fake, Fault, PHYSICAL};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU16, Ordering},
};

/// Positions and rings that the chip shares with the driver.
#[derive(Clone, Copy)]
struct Context {
    arrays: [u64; 4],
    ring: u64,
}

struct Ring {
    address: u64,
    entries: u16,
    /// The next entry that the chip uses.
    next: u16,
}

#[derive(Default)]
pub struct Chip {
    pub memory: Option<&'static [AtomicU16]>,
    /// The firmware is complete.
    pub loaded: bool,
    /// The chip agreed to lose the link.
    pub asleep: bool,
    /// The link came back after that.
    pub running: bool,
    contexts: BTreeMap<usize, Context>,
    /// By function and number.
    rings: BTreeMap<(usize, u16), Ring>,
    /// The completion rings of the Wi-Fi function.
    completions: BTreeMap<u16, u64>,
    configured: bool,
    /// The commands for the radio.
    pub commands: Vec<(u32, Vec<u8>)>,
}

/// Parts of the working memory in the order of the hand-over: name, offset,
/// size, and the function that gets it.
const PARTS: [(&[u8; 4], usize, usize, usize); 4] = [
    (b"msww", 0x280, 0x8000, 1),
    (b"cras", 0x8280, 0x100, usize::MAX),
    (b"mswb", 0x8380, 0x4002, 2),
    (b"mswc", 0xc400, 0x3000, 0),
];
pub const WORKING: usize = 0xf400;

/// A table of contents that the firmware has in front of its parts.
pub fn table(parts: &[(&[u8; 4], usize, usize)]) -> Vec<u8> {
    let mut table = vec![0; 0x30];
    table[0x20..0x28].copy_from_slice(b"rkosftab");
    table[0x28] = parts.len() as u8;
    for (tag, offset, size) in parts {
        table.extend(*tag);
        table.extend((*offset as u32).to_le_bytes());
        table.extend((*size as u32).to_le_bytes());
        table.extend([0; 4]);
    }
    table
}

pub fn seed() -> Vec<u8> {
    table(&PARTS.map(|(tag, offset, size, _)| (tag, offset, size)))
}

/// What the control firmware puts into a part.
fn content(tag: &[u8; 4], size: usize) -> Vec<u8> {
    (0..size).map(|i| (i / 256 + i) as u8 ^ tag[3]).collect()
}

fn le16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn le64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

impl Fake {
    /// Translate an address for one function like the DART. Return an offset
    /// in the memory of the test.
    pub fn translate(&self, function: usize, bus: u64) -> Option<usize> {
        let memory = self.0.chip.borrow().memory.unwrap();
        let word = |offset: usize| {
            let parts = (0..4).map(|i| u64::from(memory[offset / 2 + i].load(Ordering::Relaxed)));
            parts
                .enumerate()
                .fold(0, |all, (i, part)| all | part << (16 * i))
        };
        let next = |entry: u64| {
            let physical = (entry >> 10 & 0xfff_ffff) << 14;
            let offset = physical.checked_sub(PHYSICAL).unwrap() as usize;
            assert!(offset < memory.len() * 2 && offset % dart::PAGE == 0);
            (entry & 1 != 0).then_some(offset)
        };
        let stream = function + 1;
        assert_ne!(self.get(Block::Dart, 0xc00) & 1 << stream, 0);
        assert_eq!(self.get(Block::Dart, 0x1000 + 4 * stream), 1);
        let root = self.get(Block::Dart, 0x1400 + 4 * stream);
        assert_eq!(root & 3, 1);
        let root = (u64::from(root >> 2) << 14) - PHYSICAL;
        let table = next(word(root as usize + (bus >> 25) as usize * 8))?;
        let entry = word(table + (bus >> 14) as usize % 2048 * 8);
        let page = next(entry)?;
        assert_eq!(entry >> 38, 0xfff << 2, "only a part of the page");
        Some(page + bus as usize % dart::PAGE)
    }

    /// The words of a range, which can consist of several pages.
    fn words(&self, function: usize, bus: u64, size: usize) -> Vec<&'static [AtomicU16]> {
        assert_eq!(bus % 2, 0);
        let memory = self.0.chip.borrow().memory.unwrap();
        let (mut bus, mut left) = (bus, size.next_multiple_of(2));
        let mut parts = Vec::new();
        while left > 0 {
            let size = left.min(dart::PAGE - bus as usize % dart::PAGE);
            let offset = self.translate(function, bus);
            let offset = offset.unwrap_or_else(|| panic!("{bus:#x} is not mapped"));
            parts.push(&memory[offset / 2..][..size / 2]);
            (bus, left) = (bus + size as u64, left - size);
        }
        parts
    }

    fn load(&self, function: usize, bus: u64, size: usize) -> Vec<u8> {
        let parts = self.words(function, bus, size);
        let words = parts.into_iter().flatten();
        let mut bytes: Vec<u8> = words
            .flat_map(|word| word.load(Ordering::Relaxed).to_ne_bytes())
            .collect();
        bytes.truncate(size);
        bytes
    }

    fn store(&self, function: usize, bus: u64, bytes: &[u8]) {
        let parts = self.words(function, bus, bytes.len());
        for (word, pair) in parts.into_iter().flatten().zip(bytes.chunks(2)) {
            let pair = [pair[0], pair.get(1).copied().unwrap_or(0)];
            word.store(u16::from_ne_bytes(pair), Ordering::Relaxed);
        }
    }

    pub fn position(&self, function: usize, array: usize, ring: u16) -> u16 {
        let array = self.0.chip.borrow().contexts[&function].arrays[array];
        le16(&self.load(function, array + 2 * u64::from(ring), 2), 0)
    }

    fn set_position(&self, function: usize, array: usize, ring: u16, value: u16) {
        let array = self.0.chip.borrow().contexts[&function].arrays[array];
        self.store(function, array + 2 * u64::from(ring), &value.to_le_bytes());
    }

    /// Two registers with an address.
    fn address(&self, block: Block, offset: usize) -> u64 {
        u64::from(self.get(block, offset + 4)) << 32 | u64::from(self.get(block, offset))
    }

    /// The memory that the driver gave to a function, through its
    /// configuration space.
    fn own_memory(&self, function: usize) -> (u64, usize) {
        let base = function * 0x1000;
        let size = self.get(Block::Endpoint, base + 0xf90) as usize;
        (self.address(Block::Endpoint, base + 0xf88), size)
    }

    /// The driver has written to a register of a running chip.
    pub fn firmware(&self, offset: usize, value: u32) {
        match self.0.fault {
            Fault::Ignored(ignored) if ignored == offset => return,
            Fault::Halfway(ignored) if ignored == offset && value == 2 => return,
            _ => (),
        }
        let function = offset >> 16;
        match (function, offset & 0xffff) {
            (0, 0x9070) => self.start_control(value),
            (0, 0x907c) => self.exchange(0, value, 0x8050, 0x8054, [1, 13]),
            (0, 0x9000) => self.control_messages(value as u16),
            (0, 0x900c) => self.hello(value),
            (0, 0x9010) => self.check_offer(4, 1024, value),
            (0, 0x9014) => self.check_offer(5, 256, value),
            (1, 0x1028) => {
                let window = self.address(Block::Chip, 0x1_0018);
                assert_eq!(self.get(Block::Chip, 0x1_0020), 32 << 20);
                // Its ends are visible.
                self.load(1, window, 2);
                self.load(1, window + (32 << 20) - 2, 2);
                self.exchange(1, value, 0x1_000c, 0x1_0010, [234, 192]);
            }
            (1, 0x1004) => {
                assert_eq!(value, 1);
                self.wifi_messages();
                self.wifi_commands();
            }
            (0, 0x8044 | 0x8048 | 0x804c | 0x8074 | 0x8054 | 0x8058) => (),
            (1, 0x10 | 0x14 | 0x18 | 0x1c | 0x20) => (),
            _ => panic!("unexpected write of {value:#x} to {offset:#x}"),
        }
    }

    fn start_control(&self, value: u32) {
        assert_eq!((value, self.get(Block::Chip, 0x8000)), (1, 1));
        assert_eq!(self.get(Block::Chip, 0x8074), 0x6274_6632);
        assert_eq!(self.get(Block::Chip, 0x804c), 0x20);
        // It reads the whole file again.
        let descriptor = self.load(0, self.address(Block::Chip, 0x8044), 0x20);
        let file = self.load(0, le64(&descriptor, 0), le32(&descriptor, 8) as usize);
        assert_eq!(&file[0x20..0x28], b"rkosftab");
        let (memory, size) = self.own_memory(0);
        assert_eq!(size, WORKING);
        let seed = seed();
        assert_eq!(self.load(0, memory, seed.len()), seed);
        let rest = self.load(0, memory + 0x200, size - 0x200);
        assert!(rest.iter().all(|byte| *byte == 0));
        for (tag, offset, size, _) in PARTS {
            self.store(0, memory + offset as u64, &content(tag, size));
        }
        self.react(Block::Chip, 0x8000, 2);
        self.clear(Block::Chip, 0x8000, 1);
    }

    /// Both firmwares learn in two steps where the context is.
    fn exchange(
        &self,
        function: usize,
        value: u32,
        status: usize,
        address: usize,
        counts: [u16; 2],
    ) {
        assert_eq!(value, self.get(Block::Chip, status) + 1);
        self.registers_set(Block::Chip, status, value);
        if value == 1 {
            return;
        }
        assert_eq!(value, 2);
        let start = self.address(Block::Chip, address);
        let header = self.load(function, start, 0x78);
        assert_eq!((le16(&header, 0), le16(&header, 2)), (0x300, 0x68));
        assert_eq!(le64(&header, 8), start + 0x68);
        let arrays = [0x10, 0x18, 0x20, 0x28].map(|offset| le64(&header, offset));
        assert_eq!([le16(&header, 0x30), le16(&header, 0x32)], counts);
        assert_eq!((le16(&header, 0x44), le16(&header, 0x46)), (16, 16));
        let (completed, ring) = (le64(&header, 0x34), le64(&header, 0x3c));
        // Nothing overlaps, and everything is still empty.
        let [completions, transfers] = counts.map(|count| 2 * u64::from(count));
        let mut ranges = [
            (start, 0x78),
            (arrays[0], completions),
            (arrays[1], transfers),
            (arrays[2], completions),
            (arrays[3], transfers),
            (ring, 256),
            (completed, 256),
        ];
        ranges.sort();
        for pair in ranges.windows(2) {
            assert!(pair[0].0 + pair[0].1 <= pair[1].0, "{ranges:x?}");
        }
        for (range, size) in &ranges[1..] {
            let bytes = self.load(function, *range, *size as usize);
            assert!(bytes.iter().all(|byte| *byte == 0));
        }
        let scratch = (le64(&header, 0x58), le64(&header, 0x60));
        if function == 1 {
            let window = self.address(Block::Chip, 0x1_0018);
            assert_eq!(scratch, (window + (8 << 20), 5 << 20));
        } else {
            assert_eq!(scratch.1, 0);
            self.load(0, scratch.0, 2);
        }
        let context = Context { arrays, ring };
        self.0.chip.borrow_mut().contexts.insert(function, context);
    }

    /// Read a message from the first ring.
    fn message(&self, function: usize, index: u16) -> Vec<u8> {
        let ring = self.0.chip.borrow().contexts[&function].ring;
        let entry = self.load(function, ring + 16 * u64::from(index), 16);
        assert_eq!(entry[0], 1);
        assert_eq!(le32(&entry, 12), u32::from(index) + 1);
        self.load(function, le64(&entry, 4), (le32(&entry, 0) >> 8) as usize)
    }

    fn add_ring(&self, function: usize, message: &[u8]) -> u16 {
        let number = le16(message, 4);
        let ring = Ring {
            address: le64(message, 8),
            entries: le16(message, 0x18),
            next: 0,
        };
        let mut chip = self.0.chip.borrow_mut();
        assert!(chip.rings.insert((function, number), ring).is_none());
        number
    }

    fn control_messages(&self, sent: u16) {
        for index in self.position(0, 1, 0)..sent {
            let message = self.message(0, index);
            if index == 0 {
                assert_eq!(message, [9, 0, 0xff, 0xff]);
                self.0.chip.borrow_mut().configured = true;
                continue;
            }
            assert_eq!(message.len(), 0x34);
            let ring = self.add_ring(0, &message);
            let unit = if ring == 5 { 4 } else { 16 };
            let mut expected = vec![1, 0, unit, 0x40, ring as u8, 0, 0, 0];
            expected.extend(&message[8..16]);
            expected.extend([0xff; 8]);
            expected.extend([16, 0, 0xff, 0xff, ring as u8, 0, 0x40, 0]);
            expected.resize(0x34, 0);
            assert_eq!(message, expected);
        }
        self.set_position(0, 1, 0, sent);
    }

    /// The driver offers all entries of a ring but one.
    fn check_offer(&self, number: u16, size: u32, value: u32) {
        assert_eq!(value, 15);
        let address = self.0.chip.borrow().rings[&(0, number)].address;
        for index in 0..15 {
            let entry = address + u64::from(index * (16 + size));
            let entry = self.load(0, entry, 16 + size as usize);
            assert_eq!(le32(&entry, 0), 1 | size << 8);
            assert_eq!(le32(&entry, 12), index + 1);
            assert!(entry[4..12]
                .iter()
                .chain(&entry[16..])
                .all(|byte| *byte == 0));
        }
    }

    fn hello(&self, value: u32) {
        assert_eq!(value, 1);
        let chip = self.0.chip.borrow();
        assert!(chip.configured && chip.rings.contains_key(&(0, 5)));
        let (request, reply) = (chip.rings[&(0, 3)].address, chip.rings[&(0, 4)].address);
        drop(chip);
        let entry = self.load(0, request, 16 + 64);
        let mut expected = vec![0; 16 + 64];
        (expected[0], expected[1], expected[12], expected[16]) = (1, 64, 1, 64);
        assert_eq!(entry, expected);
        // By now every function has its own copy of its part.
        for (tag, _, size, function) in PARTS {
            if function < 3 {
                let (memory, found) = self.own_memory(function);
                assert_eq!(found, size);
                assert!(self.load(function, memory, size) == content(tag, size));
            }
        }
        let (size, result) = match self.0.fault {
            Fault::Hello(size, result) => (size, result),
            _ => (64, 0),
        };
        let mut answer = vec![0; 16];
        answer[1] = size;
        answer.extend([64, 0]);
        answer.extend(result.to_le_bytes());
        self.store(0, reply, &answer);
        self.set_position(0, 1, 4, 1);
        self.react(Block::Chip, 0x1_0008, 2);
    }

    fn wifi_messages(&self) {
        let sent = self.position(1, 3, 0);
        for index in self.position(1, 1, 0)..sent {
            let message = self.message(1, index);
            let number = le16(&message, 4);
            assert_eq!(le16(&message, 6), number);
            if message[0] == 2 {
                let mut expected = vec![2, 0, 0, 0, number as u8, 0, number as u8, 0];
                expected.extend(&message[8..16]);
                expected.extend([0, 4, 0xff, 0xff]);
                expected.resize(0x2c, 0);
                assert_eq!(message, expected);
                let mut chip = self.0.chip.borrow_mut();
                let address = le64(&message, 8);
                assert!(chip.completions.insert(number, address).is_none());
                continue;
            }
            // Its completions need a place first.
            assert!(self.0.chip.borrow().completions.contains_key(&number));
            self.add_ring(1, &message);
            let entries = [0, 64, 192, 96, 192][usize::from(number)];
            let number = number as u8;
            let mut expected = vec![1, 0, 0, 0, number, 0, number, 0];
            expected.extend(&message[8..16]);
            expected.extend([0xff; 8]);
            expected.extend([entries, 0, number, 0, number, 0, 0x40, 0]);
            expected.extend([0, 0, 0, 0, 2]);
            expected.resize(0x34, 0);
            assert_eq!(message, expected);
        }
        if sent > 1 {
            assert_eq!(self.position(1, 3, 8), sent);
        }
        if sent > self.position(1, 1, 0) {
            self.complete(0);
        }
        self.set_position(1, 1, 0, sent);
    }

    /// Count something in a completion ring.
    fn complete(&self, ring: u16) {
        let count = self.position(1, 0, ring);
        self.set_position(1, 0, ring, (count + 1) % 1024);
    }

    fn wifi_commands(&self) {
        let sent = self.position(1, 3, 1);
        loop {
            let chip = self.0.chip.borrow();
            let Some(ring) = chip.rings.get(&(1, 1)) else {
                return;
            };
            let (address, index) = (ring.address, ring.next);
            drop(chip);
            if index == sent {
                return;
            }
            let entry = self.load(1, address + 16 * u64::from(index), 16);
            assert_eq!(entry[0], 1);
            assert_eq!(le32(&entry, 12), u32::from(index) + 1);
            let size = (le32(&entry, 0) >> 8) as usize;
            let packet = self.load(1, le64(&entry, 4), size);
            assert!(packet[..16].iter().all(|byte| *byte == 0));
            assert_eq!(usize::from(le16(&packet, 0x10)), size);
            let (sequence, command) = (le16(&packet, 0x12), le32(&packet, 0x14));
            self.advance(1);
            let mut chip = self.0.chip.borrow_mut();
            chip.commands.push((command, packet[24..].to_vec()));
            drop(chip);

            // Some things happen before the reply.
            let (late, old) = (sequence.wrapping_sub(1), command.wrapping_sub(1));
            self.deliver(2, 1 << 31, sequence, 5, &[1, 2, 3]);
            self.deliver(4, command, sequence, 6, &[0; 100]);
            self.deliver(2, command | 1 << 30, late, 7, &[]);
            self.deliver(3, old, sequence, 8, &[]);
            match self.0.fault {
                Fault::NoReply(number) if number == command => (),
                Fault::Result(number, result) if number == command => {
                    self.deliver(3, command, sequence, result, &[]);
                }
                _ => self.deliver(2, command | 1 << 30, sequence, 0, &[]),
            }
        }
    }

    /// Go to the next entry of a ring of the Wi-Fi function.
    fn advance(&self, number: u16) {
        let mut chip = self.0.chip.borrow_mut();
        let ring = chip.rings.get_mut(&(1, number)).unwrap();
        ring.next = (ring.next + 1) % ring.entries;
        let next = ring.next;
        drop(chip);
        self.set_position(1, 1, number, next);
        self.complete(number);
    }

    /// Send a reply or an event to the driver.
    pub fn deliver(&self, number: u16, command: u32, sequence: u16, result: u16, data: &[u8]) {
        let chip = self.0.chip.borrow();
        let ring = &chip.rings[&(1, number)];
        let (entry, index) = (ring.address + 16 * u64::from(ring.next), ring.next);
        drop(chip);
        assert_ne!(index, self.position(1, 3, number), "no free entry");
        let descriptor = self.load(1, entry, 16);
        assert_eq!(le32(&descriptor, 0), 1 | 2048 << 8);
        // This also means that the mark of the last use is gone.
        assert_eq!(le32(&descriptor, 12), u32::from(index) + 1);
        let buffer = le64(&descriptor, 4);
        assert!(self.load(1, buffer, 2048).iter().all(|byte| *byte == 0));
        let mut packet = vec![0; 14];
        packet.extend(result.to_le_bytes());
        packet.extend((24 + data.len() as u16).to_le_bytes());
        packet.extend(sequence.to_le_bytes());
        packet.extend(command.to_le_bytes());
        packet.extend(data);
        self.store(1, buffer, &packet);
        self.store(1, entry + 14, &[0, 4]);
        self.advance(number);
    }
}
