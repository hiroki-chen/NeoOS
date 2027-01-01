//! Host tests for the MacBook keyboard driver. Run with
//! rustc --edition=2021 --test tools/mtp.rs -o mtp-test && ./mtp-test

#[allow(dead_code)]
#[path = "../kernel/src/drivers/apple/mtp.rs"]
mod mtp;
#[allow(dead_code)]
#[path = "../kernel/src/drivers/apple/rtkit.rs"]
mod rtkit;

use mtp::*;
use rtkit::Mailbox;
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

/// The firmware's side of the registers.
#[derive(Default)]
struct Device {
    running: bool,
    mailbox: VecDeque<(u64, u8)>,
    fifo: VecDeque<u32>,
    /// What the driver sent and the test has not looked at yet.
    messages: Vec<u64>,
    packet: Vec<u32>,
    mailbox_full: bool,
    fifo_full: bool,
    typed: Vec<u8>,
    log: Vec<String>,
}

#[derive(Clone, Default)]
struct Fake(Rc<RefCell<Device>>);

impl Mailbox for Fake {
    fn running(&self) -> bool {
        self.0.borrow().running
    }
    fn start(&self) {
        self.0.borrow_mut().running = true;
    }
    fn writable(&self) -> bool {
        !self.0.borrow().mailbox_full
    }
    fn send(&self, message: u64, endpoint: u8) {
        assert!(self.writable() && endpoint == 0);
        self.0.borrow_mut().messages.push(message);
    }
    fn receive(&self) -> Option<(u64, u8)> {
        self.0.borrow_mut().mailbox.pop_front()
    }
}

impl Host for Fake {
    type Mailbox = Self;
    fn mailbox(&self) -> &Self {
        self
    }
    fn available(&self) -> usize {
        self.0.borrow().fifo.len()
    }
    fn pop(&self) -> u32 {
        self.0.borrow_mut().fifo.pop_front().unwrap()
    }
    fn space(&self) -> usize {
        if self.0.borrow().fifo_full {
            0
        } else {
            512
        }
    }
    fn push(&self, word: u32) {
        self.0.borrow_mut().packet.push(word);
    }
    fn input(&self, bytes: &[u8]) {
        self.0.borrow_mut().typed.extend(bytes);
    }
    fn log(&self, text: &str) {
        self.0.borrow_mut().log.push(text.into());
    }
}

fn frame(
    channel: u8,
    sequence: u8,
    interface: u8,
    flags: u8,
    status: u32,
    data: &[u8],
) -> Vec<u32> {
    let padded = data.len().next_multiple_of(4);
    let mut words = vec![
        ((8 + padded) as u32) << 16 | (channel as u32) << 8 | 8,
        (interface as u32) << 8 | sequence as u32,
        (data.len() as u32) << 16 | flags as u32,
        status,
    ];
    let mut data = data.to_vec();
    data.resize(padded, 0);
    words.extend(
        data.chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap())),
    );
    words.push(!words.iter().fold(0u32, |sum, w| sum.wrapping_add(*w)));
    words
}

fn announcement(id: u8, name: &str, more: u16) -> Vec<u32> {
    let mut data = vec![0xf0, 1, 0, id];
    data.extend(name.bytes());
    data.resize(20, 0);
    data.extend(more.to_le_bytes());
    data.extend([0; 40]);
    frame(0x12, 0, 0, 0, 0, &data)
}

struct Test {
    device: Fake,
    keyboard: Keyboard<Fake>,
    now: u64,
}

impl Test {
    fn new(running: bool) -> Self {
        let device = Fake::default();
        device.0.borrow_mut().running = running;
        let keyboard = Keyboard::new(device.clone(), 5);
        Self {
            device,
            keyboard,
            now: 5,
        }
    }

    /// A keyboard that already reports, as another loader may leave it.
    fn live() -> Self {
        let mut test = Self::new(true);
        test.key(0, 0, 0);
        assert_eq!(test.log(), ["ready"]);
        test
    }

    fn run(&mut self, time: u64) {
        for _ in 0..time.div_ceil(10) {
            self.now += 10;
            self.keyboard.poll(self.now);
        }
    }

    fn feed(&mut self, words: &[u32]) {
        self.device.0.borrow_mut().fifo.extend(words);
        self.run(10);
    }

    fn report(&mut self, modifiers: u8, keys: [u8; 6], function: u8) {
        let mut data = vec![1, modifiers, 0];
        data.extend(keys);
        data.push(function);
        self.feed(&frame(0x12, 0, 2, 0, 0, &data));
    }

    fn key(&mut self, modifiers: u8, key: u8, function: u8) {
        self.report(modifiers, [key, 0, 0, 0, 0, 0], function);
    }

    /// Press and release a key. Returns what it typed.
    fn tap(&mut self, modifiers: u8, key: u8, function: u8) -> Vec<u8> {
        self.key(modifiers, key, function);
        self.key(0, 0, 0);
        self.typed()
    }

    fn typed(&self) -> Vec<u8> {
        std::mem::take(&mut self.device.0.borrow_mut().typed)
    }

    fn log(&self) -> Vec<String> {
        std::mem::take(&mut self.device.0.borrow_mut().log)
    }

    fn messages(&self) -> Vec<u64> {
        std::mem::take(&mut self.device.0.borrow_mut().messages)
    }

    /// Send a management message. Returns the answer.
    fn mail(&mut self, kind: u64, body: u64) -> Vec<u64> {
        self.device
            .0
            .borrow_mut()
            .mailbox
            .push_back((kind << 52 | body, 0));
        self.run(10);
        self.messages()
    }

    /// The payload and sequence number of the command that the driver sent.
    fn command(&self) -> Option<(Vec<u8>, u8)> {
        let packet = std::mem::take(&mut self.device.0.borrow_mut().packet);
        if packet.is_empty() {
            return None;
        }
        assert_eq!(packet.len(), 6);
        assert_eq!(
            packet.iter().fold(0u32, |s, w| s.wrapping_add(*w)),
            u32::MAX
        );
        assert_eq!(packet[0], 0x000c_1108);
        assert_eq!(
            (packet[1] & !0xff, packet[2] as u16, packet[3]),
            (0, 0x80, 0)
        );
        let size = packet[2] as usize >> 16;
        Some((packet[4].to_le_bytes()[..size].to_vec(), packet[1] as u8))
    }

    fn acknowledge(&mut self, command: u8, sequence: u8, status: u32) {
        self.feed(&frame(0x11, sequence, 0, 0x80, status, &[command]));
    }
}

/// The sequence on the machine: a stopped coprocessor, the handshake, the
/// announcements and the command that enables the keyboard.
#[test]
fn cold_start() {
    let mut test = Test::new(false);
    test.run(10);
    assert!(test.device.0.borrow().running);
    assert_eq!(test.messages(), [0x0060_0000_0000_0220]);
    assert_eq!(test.mail(1, 12 << 16 | 11), [0x0020_0000_000c_000c]);
    assert_eq!(test.mail(8, 0x8000_0117), [0x0080_0000_0000_0001]);
    assert_eq!(test.mail(8, 1 << 51 | 1 << 32 | 3), [0x0088_0001_0000_0000]);
    // The acknowledgement of the power state carries flags.
    assert_eq!(test.mail(7, 0x220), [0x00b0_0000_0000_0020]);
    assert!(test.log().is_empty());
    assert!(test.mail(0xb, 0x20).is_empty());
    assert_eq!(test.log(), ["coprocessor online"]);

    test.feed(&announcement(1, "multi-touch", 0));
    test.feed(&announcement(3, "stm", 0));
    test.feed(&announcement(4, "keyboard", 1));
    assert_eq!(test.command(), None);
    test.feed(&announcement(4, "keyboard", 0));
    let (data, sequence) = test.command().unwrap();
    assert_eq!(data, [0xb4, 4]);
    // A stale answer does not count.
    test.acknowledge(0xb4, sequence.wrapping_add(1), 1);
    test.acknowledge(0xb4, sequence, 0);
    test.feed(&frame(0x12, 1, 0, 0, 0, &[0xf1, 4, 0, 0]));
    assert_eq!(test.log(), ["ready"]);
    test.run(5000);
    assert_eq!((test.command(), test.log().len()), (None, 0));
    // Reports only count from the announced interface.
    test.key(0, 4, 0);
    assert!(test.typed().is_empty());
    test.feed(&frame(0x12, 0, 4, 0, 0, &[1, 0, 0, 4, 0, 0, 0, 0, 0, 0]));
    assert_eq!(test.typed(), b"a");
}

/// The boot loader used the keyboard and put the coprocessor to sleep, which
/// leaves it running without a session.
#[test]
fn warm_start() {
    let mut test = Test::new(true);
    test.run(990);
    assert!(test.messages().is_empty());
    test.run(10);
    assert_eq!(test.messages(), [0x0060_0000_0000_0220]);
    assert_eq!(test.mail(1, 12 << 16 | 11).len(), 1);
    assert_eq!(test.mail(8, 1 << 51 | 1).len(), 1);
    assert_eq!(test.mail(7, 0x20).len(), 1);
    test.mail(0xb, 0x20);
    // The interface may still be enabled, without a new announcement.
    assert_eq!(test.tap(0, 4, 0), b"a");
    assert_eq!(test.log(), ["coprocessor online", "ready"]);
    assert_eq!(test.command(), None);
}

#[test]
fn reset_after_silence() {
    let mut test = Test::new(true);
    test.feed(&announcement(2, "keyboard", 0));
    let (data, sequence) = test.command().unwrap();
    assert_eq!(data, [0xb4, 2]);
    test.acknowledge(0xb4, sequence, 0);
    test.run(280);
    assert_eq!(test.command(), None);
    test.run(20);
    for state in [0, 2] {
        let (data, sequence) = test.command().unwrap();
        assert_eq!(data, [0x40, 1, 2, state]);
        test.acknowledge(0x40, sequence, 0);
    }
    test.run(5000);
    assert_eq!(test.command(), None);
    assert_eq!(test.tap(0, 5, 0), b"b");
    assert_eq!(test.log(), ["ready"]);
    // A session that already worked needs no handshake.
    assert!(test.messages().is_empty());
}

#[test]
fn failures_are_reported() {
    // No answer at all.
    let mut test = Test::new(false);
    test.run(5000);
    assert_eq!(test.log(), ["the coprocessor does not start"]);
    // A late report still works.
    assert_eq!(test.tap(0, 4, 0), b"a");

    let mut test = Test::new(true);
    test.device.0.borrow_mut().mailbox_full = true;
    test.run(5000);
    assert_eq!(test.log(), ["the coprocessor does not take messages"]);

    let mut test = Test::new(false);
    test.run(10);
    test.mail(1, 10 << 16 | 9);
    assert_eq!(test.log(), ["unknown coprocessor protocol"]);

    let mut test = Test::new(true);
    test.feed(&announcement(2, "keyboard", 0));
    let (_, sequence) = test.command().unwrap();
    test.acknowledge(0xb4, sequence, 0xe00002bc);
    assert_eq!(test.log(), ["the keyboard refused a command"]);
    // The firmware starts again.
    test.feed(&announcement(2, "keyboard", 0));
    assert!(test.command().is_some());
    test.run(5000);
    assert_eq!(test.log(), ["no answer from the keyboard"]);

    // The FIFO never has room.
    let mut test = Test::new(true);
    test.device.0.borrow_mut().fifo_full = true;
    test.feed(&announcement(2, "keyboard", 0));
    test.run(5000);
    assert_eq!(
        (test.command(), test.log()),
        (None, vec!["no answer from the keyboard".into()])
    );
}

#[test]
fn terminal_bytes() {
    let mut test = Test::live();
    const CTRL: u8 = 1;
    const SHIFT: u8 = 0x20;
    const OPTION: u8 = 4;
    for (modifiers, key, function, expected) in [
        (0, 4, 0, &b"a"[..]),
        (SHIFT, 29, 0, b"Z"),
        (0, 30, 0, b"1"),
        (0, 39, 0, b"0"),
        (SHIFT, 31, 0, b"@"),
        (0, 45, 0, b"-"),
        (0, 49, 0, b"\\"),
        (0, 51, 0, b";"),
        (0, 52, 0, b"'"),
        (0, 53, 0, b"`"),
        (SHIFT, 53, 0, b"~"),
        (0, 56, 0, b"/"),
        (SHIFT, 56, 0, b"?"),
        (0, 44, 0, b" "),
        (0, 40, 0, b"\r"),
        (0, 41, 0, b"\x1b"),
        (0, 42, 0, b"\x7f"),
        (0, 42, 1, b"\x1b[3~"),
        (0, 43, 0, b"\t"),
        (SHIFT, 43, 0, b"\x1b[Z"),
        (0, 82, 0, b"\x1b[A"),
        (0, 81, 0, b"\x1b[B"),
        (0, 79, 0, b"\x1b[C"),
        (0, 80, 0, b"\x1b[D"),
        (0, 80, 2, b"\x1b[H"),
        (0, 79, 2, b"\x1b[F"),
        (0, 82, 2, b"\x1b[5~"),
        (CTRL, 6, 0, b"\x03"),
        (CTRL, 7, 0, b"\x04"),
        (CTRL | SHIFT, 29, 0, b"\x1a"),
        (CTRL, 47, 0, b"\x1b"),
        (CTRL, 49, 0, b"\x1c"),
        (CTRL, 48, 0, b"\x1d"),
        (CTRL, 45, 0, b"\x1f"),
        (CTRL, 44, 0, b"\0"),
        (CTRL, 30, 0, b""),
        (OPTION, 5, 0, b"\x1bb"),
        (8, 6, 0, b""),
        (0, 58, 0, b""),
        (0, 50, 0, b"#"),
        (0, 255, 0, b""),
    ] {
        assert_eq!(test.tap(modifiers, key, function), expected, "key {key}");
    }
    test.tap(0, 57, 0);
    assert_eq!(test.tap(0, 4, 0), b"A");
    assert_eq!(test.tap(SHIFT, 4, 0), b"a");
    assert_eq!(test.tap(0, 30, 0), b"1");
    assert_eq!(test.tap(CTRL, 6, 0), b"\x03");
    test.tap(0, 57, 0);
    assert_eq!(test.tap(0, 4, 0), b"a");
}

#[test]
fn several_keys() {
    let mut test = Test::live();
    // Fast typing overlaps, and the order within a report can change.
    test.report(0, [4, 0, 0, 0, 0, 0], 0);
    test.report(0, [4, 5, 0, 0, 0, 0], 0);
    test.report(0, [5, 0, 0, 0, 0, 0], 0);
    test.report(0, [6, 5, 0, 0, 0, 0], 0);
    assert_eq!(test.typed(), b"abc");
    // Rollover reports do not release or press anything.
    test.report(0, [1; 6], 0);
    test.report(0, [6, 5, 0, 0, 0, 0], 0);
    assert!(test.typed().is_empty());
}

#[test]
fn repetition() {
    let mut test = Test::live();
    test.key(0, 4, 0);
    test.run(380);
    assert_eq!(test.typed(), b"a");
    test.run(420);
    assert_eq!(test.typed(), [b'a'; 11]);
    // The latest key takes over, and releasing the other changes nothing.
    test.report(0, [4, 5, 0, 0, 0, 0], 0);
    test.report(0, [5, 0, 0, 0, 0, 0], 0);
    test.run(500);
    let typed = test.typed();
    assert!(typed.len() > 2 && typed.iter().all(|&b| b == b'b'));
    test.key(0, 0, 0);
    test.run(1000);
    assert!(test.typed().is_empty());
    // A damaged frame may have been the release.
    test.key(0, 4, 0);
    let mut broken = frame(0x12, 0, 2, 0, 0, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    broken[4] ^= 0x100;
    test.feed(&broken);
    test.run(1000);
    assert_eq!(test.typed(), b"a");
}

#[test]
fn broken_stream() {
    let mut test = Test::live();
    let a = frame(0x12, 0, 2, 0, 0, &[1, 0, 0, 4, 0, 0, 0, 0, 0, 0]);
    let up = frame(0x12, 0, 2, 0, 0, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    // The tail of a frame that the boot loader started to read.
    test.feed(&a[3..]);
    test.feed(&a);
    test.feed(&up);
    assert_eq!(test.typed(), b"a");
    // Words arrive slowly, but without a gap of 100 ms.
    for word in &a {
        test.feed(&[*word]);
        test.run(50);
    }
    test.feed(&up);
    assert_eq!(test.typed(), b"a");
    // Half a frame is forgotten after a pause.
    test.feed(&a[..4]);
    test.run(200);
    test.feed(&a);
    test.feed(&up);
    assert_eq!(test.typed(), b"a");
    // It must not be while its other half is waiting in the FIFO.
    test.feed(&a[..4]);
    test.now += 5000;
    test.feed(&a[4..]);
    test.feed(&up);
    assert_eq!(test.typed(), b"a");
    // An oversized frame is skipped as a whole.
    let mut long = frame(0x12, 0, 2, 0, 0, &vec![0; 8000]);
    long.extend(&a);
    test.device.0.borrow_mut().fifo.extend(&long);
    test.run(50);
    test.feed(&up);
    assert_eq!(test.typed(), b"a");
}

/// Nothing that the stream contains may cause a panic.
#[test]
fn random_stream() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut test = Test::new(false);
    for _ in 0..200_000 {
        let (a, b) = (random(), random());
        let words = match a % 4 {
            0 => vec![b as u32],
            1 => vec![(b as u32 & 0xff) << 16 | 0x1208],
            _ => {
                let data: Vec<u8> = (0..b % 40).map(|_| random() as u8 & 0xf3).collect();
                let channel = if a & 16 == 0 { 0x11 } else { 0x12 };
                let flags = if a & 32 == 0 { 0 } else { 0x80 };
                frame(
                    channel,
                    a as u8,
                    (a >> 8) as u8 % 4,
                    flags,
                    (a >> 20) as u32 % 2,
                    &data,
                )
            }
        };
        test.device
            .0
            .borrow_mut()
            .mailbox
            .push_back((b, (a >> 40) as u8 % 2));
        test.device.0.borrow_mut().packet.clear();
        test.feed(&words);
    }
}
