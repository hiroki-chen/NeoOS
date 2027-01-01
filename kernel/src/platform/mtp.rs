//! The built-in keyboard of MacBooks. A coprocessor called MTP scans the keys
//! and sends HID reports through a FIFO. iBoot has already loaded its
//! firmware, so it only has to be woken up, and no memory is shared with it.
//!
//! The protocol follows src/local_mtp.c and src/local_input.c in the
//! local-console-j716s branch of github.com/hiroki-chen/m1n1, which are
//! licensed under GPL-2.0-or-later.
//!
//! This file only depends on core so that tools/mtp.rs can test it on the
//! host. All times are in milliseconds.

/// The registers behind the protocol and the users of its output.
pub trait Host {
    fn running(&self) -> bool;
    fn start(&self);
    /// The mailbox has room for a message.
    fn writable(&self) -> bool;
    /// Send a message to the management endpoint.
    fn send(&self, message: u64);
    /// The next message and the endpoint it came from.
    fn receive(&self) -> Option<(u64, u8)>;
    /// Words waiting in the FIFO.
    fn available(&self) -> usize;
    fn pop(&self) -> u32;
    /// Words that fit into the FIFO of the other direction.
    fn space(&self) -> usize;
    fn push(&self, word: u32);
    /// Take the bytes that a terminal sends for a key.
    fn input(&self, bytes: &[u8]);
    /// Report progress. Without it, a silent keyboard says nothing about the
    /// step that failed.
    fn log(&self, text: &str);
}

/// The power-up handshake on the mailbox. Each state waits for the message of
/// the same name.
#[derive(Clone, Copy, PartialEq)]
enum Link {
    /// The boot loader may have left a working session behind.
    Listen,
    Hello,
    Endpoints,
    IopPower,
    ApPower,
    /// Nothing more to negotiate, or no answer.
    Done,
}

/// Commands that switch on the keyboard interface. The firmware sometimes
/// stays silent after Enable until the interface is reset.
#[derive(Clone, Copy, PartialEq)]
enum Command {
    Enable,
    ResetOff,
    ResetOn,
}

#[derive(Clone, Copy, PartialEq)]
enum Setup {
    /// Nothing to do, either before the announcement or at the end.
    Idle,
    Send(Command),
    Acknowledge(Command),
    /// Enabled. Reset the interface if it does not report in time.
    Settle,
}

// Management messages have their type in bits 52 to 59.
const HELLO: u64 = 1;
const HELLO_ACK: u64 = 2;
const IOP_POWER: u64 = 6;
const IOP_POWER_ACK: u64 = 7;
const ENDPOINTS: u64 = 8;
const AP_POWER: u64 = 0xb;
const LAST_ENDPOINTS: u64 = 1 << 51;
const POWER_ON: u64 = 0x20;
const POWER_INIT: u64 = 0x220;

// The first word of a frame holds the channel, the header length of eight
// bytes and, in its upper half, the payload length.
const COMMAND: u16 = 0x1108;
const REPORT: u16 = 0x1208;
/// Flag of a command and its answer, as opposed to an event.
const CONTROL: u8 = 0x80;

/// A whole frame. The longest ones carry HID descriptors.
const FRAME: usize = 1024;
/// A command takes six words.
const PACKET: usize = 6;

const TIMEOUT: u64 = 1000;
const REPEAT_DELAY: u64 = 400;
const REPEAT_INTERVAL: u64 = 40;

pub struct Keyboard<H> {
    host: H,
    link: Link,
    link_due: u64,
    setup: Setup,
    setup_due: u64,
    /// The first byte and the sequence number of the last command.
    sent: (u8, u8),
    sequence: u8,
    /// The interface that reports keys.
    interface: u8,
    announced: bool,
    ready: bool,
    frame: [u32; FRAME],
    used: usize,
    /// Words left of a frame that is too long.
    skip: usize,
    last_word: u64,
    keys: Keys,
}

impl<H: Host> Keyboard<H> {
    pub fn new(host: H, now: u64) -> Self {
        let wait = if host.running() { TIMEOUT } else { 0 };
        Self {
            host,
            link: Link::Listen,
            link_due: now + wait,
            setup: Setup::Idle,
            setup_due: 0,
            sent: (0, 0),
            sequence: 0,
            // The number on the J716s, for a session without announcement.
            interface: 2,
            announced: false,
            ready: false,
            frame: [0; FRAME],
            used: 0,
            skip: 0,
            last_word: 0,
            keys: Keys::default(),
        }
    }

    /// Handle what arrived since the last call.
    pub fn poll(&mut self, now: u64) {
        // The sender waits while the FIFO is full, so bound the work.
        let words = self.host.available().min(FRAME);
        if words != 0 {
            self.last_word = now;
        } else if (self.used != 0 || self.skip != 0) && now - self.last_word >= 100 {
            self.lose();
        }
        for _ in 0..words {
            let word = self.host.pop();
            self.word(word, now);
        }
        self.handshake(now);
        self.command(now);
        self.keys.repeat(now, &self.host);
    }

    /// Part of the stream is missing. It may have reported a key going up.
    fn lose(&mut self) {
        self.used = 0;
        self.skip = 0;
        self.keys.held = None;
    }

    fn word(&mut self, word: u32, now: u64) {
        if self.skip != 0 {
            self.skip -= 1;
            return;
        }
        if self.used == 0 {
            let (kind, size) = (word as u16, word as usize >> 16);
            if !matches!(kind, COMMAND | REPORT) || size < 8 || !size.is_multiple_of(4) {
                // Look for the start of a frame word by word.
                return self.lose();
            }
            if length(word) > FRAME {
                self.lose();
                self.skip = length(word) - 1;
                return;
            }
        }
        self.frame[self.used] = word;
        self.used += 1;
        if self.used == length(self.frame[0]) {
            let used = core::mem::take(&mut self.used);
            self.decode(used, now);
        }
    }

    fn decode(&mut self, used: usize, now: u64) {
        let sum = self.frame[..used]
            .iter()
            .fold(0u32, |sum, word| sum.wrapping_add(*word));
        // Frames end with a checksum and pad the payload to whole words.
        let size = self.frame[2] as usize >> 16;
        if sum != u32::MAX || size > (used - 5) * 4 {
            return self.lose();
        }
        let [sequence, interface, ..] = self.frame[1].to_le_bytes();
        let flags = self.frame[2] as u8;
        let status = self.frame[3];
        // No message that matters here is longer. The name of an interface
        // ends at byte 20, and a number of further packets follows.
        let mut payload = [0; 24];
        let words = payload.as_chunks_mut().0;
        for (bytes, word) in words.iter_mut().zip(&self.frame[4..used - 1]) {
            *bytes = word.to_le_bytes();
        }
        let data = &payload[..size.min(payload.len())];

        if self.frame[0] as u16 == COMMAND {
            let Setup::Acknowledge(command) = self.setup else {
                return;
            };
            if flags != CONTROL || data.first() != Some(&self.sent.0) || sequence != self.sent.1 {
                return;
            }
            if status != 0 {
                self.setup = Setup::Idle;
                return self.host.log("the keyboard refused a command");
            }
            (self.setup, self.setup_due) = match command {
                Command::Enable => (Setup::Settle, now + 300),
                Command::ResetOff => (Setup::Send(Command::ResetOn), now + TIMEOUT),
                Command::ResetOn => (Setup::Idle, 0),
            };
        } else if flags & 0xc0 != 0 || status != 0 {
            // An answer to a request that nobody made.
        } else if interface == self.interface && interface != 0 {
            if self.keys.report(data, now, &self.host) {
                self.finish();
            }
        } else if interface == 0 {
            self.notification(data, now);
        }
    }

    /// The keyboard works, whatever happened before.
    fn finish(&mut self) {
        self.setup = Setup::Idle;
        if !self.ready {
            self.ready = true;
            self.host.log("ready");
        }
    }

    /// The firmware announces its interfaces one by one and tells when they
    /// work. The others are the trackpad, its motor and sensors.
    fn notification(&mut self, data: &[u8], now: u64) {
        match data {
            [0xf0, _, _, id, rest @ ..] if rest.len() >= 18 => {
                if *id == 0 || !rest.starts_with(b"keyboard\0") {
                    return;
                }
                if !self.announced || self.interface != *id {
                    self.announced = true;
                    self.interface = *id;
                    self.keys = Keys::default();
                    self.setup = Setup::Idle;
                }
                // No further packets follow the last part. The firmware
                // repeats all of this after a restart.
                if rest[16..18] == [0, 0] && self.setup == Setup::Idle {
                    self.setup = Setup::Send(Command::Enable);
                    self.setup_due = now + TIMEOUT;
                }
            }
            [0xf1, id, ..] if *id == self.interface => self.finish(),
            _ => (),
        }
    }

    fn command(&mut self, now: u64) {
        if self.setup == Setup::Settle && now >= self.setup_due {
            self.setup = Setup::Send(Command::ResetOff);
            self.setup_due = now + TIMEOUT;
        }
        let command = match self.setup {
            Setup::Idle | Setup::Settle => return,
            _ if now >= self.setup_due => {
                self.setup = Setup::Idle;
                return self.host.log("no answer from the keyboard");
            }
            Setup::Send(command) if self.host.space() >= PACKET => command,
            _ => return,
        };
        let id = self.interface;
        let (data, size) = match command {
            Command::Enable => ([0xb4, id, 0, 0], 2u32),
            Command::ResetOff => ([0x40, 1, id, 0], 4),
            Command::ResetOn => ([0x40, 1, id, 2], 4),
        };
        let mut packet = [
            12 << 16 | COMMAND as u32,
            self.sequence as u32,
            size << 16 | CONTROL as u32,
            0,
            u32::from_le_bytes(data),
            0,
        ];
        packet[5] = !packet
            .iter()
            .fold(0u32, |sum, word| sum.wrapping_add(*word));
        packet.iter().for_each(|&word| self.host.push(word));
        self.sent = (data[0], self.sequence);
        self.sequence = self.sequence.wrapping_add(1);
        self.setup = Setup::Acknowledge(command);
        self.setup_due = now + TIMEOUT;
    }

    fn message(&self, kind: u64, body: u64) {
        self.host.send(kind << 52 | body);
    }

    fn handshake(&mut self, now: u64) {
        if self.link == Link::Listen {
            if self.announced || self.ready {
                self.link = Link::Done;
                return;
            }
            if now < self.link_due {
                return;
            }
            if !self.host.writable() {
                if now >= self.link_due + TIMEOUT {
                    self.link = Link::Done;
                    self.host.log("the coprocessor does not take messages");
                }
                return;
            }
            if !self.host.running() {
                self.host.start();
            }
            self.message(IOP_POWER, POWER_INIT);
            self.link = Link::Hello;
            self.link_due = now + 2 * TIMEOUT;
        }
        // Keep the mailbox empty afterwards. Every message may need an answer.
        for _ in 0..16 {
            if !self.host.writable() {
                break;
            }
            let Some((message, endpoint)) = self.host.receive() else {
                break;
            };
            if endpoint == 0 {
                self.manage(message);
            }
        }
        if self.link != Link::Done && now >= self.link_due {
            let missing = match self.link {
                Link::Hello => "the coprocessor does not start",
                Link::Endpoints => "no endpoints from the coprocessor",
                _ => "the coprocessor does not confirm its power state",
            };
            self.link = Link::Done;
            self.host.log(missing);
        }
    }

    fn manage(&mut self, message: u64) {
        // The power states have flags in the upper byte.
        let power = message & 0xff;
        match (self.link, message >> 52 & 0xff) {
            (Link::Hello, HELLO) => {
                let (low, high) = (message & 0xffff, message >> 16 & 0xffff);
                let version = high.min(12);
                if version < low.max(11) {
                    self.link = Link::Done;
                    return self.host.log("unknown coprocessor protocol");
                }
                self.message(HELLO_ACK, version << 16 | version);
                self.link = Link::Endpoints;
            }
            (Link::Endpoints, ENDPOINTS) => {
                // Acknowledge the list and start none of the endpoints. They
                // only offer diagnostics.
                let last = message & LAST_ENDPOINTS;
                let more = if last == 0 { 1 } else { 0 };
                self.message(ENDPOINTS, message & 7 << 32 | last | more);
                if last != 0 {
                    self.link = Link::IopPower;
                }
            }
            (Link::IopPower, IOP_POWER_ACK) if power == POWER_ON => {
                self.message(AP_POWER, POWER_ON);
                self.link = Link::ApPower;
            }
            (Link::ApPower, AP_POWER) if power == POWER_ON => {
                self.link = Link::Done;
                self.host.log("coprocessor online");
            }
            _ => (),
        }
    }
}

/// Words in the frame that starts with this one. Two header words and a
/// checksum surround the payload.
fn length(first: u32) -> usize {
    3 + (first as usize >> 16) / 4
}

/// Modifier bits for the left and the right key.
const CONTROL_KEYS: u8 = 0x11;
const SHIFT_KEYS: u8 = 0x22;
const OPTION_KEYS: u8 = 0x44;
const COMMAND_KEYS: u8 = 0x88;
const CAPS_LOCK: u8 = 57;

/// Turns HID reports into terminal input, using the US layout.
#[derive(Default)]
struct Keys {
    pressed: [u8; 6],
    caps: bool,
    /// The key that repeats, its modifiers and the time of the next one.
    held: Option<(u8, u8, bool, u64)>,
}

impl Keys {
    /// Report 1 holds the modifiers, a reserved byte, up to six keys and, on
    /// most models, the Fn key. Returns false for anything else.
    fn report(&mut self, data: &[u8], now: u64, host: &impl Host) -> bool {
        let (&[1, modifiers, _, ref keys @ ..], 9 | 10) = (data, data.len()) else {
            return false;
        };
        let function = keys.get(6).is_some_and(|&byte| byte != 0);
        let keys: [u8; 6] = keys[..6].try_into().unwrap();
        if keys.iter().any(|key| (1..4).contains(key)) {
            // Too many keys at once. The report says nothing about them.
            return false;
        }
        self.held = self.held.filter(|held| keys.contains(&held.0));
        for key in keys {
            if key == 0 || self.pressed.contains(&key) {
                continue;
            }
            if key == CAPS_LOCK {
                self.caps = !self.caps;
                continue;
            }
            self.held = Some((key, modifiers, function, now + REPEAT_DELAY));
            self.press(key, modifiers, function, host);
        }
        self.pressed = keys;
        true
    }

    fn repeat(&mut self, now: u64, host: &impl Host) {
        let Some((key, modifiers, function, due)) = self.held else {
            return;
        };
        if now >= due {
            self.held = Some((key, modifiers, function, now + REPEAT_INTERVAL));
            self.press(key, modifiers, function, host);
        }
    }

    fn press(&self, key: u8, modifiers: u8, function: bool, host: &impl Host) {
        if modifiers & COMMAND_KEYS != 0 {
            return;
        }
        let shift = modifiers & SHIFT_KEYS != 0;
        let special: &[u8] = match (key, function) {
            (40 | 88, _) => b"\r",
            (41, _) => b"\x1b",
            (42, false) => b"\x7f",
            (42, true) | (76, _) => b"\x1b[3~",
            (43, _) if shift => b"\x1b[Z",
            (43, _) => b"\t",
            (80, true) | (74, _) => b"\x1b[H",
            (79, true) | (77, _) => b"\x1b[F",
            (82, true) | (75, _) => b"\x1b[5~",
            (81, true) | (78, _) => b"\x1b[6~",
            (79, _) => b"\x1b[C",
            (80, _) => b"\x1b[D",
            (81, _) => b"\x1b[B",
            (82, _) => b"\x1b[A",
            _ => b"",
        };
        let mut bytes = [0x1b, 0];
        let text = if !special.is_empty() {
            special
        } else {
            const PLAIN: &[u8] = b"1234567890\0\0\0\0 -=[]\\#;'`,./";
            const SHIFTED: &[u8] = b"!@#$%^&*()\0\0\0\0 _+{}|~:\"~<>?";
            let mut byte = match key {
                4..=29 if shift != self.caps => key - 4 + b'A',
                4..=29 => key - 4 + b'a',
                30..=56 if shift => SHIFTED[key as usize - 30],
                30..=56 => PLAIN[key as usize - 30],
                _ => return,
            };
            if modifiers & CONTROL_KEYS != 0 {
                // Ctrl-2 and Ctrl-6 stand for the symbols on these keys.
                byte = match byte {
                    b'a'..=b'z' | b'@'..=b'_' => byte & 0x1f,
                    b' ' | b'2' => 0,
                    b'6' => 0x1e,
                    b'-' => 0x1f,
                    _ => return,
                };
            }
            bytes[1] = byte;
            &bytes[1..]
        };
        // Option is the Meta key of other terminals, which sends Escape first.
        if modifiers & OPTION_KEYS != 0 {
            host.input(b"\x1b");
        }
        host.input(text);
    }
}
