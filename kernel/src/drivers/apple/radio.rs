//! Commands for the Wi-Fi firmware of the N1, which runs after ipc::start().
//!
//! Four pairs of rings carry them. Commands leave through the first one. The
//! replies arrive in the second, mixed with events, and there are two more for
//! events. The layouts and the values come from the same sources as in ipc.rs,
//! and no code does.
//!
//! This file only depends on core so that tools/n1.rs can test it on the host.
use super::{
    ipc::{self, put, Area, Positions, Wifi, ACTIVE, WIFI_STAGE},
    n1::Host,
    smc::Failure,
};

/// The entries of the rings, from the first pair on.
const ENTRIES: [u16; 4] = [64, 192, 96, 192];
/// Where the rings and their buffers are in the window. Rings have fixed
/// distances, and there is a buffer for every entry.
const COMPLETIONS: usize = 0x10_0000;
const TRANSFERS: usize = 0x40_0000;
const DISTANCE: usize = 0x2_0000;
const BUFFERS: [usize; 4] = [0x60_0000, 0x62_0000, 0x68_0000, 0x70_0000];
const BUFFER: usize = 2048;
/// The start of a command, a reply or an event.
const HEADER: usize = 24;
/// Tells the firmware to look at the rings.
const DOORBELL: usize = 0x1004;

/// A reply has the number of the command, and perhaps this bit.
const REPLY: u32 = 1 << 30;

const START: u32 = 0;
const SET_ADDRESS: u32 = 1;
const ADD_INTERFACE: u32 = 2;

pub struct Radio<'a, H> {
    wifi: Wifi<'a, H>,
    /// The next entry to use in each ring.
    next: [u16; 4],
    /// The number of the last command.
    sequence: u16,
    /// The command that waits for its reply.
    waiting: u32,
    /// The result in that reply.
    reply: Option<u16>,
}

impl<'a, H: Host> Radio<'a, H> {
    /// Open the rings and create an interface with this address.
    pub async fn start(wifi: Wifi<'a, H>, address: &[u8; 6]) -> Result<Self, Failure> {
        let mut radio = Self {
            wifi,
            next: [0; 4],
            sequence: 0,
            waiting: 0,
            reply: None,
        };
        for pair in 1..=4 {
            radio.open(pair).await?;
        }
        let host = radio.wifi.function.host;
        for pair in 2..=4 {
            let last = ENTRIES[pair - 1] - 1;
            for entry in 0..last {
                radio.offer(pair, entry);
            }
            host.sync();
            radio.wifi.context.set_position(Positions::Sent, pair, last);
        }
        radio.wifi.function.write(DOORBELL, 1)?;
        // The firmware needs a moment before and after these commands, and
        // does not report when it is over.
        host.sleep(400).await;
        radio.command(START, &[]).await?;
        radio.command(SET_ADDRESS, address).await?;
        // A station.
        radio.command(ADD_INTERFACE, &[0, 11, 0, 0, 0]).await?;
        host.sleep(1000).await;
        Ok(radio)
    }

    fn ring(&self, pair: usize) -> Area {
        let offset = TRANSFERS + (pair - 1) * DISTANCE;
        let size = 16 * usize::from(ENTRIES[pair - 1]);
        self.wifi.window.part(offset, size)
    }

    fn buffer(&self, pair: usize, entry: u16) -> Area {
        let offset = BUFFERS[pair - 1] + usize::from(entry) * BUFFER;
        self.wifi.window.part(offset, BUFFER)
    }

    async fn send(&mut self, message: &[u8]) -> Result<(), Failure> {
        let (function, context) = (&self.wifi.function, &mut self.wifi.context);
        let number = context.push(message)?;
        function.host.sync();
        context.set_position(Positions::Sent, 0, number);
        // The reference does this too, without saying why.
        if number > 1 {
            context.set_position(Positions::Sent, 8, number);
        }
        function.write(DOORBELL, 1)?;
        context.flush(function).await?;
        self.acknowledge();
        Ok(())
    }

    /// Accept the completions of all rings. We look at the entries instead.
    fn acknowledge(&self) {
        let context = &self.wifi.context;
        for ring in 0..=4 {
            let position = context.position(Positions::Completed, ring);
            context.set_position(Positions::Seen, ring, position);
        }
    }

    /// Open both rings of a pair.
    async fn open(&mut self, pair: usize) -> Result<(), Failure> {
        let (ring, entries) = (pair as u16, ENTRIES[pair - 1]);
        let offset = COMPLETIONS + (pair - 1) * DISTANCE;
        let mut message = [0; 0x2c];
        message[0] = 2;
        put(&mut message, 4, &ring.to_le_bytes());
        put(&mut message, 6, &ring.to_le_bytes());
        let bus = self.wifi.window.bus + offset as u64;
        put(&mut message, 8, &bus.to_le_bytes());
        put(&mut message, 0x10, &1024u16.to_le_bytes());
        put(&mut message, 0x12, &[0xff, 0xff]);
        self.send(&message).await?;

        let mut message = ipc::open_ring(ring, self.ring(pair).bus);
        put(&mut message, 6, &ring.to_le_bytes());
        put(&mut message, 0x18, &entries.to_le_bytes());
        put(&mut message, 0x1a, &ring.to_le_bytes());
        put(&mut message, 0x24, &2u16.to_le_bytes());
        self.send(&message).await
    }

    /// Let the chip fill the buffer of this entry.
    fn offer(&self, pair: usize, entry: u16) {
        let buffer = self.buffer(pair, entry);
        buffer.clear();
        let offset = 16 * usize::from(entry);
        let (bus, number) = (buffer.bus, entry + 1);
        self.ring(pair).describe(offset, bus, BUFFER, number);
    }

    /// Run a command and wait for its reply.
    async fn command(&mut self, command: u32, data: &[u8]) -> Result<(), Failure> {
        let entry = self.next[0];
        let next = (entry + 1) % ENTRIES[0];
        if next == self.wifi.context.position(Positions::Taken, 1) {
            return Err("the Wi-Fi firmware takes no commands".into());
        }
        self.sequence = self.sequence.wrapping_add(1);
        let (sequence, size) = (self.sequence, HEADER + data.len());
        assert!(size <= BUFFER);
        let buffer = self.buffer(1, entry);
        buffer.part(0, size.next_multiple_of(2)).clear();
        buffer.set16(0x10, size as u16);
        buffer.set16(0x12, sequence);
        buffer.set32(0x14, command);
        buffer.store(HEADER, data);
        let offset = 16 * usize::from(entry);
        self.ring(1).describe(offset, buffer.bus, size, entry + 1);
        self.next[0] = next;
        (self.waiting, self.reply) = (command, None);
        self.wifi.function.host.sync();
        self.wifi.context.set_position(Positions::Sent, 1, next);
        self.wifi.function.write(DOORBELL, 1)?;

        for _ in 0..150 {
            self.poll()?;
            match self.reply {
                Some(0) => return Ok(()),
                Some(result) => {
                    let failure = "the Wi-Fi firmware refuses";
                    return Err(Failure(failure, Some(result.into())));
                }
                None => (),
            }
            self.wifi.function.host.sleep(10).await;
        }
        let failure = "the Wi-Fi firmware does not reply";
        Err(Failure(failure, Some(command.into())))
    }

    /// Read everything that the firmware has sent. This must happen from time
    /// to time, because it stops when it has no free entry.
    pub fn poll(&mut self) -> Result<(), Failure> {
        let stage = self.wifi.function.read(WIFI_STAGE)?;
        if stage != ACTIVE {
            let failure = "the Wi-Fi firmware has stopped";
            return Err(Failure(failure, Some(stage.into())));
        }
        let host = self.wifi.function.host;
        let mut offered = false;
        for pair in 2..=4 {
            let entries = ENTRIES[pair - 1];
            for _ in 0..entries {
                let entry = self.next[pair - 1];
                let done = self.ring(pair).get16(16 * usize::from(entry) + 14);
                if done & 1 << 10 == 0 {
                    break;
                }
                // The data is older than this mark.
                host.sync();
                self.receive(pair, self.buffer(pair, entry));
                // One entry is always empty, and comes before this one.
                let empty = (entry + entries - 1) % entries;
                self.offer(pair, empty);
                host.sync();
                self.next[pair - 1] = (entry + 1) % entries;
                self.wifi.context.set_position(Positions::Sent, pair, entry);
                offered = true;
            }
        }
        self.acknowledge();
        if offered {
            self.wifi.function.write(DOORBELL, 1)?;
        }
        Ok(())
    }

    fn receive(&mut self, pair: usize, buffer: Area) {
        let (sequence, command) = (buffer.get16(0x12), buffer.get32(0x14) & !REPLY);
        // Events do not matter until the interface can connect. Their numbers
        // start at bit 31. The last ring is for what the radio hears.
        if pair < 4 && (sequence, command) == (self.sequence, self.waiting) {
            self.reply = Some(buffer.get16(0xe));
        }
    }
}
