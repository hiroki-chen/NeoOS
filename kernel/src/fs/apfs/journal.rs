//! NeoOS redo log in the extra GiB allocated by xtask, outside APFS.
//! Append and flush a batch of records, then publish its committed length
//! through the other checksummed header. Unpublished tail data is ignored.
//! The native checkpoint XID determines which headers still need replay.
//! Old records can be reused once the new APFS checkpoint is durable.
use super::{AppleFileSystem, AppleFileSystemInode, Device, DrecFlags, JDrecVal, JOURNAL_SIZE};
use crate::error::{Errno, KResult};
use crate::vfs::{Create, FileSystem, FileType, FsInfo, Inode};
use crate::{function, kinfo};
use alloc::{sync::Arc, vec, vec::Vec};
use core::ops::Range;
use crc::{Crc, Table, CRC_32_ISO_HDLC};

#[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
#[path = "journal_stats.rs"]
mod stats;
#[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
use {
    crate::arch::cpu::tsc,
    stats::{status_polls, CommitStats},
};

#[path = "pressure.rs"]
mod pressure;
#[path = "writeback.rs"]
mod writeback;
pub(super) use pressure::Pressure;

#[cfg(target_arch = "x86_64")]
#[path = "journal_crc.rs"]
mod journal_crc;

const SECTOR: usize = 512;
const START: usize = 2 * SECTOR;
pub(super) const MAX_RECORD: usize = 1024 * 1024;
// Limit resident payloads to one transfer. Staging a full batch does
// not publish it. A single fsync may cover several such batches.
const BATCH: usize = 1024 * 1024;
const HEADER: usize = 40;
// Slicing-by-16 preserves all existing record and header checksums.
static CRC: Crc<u32, Table<16>> = Crc::<u32, Table<16>>::new(&CRC_32_ISO_HDLC);
// Version 1 is the original archive-based log, before native checkpoints.
const LEGACY_MAGIC: &[u8; 8] = b"NEOCMT01";
const MAGIC: &[u8; 8] = b"NEOCMT02";
const SPLIT: &[u8; 8] = b"NEOCMT03";
const PREPARED: &[u8; 8] = b"NEOPRE03";

// The suffix appended while a checkpoint is being built stays in place.
// The next append stream takes the larger contiguous side. A checkpoint
// consumes the entire previous suffix, so at most two runs are ever live.
fn window(held: &Range<usize>) -> Range<usize> {
    if held.start - START > JOURNAL_SIZE - held.end {
        START..held.start
    } else {
        held.end..JOURNAL_SIZE
    }
}

fn header(xid: u64, held: &Range<usize>, end: usize, prepare: Option<u64>) -> [u8; SECTOR] {
    let mut block = [0; SECTOR];
    let magic = if let Some(previous) = prepare {
        block[48..56].copy_from_slice(&previous.to_le_bytes());
        PREPARED
    } else if !held.is_empty() {
        SPLIT
    } else if xid == 0 {
        LEGACY_MAGIC
    } else {
        MAGIC
    };
    block[8..16].copy_from_slice(magic);
    block[16..24].copy_from_slice(&(end as u64).to_le_bytes());
    block[24..32].copy_from_slice(&xid.to_le_bytes());
    if prepare.is_some() || !held.is_empty() {
        block[32..40].copy_from_slice(&(held.start as u64).to_le_bytes());
        block[40..48].copy_from_slice(&(held.end as u64).to_le_bytes());
    }
    seal(&mut block);
    block
}

pub(super) const CREATE: u8 = 1;
pub(super) const MKDIR: u8 = 2;
pub(super) const WRITE: u8 = 3;
pub(super) const RESIZE: u8 = 4;
pub(super) const LINK: u8 = 5;
pub(super) const UNLINK: u8 = 6;
pub(super) const MOVE: u8 = 7;
pub(super) const FILE_ATTR: u8 = 8;
pub(super) const DIR_ATTR: u8 = 9;
pub(super) const MKFIFO: u8 = 10;
pub(super) const FIFO_ATTR: u8 = 11;
pub(super) const SYMLINK: u8 = 12;
pub(super) const SYMLINK_ATTR: u8 = 13;
pub(super) const RESERVE_CNID: u8 = 14;
pub(super) const MKSOCK: u8 = 15;
pub(super) const SOCKET_ATTR: u8 = 16;

// Pending records in RAM can coexist with either Published or Staged.
// The two intermediate barrier states are private to the journal writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Published,
    Staged,
    RecordsDurable,
    HeaderWritten,
    Failed,
}

pub(super) struct Journal {
    start: usize,
    // Logical end including the unpublished suffix. FileData points at
    // final physical addresses even while records are in memory.
    end: usize,
    held: Range<usize>,
    stale_prepare: bool,
    pending: Vec<Record>,
    cache: writeback::Cache,
    activity: pressure::Activity,
    next_slot: usize,
    xid: u64,
    phase: Phase,
    #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
    stats: CommitStats,
}

fn read(dev: &dyn Device, offset: usize, bytes: &mut [u8]) -> KResult<()> {
    if dev.read_buf_at(offset, bytes)? != bytes.len() {
        return Err(Errno::EIO);
    }
    Ok(())
}

fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn checksum(bytes: &[u8]) -> u32 {
    CRC.checksum(&bytes[4..])
}

fn seal(bytes: &mut [u8]) {
    let crc = checksum(bytes);
    bytes[..4].copy_from_slice(&crc.to_le_bytes());
}

fn valid(bytes: &[u8]) -> bool {
    bytes[..4] == checksum(bytes).to_le_bytes()
}

// Reflected, unfinalized IEEE CRC. Fixed-size chunks avoid per-byte
// bounds checks in the hot loop on the freestanding scalar target.
fn update_crc(mut state: u32, bytes: &[u8]) -> u32 {
    let table = CRC.table();
    let (groups, tail) = bytes.as_chunks::<16>();
    for group in groups {
        // Only the first word depends on the preceding iteration.
        let mut rest = 0;
        for i in 0..12 {
            rest ^= table[i][group[15 - i] as usize];
        }
        let word = u32::from_le_bytes(group[..4].try_into().unwrap());
        let [a, b, c, d] = (state ^ word).to_le_bytes();
        state = rest
            ^ table[12][d as usize]
            ^ table[13][c as usize]
            ^ table[14][b as usize]
            ^ table[15][a as usize];
    }
    for &byte in tail {
        state = (state >> 8) ^ table[0][(state as u8 ^ byte) as usize];
    }
    state
}

// For a fixed length, the XOR of two CRCs over identical bytes depends
// only on the XOR of their incoming states. Precompute that transformation
// for one sector, using the same reflected IEEE algorithm as the disk format.
type Shift = [[u32; 256]; 4];
static ADVANCE_SECTOR: Shift = shift_table::<SECTOR>();
static ADVANCE_PADDING: Shift = shift_table::<{ SECTOR - HEADER }>();

const fn shift_table<const N: usize>() -> Shift {
    let mut table = [[0; 256]; 4];
    let mut bit = 0;
    while bit < 32 {
        // digest_with_initial reflects the input. Remove the final XOR.
        let mut crc = CRC.digest_with_initial((1u32 << bit).reverse_bits());
        crc.update(&[0; N]);
        let basis = !crc.finalize();
        let half = 1 << (bit % 8);
        let mut i = 0;
        while i < half {
            table[bit / 8][half + i] = table[bit / 8][i] ^ basis;
            i += 1;
        }
        bit += 1;
    }
    table
}

fn advance(table: &Shift, delta: u32) -> u32 {
    let [a, b, c, d] = delta.to_le_bytes();
    table[0][a as usize] ^ table[1][b as usize] ^ table[2][c as usize] ^ table[3][d as usize]
}

// The payload remains in the exact-sized snapshot taken before locking.
// Keeping headers and padding separate also avoids a second buddy block
// for power-of-two writes. Only the DMA transfer joins the fragments.
pub(super) struct Record {
    header: [u8; HEADER],
    pub(super) payload: Vec<u8>,
    // CRC from a zero seed over the complete payload sectors, independent
    // of the cursor that will be assigned under the journal lock.
    sectors_crc: u32,
    #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
    crc_cycles: u64,
}

impl Record {
    pub(super) fn new(op: u8, id: u64, arg: u64, bytes: &[u8]) -> KResult<Self> {
        if bytes.len() > MAX_RECORD {
            return Err(Errno::EINVAL);
        }
        let mut payload = Vec::new();
        payload
            .try_reserve_exact(bytes.len())
            .map_err(|_| Errno::ENOSPC)?;
        payload.extend_from_slice(bytes);
        Ok(Self::from_payload(op, id, arg, payload))
    }

    // Only checksum the final resident bytes, never mutable user memory.
    fn from_payload(op: u8, id: u64, arg: u64, payload: Vec<u8>) -> Self {
        debug_assert!(payload.len() <= MAX_RECORD);
        #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
        let mut crc_cycles = 0;
        let mut sectors_crc = 0;
        for chunk in payload.chunks(4096) {
            #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
            let begin = tsc();
            let (blocks, _) = chunk.as_chunks::<SECTOR>();
            #[cfg(target_arch = "x86_64")]
            let accelerated = journal_crc::try_update(sectors_crc, blocks.as_flattened());
            #[cfg(not(target_arch = "x86_64"))]
            let accelerated: Option<u32> = None;
            if let Some(state) = accelerated {
                sectors_crc = state;
            } else {
                let mut previous = 0;
                for i in 0..blocks.len() {
                    let prior = if i == 0 { &[0; SECTOR] } else { &blocks[i - 1] };
                    let incoming = sectors_crc;
                    if (i != 0 || incoming == 0) && &blocks[i] == prior {
                        // A zero sector with zero seed also has zero output.
                        sectors_crc ^= advance(&ADVANCE_SECTOR, previous ^ incoming);
                    } else {
                        sectors_crc = update_crc(incoming, &blocks[i]);
                    }
                    previous = incoming;
                }
            }
            #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
            {
                crc_cycles += tsc().saturating_sub(begin);
            }
        }
        let mut header = [0; HEADER];
        header[4] = op;
        header[8..16].copy_from_slice(&id.to_le_bytes());
        header[16..24].copy_from_slice(&arg.to_le_bytes());
        header[24..32].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        Self {
            header,
            payload,
            sectors_crc,
            #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
            crc_cycles,
        }
    }

    fn len(&self) -> usize {
        (HEADER + self.payload.len()).next_multiple_of(SECTOR)
    }

    fn pos(&self) -> usize {
        word(&self.header, 32) as usize
    }

    fn padding(&self) -> &'static [u8] {
        &[0; SECTOR][..self.len() - HEADER - self.payload.len()]
    }

    fn finalize(&mut self, pos: usize) {
        self.header[32..40].copy_from_slice(&(pos as u64).to_le_bytes());
        #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
        let begin = tsc();
        let mut crc = update_crc(!0, &self.header[4..]);
        // CRC(header || payload) = shifted header CRC XOR the payload
        // CRC from a zero seed. No second pass over the full sectors.
        let (blocks, tail) = self.payload.as_chunks::<SECTOR>();
        for _ in 0..blocks.len() {
            crc = advance(&ADVANCE_SECTOR, crc);
        }
        crc ^= self.sectors_crc;
        if tail.is_empty() {
            crc = advance(&ADVANCE_PADDING, crc);
        } else {
            crc = update_crc(crc, tail);
            crc = update_crc(crc, self.padding());
        }
        self.header[..4].copy_from_slice(&(!crc).to_le_bytes());
        #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
        {
            self.crc_cycles += tsc().saturating_sub(begin);
        }
    }

    fn parts(&self) -> [&[u8]; 3] {
        [&self.header, &self.payload, self.padding()]
    }
}

// Transfer boundaries need not coincide with record or fragment boundaries.
// The producer holds only resident kernel slices, even on a short transfer.
fn write_records(dev: &dyn Device, start: usize, records: &[Record]) -> KResult<()> {
    let Some(first) = records.first() else {
        return Ok(());
    };
    let len = records.iter().map(Record::len).sum();
    let mut parts = records.iter().flat_map(Record::parts);
    let mut src: &[u8] = &[];
    let written = dev.write_gather_at(start + first.pos(), len, &mut |mut dst| {
        while !dst.is_empty() {
            if src.is_empty() {
                src = parts.next().expect("journal record length");
                continue;
            }
            let n = src.len().min(dst.len());
            dst[..n].copy_from_slice(&src[..n]);
            src = &src[n..];
            dst = &mut dst[n..];
        }
    })?;
    if written != len {
        return Err(Errno::EIO);
    }
    Ok(())
}

/// Only xtask disks explicitly reserve their tail for a redo log. Older
/// Linux images have no label, but have an exact NEOTAR01 + ustar layout.
pub(crate) fn journal_start(dev: &dyn Device, container_end: usize) -> KResult<Option<usize>> {
    let Some(start) = dev.capacity().and_then(|n| n.checked_sub(JOURNAL_SIZE)) else {
        return Ok(None);
    };
    if start % SECTOR != 0 || start.saturating_sub(container_end) < SECTOR {
        return Ok(None);
    }
    let mut block = [0; SECTOR];
    read(dev, start - SECTOR, &mut block)?;
    if &block[..8] != b"NEOLOG01" {
        read(dev, container_end, &mut block)?;
        let len = word(&block, 8) as usize;
        if &block[..8] != b"NEOTAR01"
            || !(2 * SECTOR..=64 << 20).contains(&len)
            || len % SECTOR != 0
            || start - container_end != SECTOR + len
        {
            return Ok(None);
        }
        read(dev, container_end + SECTOR, &mut block)?;
        if &block[257..262] != b"ustar" {
            return Ok(None);
        }
    }
    Ok(Some(start))
}

impl Journal {
    // Count only record sectors. The two header slots can never be used
    // for records. Include reservations for pages without a disk address.
    fn info(&self) -> FsInfo {
        let active = window(&self.held);
        let free = (JOURNAL_SIZE
            - START
            - self.held.len()
            - (self.end - active.start)
            - self.cache.reserved)
            / SECTOR;
        FsInfo {
            magic: 0,
            bsize: SECTOR,
            frsize: SECTOR,
            blocks: (JOURNAL_SIZE - START) / SECTOR,
            bfree: free,
            bavail: if self.phase == Phase::Failed {
                0
            } else {
                self.remaining() / SECTOR
            },
            files: 0,
            ffree: 0,
            namemax: 255,
        }
    }

    fn open(dev: &dyn Device, container_end: usize, xid: u64) -> KResult<Option<Self>> {
        let Some(start) = journal_start(dev, container_end)? else {
            return Ok(None);
        };
        let mut block = [0; SECTOR];
        let mut best: Option<(usize, usize, Range<usize>)> = None;
        let mut previous = false;
        let mut virgin = false;
        let mut stale_prepare = false;
        for slot in 0..2 {
            read(dev, start + SECTOR * slot, &mut block)?;
            if block == [0; SECTOR] {
                // The very first append writes slot 0. A torn first write
                // leaves the initial empty state in slot 1.
                virgin |= slot == 1;
                continue;
            }
            if !valid(&block) {
                continue;
            }
            let base = match &block[8..16] {
                b"NEOCMT01" => 0,
                b"NEOCMT02" | b"NEOCMT03" | b"NEOPRE03" => word(&block, 24),
                _ => return Err(Errno::EIO),
            };
            let end = word(&block, 16) as usize;
            let held = match &block[8..16] {
                b"NEOCMT03" | b"NEOPRE03" => word(&block, 32) as usize..word(&block, 40) as usize,
                _ => START..START,
            };
            if held.start < START
                || held.start > held.end
                || held.end > JOURNAL_SIZE
                || held.start % SECTOR != 0
                || held.end % SECTOR != 0
                || (held.is_empty() && held.start != START)
            {
                return Err(Errno::EIO);
            }
            let active = window(&held);
            if &block[8..16] == PREPARED
                && word(&block, 48) == xid
                && base == xid.checked_add(1).ok_or(Errno::EIO)?.max(2)
            {
                // NXSB did not switch. The other header still covers both
                // generations. Overwrite this prepare before a later switch.
                stale_prepare = true;
                continue;
            }
            if !(active.start..=active.end).contains(&end) || end % SECTOR != 0 || base > xid {
                // A newer commit may already have reused sectors from this
                // generation. Never apply it to an older APFS snapshot.
                return Err(Errno::EIO);
            }
            if base < xid {
                // The APFS commit reached disk before the journal reset.
                previous = true;
            } else if best.as_ref().is_none_or(|(prev, _, _)| end > *prev) {
                best = Some((end, 1 - slot, held));
            }
        }
        let (end, next_slot, held) = match best {
            Some(best) => best,
            None if !stale_prepare && (virgin || previous) => (START, 0, START..START),
            None => return Err(Errno::EIO),
        };
        Ok(Some(Self {
            start,
            end,
            activity: pressure::Activity::new(end != START || !held.is_empty()),
            held,
            stale_prepare,
            pending: Vec::new(),
            cache: writeback::Cache::default(),
            next_slot,
            xid,
            phase: Phase::Published,
            #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
            stats: CommitStats::default(),
        }))
    }

    pub(super) fn fail(&mut self) {
        self.phase = Phase::Failed;
    }

    fn publish(&mut self, dev: &dyn Device, end: usize) -> KResult<()> {
        // All body requests have completed. The checkpoint reset is the
        // only publication without a body, after the NXSB's own barrier.
        #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
        let polls = status_polls();
        if self.phase == Phase::Staged {
            #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
            let begin = tsc();
            dev.sync()?;
            #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
            {
                self.stats.first_barrier(tsc().saturating_sub(begin));
            }
            self.phase = Phase::RecordsDurable;
        } else if self.phase != Phase::Published || end != window(&self.held).start {
            return Err(Errno::EIO);
        }
        let commit = header(self.xid, &self.held, end, None);
        if dev.write_buf_at(self.start + self.next_slot * SECTOR, &commit)? != SECTOR {
            return Err(Errno::EIO);
        }
        self.phase = Phase::HeaderWritten;
        #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
        let begin = tsc();
        dev.sync()?;
        #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
        if end != START {
            self.stats
                .published(self.xid, end, polls, tsc().saturating_sub(begin));
        }
        self.phase = Phase::Published;
        self.next_slot ^= 1;
        self.stale_prepare = false;
        self.end = end;
        Ok(())
    }

    pub(super) fn dirty(&self) -> bool {
        !self.held.is_empty() || self.end != START || self.cache.reserved != 0
    }

    pub(super) fn cursor(&self) -> usize {
        self.end
    }

    pub(super) fn retiring(&self) -> [Range<usize>; 2] {
        [
            self.start + self.held.start..self.start + self.held.end,
            self.start + window(&self.held).start..self.start + self.end,
        ]
    }

    pub(super) fn remaining(&self) -> usize {
        window(&self.held).end - self.end - self.cache.reserved
    }

    /// Before switching NXSB, make both outcomes recoverable. The last
    /// published header names the full log for the old NXSB. A prepared
    /// header in the alternate slot names just the suffix for the new one.
    pub(super) fn prepare(
        &mut self,
        dev: &dyn Device,
        cut: usize,
        xid: u64,
    ) -> KResult<Range<usize>> {
        if self.phase != Phase::Published
            || !self.pending.is_empty()
            || !(window(&self.held).start..=self.end).contains(&cut)
            || xid != self.xid.checked_add(1).ok_or(Errno::EIO)?.max(2)
        {
            return Err(Errno::EIO);
        }
        let held = if cut == self.end {
            START..START
        } else {
            cut..self.end
        };
        if !held.is_empty() || self.stale_prepare {
            let prepared = header(xid, &held, window(&held).start, Some(self.xid));
            if !matches!(
                dev.write_buf_at(self.start + self.next_slot * SECTOR, &prepared),
                Ok(SECTOR)
            ) || dev.sync().is_err()
            {
                self.fail();
                return Err(Errno::EIO);
            }
            self.next_slot ^= 1;
        }
        Ok(self.start + held.start..self.start + held.end)
    }

    pub(super) fn switch(&mut self, suffix: &Range<usize>) {
        self.held = suffix.start - self.start..suffix.end - self.start;
        self.end = window(&self.held).start;
        self.activity = pressure::Activity::new(!self.held.is_empty());
    }

    /// Only call after flushing the new native checkpoint and switching all
    /// references off the retired log. Never erase the tail to reclaim it.
    pub(super) fn checkpointed(&mut self, dev: &dyn Device, xid: u64) -> KResult<()> {
        if self.phase != Phase::Published || !self.pending.is_empty() || xid <= self.xid {
            return Err(Errno::EIO);
        }
        self.xid = xid;
        // With both headers reset we can reuse the first record without
        // leaving a fallback header pointing at overwritten data.
        for _ in 0..2 {
            if self.publish(dev, window(&self.held).start).is_err() {
                self.fail();
                return Err(Errno::EIO);
            }
        }
        Ok(())
    }

    pub(super) fn append(&mut self, dev: &dyn Device, record: Record) -> KResult<usize> {
        self.append_batch(dev, [record])
    }

    // A create and its owner must enter the recoverable prefix together.
    fn append_batch<const N: usize>(
        &mut self,
        dev: &dyn Device,
        records: [Record; N],
    ) -> KResult<usize> {
        if self.phase == Phase::Failed {
            return Err(Errno::EIO);
        }
        let len = records.iter().map(Record::len).sum::<usize>();
        if len > self.remaining() {
            return Err(Errno::ENOSPC);
        }
        let user_change = records
            .iter()
            .any(|r| !matches!(r.header[4], WRITE | RESERVE_CNID));
        let mut end = self.end;
        let physical = self.start + end + HEADER;
        let first = self.pending.first().map_or(end, Record::pos);
        let before = self.pending.len();
        self.pending.try_reserve(N).map_err(|_| Errno::ENOSPC)?;
        for mut record in records {
            record.finalize(end);
            end += record.len();
            self.pending.push(record);
        }
        if end - first >= BATCH {
            // Earlier buffered bytes remain readable after a failed transfer.
            if let Err(err) = self.stage(dev, &[]) {
                self.pending.truncate(before);
                return Err(err);
            }
            self.pending.clear();
        }
        self.end = end;
        if user_change {
            self.note_mutation();
        }
        Ok(physical)
    }

    pub(super) fn flush(&mut self, dev: &dyn Device) -> KResult<()> {
        self.drain_pages(dev)?;
        self.flush_with(dev, &mut [])
    }

    /// Wait for all body DMA before releasing any pending snapshots.
    /// A device can stage multiple transfers without intervening flushes.
    fn stage(&mut self, dev: &dyn Device, frames: &[Record]) -> KResult<()> {
        #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
        let polls = status_polls();
        let result = write_records(dev, self.start, &self.pending).and_then(|()| {
            frames.iter().try_for_each(|record| {
                write_records(dev, self.start, core::slice::from_ref(record))
            })
        });
        match result {
            Ok(()) => {
                #[cfg(all(target_os = "none", feature = "apfs_io_stats"))]
                self.stats.staged(polls, &self.pending, frames);
                self.phase = Phase::Staged;
                Ok(())
            }
            // No commit header has been issued. Retry the same suffix.
            Err(Errno::ENOSPC) => Err(Errno::ENOSPC),
            Err(_) => {
                self.fail();
                Err(Errno::EIO)
            }
        }
    }

    /// One publication covers already staged batches, the remaining
    /// memory suffix and any direct writes. Direct callers update their
    /// inode only after the second barrier succeeds.
    fn flush_with(&mut self, dev: &dyn Device, frames: &mut [Record]) -> KResult<()> {
        if self.phase == Phase::Failed {
            return Err(Errno::EIO);
        }
        let mut end = self.end;
        if !self.pending.is_empty() || !frames.is_empty() {
            for record in frames.iter_mut() {
                record.finalize(end);
                end += record.len();
            }
            if end > window(&self.held).end {
                return Err(Errno::ENOSPC);
            }
            self.stage(dev, frames)?;
        } else if self.phase == Phase::Published {
            return Ok(());
        }
        if self.publish(dev, end).is_err() {
            // The last flush may have reached disk. Never recycle this
            // suffix before recovery selects the durable header.
            self.fail();
            return Err(Errno::EIO);
        }
        self.pending.clear();
        Ok(())
    }

    fn replay(
        &self,
        dev: &dyn Device,
        mut apply: impl FnMut(u8, u64, u64, usize, &[u8]) -> KResult<()>,
    ) -> KResult<()> {
        let mut record = vec![0; SECTOR];
        for run in [self.held.clone(), window(&self.held).start..self.end] {
            let mut pos = run.start;
            while pos < run.end {
                read(dev, self.start + pos, &mut record[..SECTOR])?;
                let size = word(&record, 24) as usize;
                if size > MAX_RECORD || word(&record, 32) != pos as u64 {
                    return Err(Errno::EIO);
                }
                let len = (HEADER + size).next_multiple_of(SECTOR);
                if len > run.end - pos {
                    return Err(Errno::EIO);
                }
                record.resize(len, 0);
                if len > SECTOR {
                    read(dev, self.start + pos + SECTOR, &mut record[SECTOR..])?;
                }
                if !valid(&record) {
                    return Err(Errno::EIO);
                }
                apply(
                    record[4],
                    word(&record, 8),
                    word(&record, 16),
                    self.start + pos + HEADER,
                    &record[HEADER..HEADER + size],
                )
                .map_err(|_| Errno::EIO)?;
                pos += len;
            }
        }
        Ok(())
    }
}

impl AppleFileSystemInode {
    /// A published journal may still contain replayable records. Only
    /// unpublished work needs a barrier or a scheduling handoff. The shared
    /// guard serializes this check with reservations, staging and failures.
    pub fn sync_is_complete(&self) -> bool {
        self.apfs.journal.read().as_ref().is_some_and(|log| {
            log.phase == Phase::Published && log.pending.is_empty() && log.cache.reserved == 0
        })
    }

    /// Keep individual frames readable by earlier kernels. Including each
    /// header in the 1 MiB limit fits one full frame in one AHCI request.
    pub fn write_direct_at(&self, offset: usize, buf: &[u8]) -> KResult<usize> {
        let data = self.data.as_ref().ok_or(Errno::EISDIR)?;
        if buf.is_empty() || !cfg!(feature = "apfs_write") || self.apfs.journal.read().is_none() {
            return self.write(offset, buf, false);
        }
        let buf = &buf[..buf.len().min(4 * MAX_RECORD)];
        offset.checked_add(buf.len()).ok_or(Errno::EINVAL)?;
        // Copy once, before locking. A source page fault can re-enter this
        // inode. No user memory is referenced while the device is active.
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(buf.len().div_ceil(MAX_RECORD - HEADER))
            .map_err(|_| Errno::ENOSPC)?;
        let mut logical = offset;
        for chunk in buf.chunks(MAX_RECORD - HEADER) {
            frames.push(Record::new(WRITE, self.id, logical as u64, chunk)?);
            logical += chunk.len();
        }
        self.apfs.before_mutation()?;
        let transaction = self.apfs.transaction.write();
        let inode = self.inode_inner.read();
        if inode.nchildren_or_link == 0 {
            // An unlinked open file has no persistent name to replay.
            drop(inode);
            drop(transaction);
            return self.write(offset, buf, false);
        }
        let mut guard = self.apfs.journal.write();
        let log = guard.as_mut().ok_or(Errno::EIO)?;
        // Order all earlier writes before the direct publication, including
        // dirty pages of this inode. Share the direct write's barrier pair.
        log.drain_pages(&*self.apfs.device)?;
        let mut data = data.write();
        let mut physical = log.start + log.end + HEADER;
        log.flush_with(&*self.apfs.device, &mut frames)?;
        log.note_mutation();
        for record in &frames {
            data.map_range(
                word(&record.header, 16) as usize,
                physical,
                record.payload.len(),
            )
            .map_err(super::data_error)?;
            physical += record.len();
        }
        self.apfs.changed(&[self.id]);
        Ok(buf.len())
    }
}

pub(super) fn attributes(uid: u32, gid: u32, mtime: u64, ctime: u64, atime: u64) -> [u8; 32] {
    let mut data = [0; 32];
    data[..4].copy_from_slice(&uid.to_le_bytes());
    data[4..8].copy_from_slice(&gid.to_le_bytes());
    data[8..16].copy_from_slice(&mtime.to_le_bytes());
    data[16..24].copy_from_slice(&ctime.to_le_bytes());
    data[24..].copy_from_slice(&atime.to_le_bytes());
    data
}

fn restore_attributes(inode: &mut super::JInodeVal, mode: u16, data: &[u8]) {
    inode.mode = mode;
    inode.owner = word(data, 0) as u32;
    inode.group = (word(data, 0) >> 32) as u32;
    inode.mod_time = word(data, 8);
    inode.change_time = word(data, 16);
    if data.len() == 32 {
        inode.access_time = word(data, 24);
    }
}

impl AppleFileSystem {
    /// Snapshot the reservation without flushing the log or scanning the disk.
    pub fn journal_info(&self) -> Option<FsInfo> {
        self.journal.read().as_ref().map(Journal::info)
    }

    pub fn recover(&self, container_end: usize) -> KResult<()> {
        if !cfg!(feature = "apfs_write") {
            return Ok(());
        }
        let xid = if self.has_native_checkpoint() {
            self.superblock.read().nx_o.o_xid
        } else {
            0
        };
        let Some(journal) = Journal::open(&*self.device, container_end, xid)? else {
            kinfo!("No NeoOS journal region. Changes are volatile.");
            return Ok(());
        };
        let root = self.root_inode();
        let volume = &root
            .downcast_ref::<AppleFileSystemInode>()
            .ok_or(Errno::EINVAL)?
            .volumn;
        let inode = |id, ty: DrecFlags| -> KResult<Arc<dyn Inode>> {
            Ok(self
                .get_inode(&JDrecVal::new(id, 0, ty.bits()), &volume.name)
                .map_err(|_| Errno::EIO)?)
        };
        // Attach only after replay, so importing the base image and applying
        // committed records cannot recursively append to the log.
        journal.replay(&*self.device, |op, id, arg, physical, data| {
            let file = || inode(id, DrecFlags::DT_REG);
            let dir = || inode(id, DrecFlags::DT_DIR);
            let name = || core::str::from_utf8(data).map_err(|_| Errno::EINVAL);
            match op {
                RESERVE_CNID if id >= 16 && id < super::meta::OBJ_ID_MASK && data.is_empty() => {
                    volume.occupied_inode_numbers.write().insert(id);
                }
                CREATE | MKDIR | MKFIFO | MKSOCK => {
                    let ty = match op {
                        CREATE => FileType::File,
                        MKFIFO => FileType::NamedPipe,
                        MKSOCK => FileType::Socket,
                        _ => FileType::Dir,
                    };
                    dir()?.create(name()?, Create::root(ty, arg as u16))?;
                }
                SYMLINK => {
                    let (entry, target) = name()?.split_once('\0').ok_or(Errno::EINVAL)?;
                    dir()?.create(
                        entry,
                        Create::symlink(target, arg as u32, (arg >> 32) as u32),
                    )?;
                }
                WRITE => AppleFileSystemInode::map_disk_range(
                    &file()?,
                    arg as usize,
                    physical,
                    data.len(),
                )?,
                FILE_ATTR | DIR_ATTR | FIFO_ATTR | SOCKET_ATTR | SYMLINK_ATTR
                    if matches!(data.len(), 24 | 32) =>
                {
                    let node = match op {
                        FILE_ATTR => file()?,
                        FIFO_ATTR => inode(id, DrecFlags::DT_FIFO)?,
                        SOCKET_ATTR => inode(id, DrecFlags::DT_SOCK)?,
                        SYMLINK_ATTR => inode(id, DrecFlags::DT_LNK)?,
                        _ => dir()?,
                    };
                    // Replay restores the exact recorded ctime. A replayed
                    // create was assigned the current boot's clock.
                    let node = node
                        .downcast_ref::<AppleFileSystemInode>()
                        .ok_or(Errno::EIO)?;
                    let mut inode = node.inode_inner.write();
                    restore_attributes(&mut inode, arg as u16, data);
                    self.changed(&[id]);
                }
                RESIZE => file()?.resize(arg as usize)?,
                LINK => {
                    // The link record stores the source inode number. Its
                    // symlink target is already in the catalog at replay.
                    let kind = if volume.fs_map.read().symlinks.contains_key(&arg) {
                        DrecFlags::DT_LNK
                    } else {
                        DrecFlags::DT_REG
                    };
                    dir()?.link(name()?, &inode(arg, kind)?)?;
                }
                UNLINK => dir()?.unlink(name()?)?,
                MOVE => {
                    let (from, to) = name()?.split_once('\0').ok_or(Errno::EINVAL)?;
                    dir()?.rename(from, &inode(arg, DrecFlags::DT_DIR)?, to)?;
                }
                _ => return Err(Errno::EINVAL),
            }
            Ok(())
        })?;
        kinfo!(
            "NeoOS journal replayed {} bytes on checkpoint {}",
            journal.held.len() + (journal.end - window(&journal.held).start),
            xid
        );
        *self.journal.write() = Some(journal);
        Ok(())
    }

    // Each mapped range is contained in one record, hence entirely
    // durable or entirely in the suffix. The caller pins the generation.
    pub(super) fn read_pending(&self, pos: usize, dst: &mut [u8]) -> bool {
        let guard = self.journal.read();
        let Some(log) = guard.as_ref() else {
            return false;
        };
        let Some(relative) = pos.checked_sub(log.start + HEADER) else {
            return false;
        };
        let n = log
            .pending
            .partition_point(|record| record.pos() <= relative);
        let Some(record) = log.pending[..n].last() else {
            return false;
        };
        let offset = relative - record.pos();
        let Some(bytes) = record
            .payload
            .get(offset..)
            .and_then(|payload| payload.get(..dst.len()))
        else {
            return false;
        };
        dst.copy_from_slice(bytes);
        true
    }

    pub(super) fn sync_journal(&self) -> KResult<()> {
        use core::sync::atomic::Ordering;
        let _freeze = self.transaction.write();
        if let Some(log) = self.journal.write().as_mut() {
            return log.flush(&*self.device);
        }
        if self.modified.load(Ordering::Acquire) {
            return Err(Errno::EOPNOTSUPP);
        }
        self.device.sync().map_err(|_| Errno::EIO)
    }

    /// Called from the scheduler loop, never from the timer interrupt.
    /// Leave a busy filesystem for the next tick.
    pub fn try_writeback(&self) -> bool {
        let Some(_freeze) = self.transaction.try_write() else {
            return false;
        };
        use core::sync::atomic::Ordering;
        let _ = self
            .checkpoint_delay
            .try_update(Ordering::AcqRel, Ordering::Acquire, |ticks| {
                ticks.checked_sub(1)
            });
        if let Some(log) = self
            .journal
            .write()
            .as_mut()
            .filter(|log| log.phase != Phase::Failed)
        {
            if let Err(Errno::EIO) = log.flush(&*self.device) {
                kinfo!("APFS journal writeback failed, remount required");
            } else if self.device.supports_checkpoints()
                && log.pressure() != Pressure::Normal
                && !self
                    .defer_checkpoint
                    .load(core::sync::atomic::Ordering::Acquire)
            {
                self.queue_checkpoint(log.pressure() >= Pressure::Urgent);
            }
        }
        true
    }

    pub(super) fn record_create(
        &self,
        op: u8,
        parent: u64,
        id: u64,
        name: &str,
        attrs: Create<'_>,
        now: u64,
    ) -> KResult<()> {
        let mut journal = self.journal.write();
        let Some(log) = journal.as_mut() else {
            return Ok(());
        };
        let owner = u64::from(attrs.uid) | (u64::from(attrs.gid) << 32);
        if let Some(target) = attrs.target {
            let payload = alloc::format!("{name}\0{target}");
            log.append(
                &*self.device,
                Record::new(SYMLINK, parent, owner, payload.as_bytes())?,
            )?;
        } else {
            let mode = u64::from(attrs.mode);
            let create = Record::new(op, parent, mode, name.as_bytes())?;
            if owner == 0 && attrs.time.is_none() {
                log.append(&*self.device, create)?;
            } else {
                let attr = match op {
                    MKDIR => DIR_ATTR,
                    MKFIFO => FIFO_ATTR,
                    MKSOCK => SOCKET_ATTR,
                    _ => FILE_ATTR,
                };
                let data = attributes(attrs.uid, attrs.gid, now, now, now);
                let set = Record::new(attr, id, mode, &data)?;
                log.append_batch(&*self.device, [create, set])?;
            }
        }
        Ok(())
    }

    pub(super) fn record(&self, op: u8, id: u64, arg: u64, data: &[u8]) -> KResult<()> {
        if let Some(log) = self.journal.write().as_mut() {
            log.append(&*self.device, Record::new(op, id, arg, data)?)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "journal_tests.rs"]
mod tests;
