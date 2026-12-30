//! Optional per-publication measurements. Serial output can take longer
//! than a flush. Buffer the samples and print them outside the transaction
//! lock on filesystem-wide sync, never on the file fsync path.
use super::{AppleFileSystem, Record, WRITE};
use crate::arch::cpu::tsc_duration;
use crate::{function, kinfo};
use alloc::collections::VecDeque;

const LIMIT: usize = 128;

pub(super) fn status_polls() -> u64 {
    crate::drivers::block::STATUS_POLLS.load(core::sync::atomic::Ordering::Relaxed)
}

#[derive(Default)]
struct Sample {
    xid: u64,
    end: usize,
    batches: usize,
    writes: usize,
    bytes: usize,
    crc_cycles: u64,
    polls: u64,
    first_flush: u64,
    second_flush: u64,
}

#[derive(Default)]
pub(super) struct CommitStats {
    current: Sample,
    completed: VecDeque<Sample>,
    lost: usize,
}

impl CommitStats {
    pub(super) fn staged(&mut self, polls: u64, pending: &[Record], frames: &[Record]) {
        let sample = &mut self.current;
        sample.polls += status_polls().wrapping_sub(polls);
        sample.batches += 1;
        for record in pending.iter().chain(frames) {
            sample.crc_cycles += record.crc_cycles;
            if record.header[4] == WRITE {
                sample.writes += 1;
                sample.bytes += record.payload.len();
            }
        }
    }

    pub(super) fn first_barrier(&mut self, cycles: u64) {
        self.current.first_flush = cycles;
    }

    pub(super) fn published(&mut self, xid: u64, end: usize, polls: u64, cycles: u64) {
        let mut sample = core::mem::take(&mut self.current);
        sample.xid = xid;
        sample.end = end;
        sample.polls += status_polls().wrapping_sub(polls);
        sample.second_flush = cycles;
        if self.completed.len() == LIMIT {
            self.completed.pop_front();
            self.lost += 1;
        }
        if self.completed.try_reserve(1).is_err() {
            self.lost += 1;
            return;
        }
        self.completed.push_back(sample);
    }
}

impl AppleFileSystem {
    pub(in super::super) fn report_io_stats(&self) {
        let (samples, lost) = {
            let mut guard = self.journal.write();
            let Some(log) = guard.as_mut() else { return };
            (
                core::mem::take(&mut log.stats.completed),
                core::mem::take(&mut log.stats.lost),
            )
        };
        if lost > 0 {
            kinfo!("APFS_IO_LOST {}", lost);
        }
        for s in samples {
            kinfo!(
                "APFS_IO xid={} end={} batches={} writes={} bytes={} crc_us={} flush1_us={} flush2_us={} polls={}",
                s.xid, s.end, s.batches, s.writes, s.bytes,
                tsc_duration(s.crc_cycles).as_micros(),
                tsc_duration(s.first_flush).as_micros(),
                tsc_duration(s.second_flush).as_micros(),
                s.polls
            );
        }
    }
}
