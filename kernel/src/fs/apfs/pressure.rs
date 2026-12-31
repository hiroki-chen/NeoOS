//! Trigger reclamation by backlog, age and time since the last writer.
//! The scheduler services writeback every 25 ticks (about 250 ms).
use super::{window, Journal, Phase, MAX_RECORD};

const BACKLOG: usize = 128 * 1024 * 1024;
const AGE: usize = 500;
const QUIET: usize = 100;

fn ticks() -> usize {
    #[cfg(target_os = "none")]
    {
        use crate::arch::interrupt::timer::MONOTONIC_TICK;
        MONOTONIC_TICK.load(core::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(target_os = "none"))]
    {
        use std::{sync::OnceLock, time::Instant};
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        (EPOCH.get_or_init(Instant::now).elapsed().as_millis() / 10) as usize
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Debug, Clone, Copy)]
pub(in super::super) enum Pressure {
    Normal,
    Background,
    Urgent,
    Throttle,
}

pub(super) struct Activity {
    oldest: Option<usize>,
    last: usize,
}

impl Activity {
    pub(super) fn new(dirty: bool) -> Self {
        let now = ticks();
        Self {
            oldest: dirty.then_some(now),
            last: now,
        }
    }

    fn note(&mut self, now: usize) {
        self.oldest.get_or_insert(now);
        self.last = now;
    }

    fn pressure(&self, now: usize, capacity: usize, remaining: usize) -> Pressure {
        let used = capacity - remaining;
        if used == 0 {
            return Pressure::Normal;
        }
        if used * 100 >= capacity * 85 || remaining < 8 * MAX_RECORD {
            return Pressure::Throttle;
        }
        if used * 2 >= capacity {
            return Pressure::Urgent;
        }
        if used >= BACKLOG
            || self.oldest.is_some_and(|first| {
                now.wrapping_sub(first) >= AGE || now.wrapping_sub(self.last) >= QUIET
            })
        {
            return Pressure::Background;
        }
        Pressure::Normal
    }
}

impl Journal {
    pub(super) fn note_mutation(&mut self) {
        self.activity.note(ticks());
    }

    pub(in super::super) fn pressure(&self) -> Pressure {
        if self.phase == Phase::Failed || !self.dirty() {
            return Pressure::Normal;
        }
        // Include the retained suffix. It cannot be reclaimed by advancing
        // the append cursor, even when the active range is still empty.
        let capacity = self.held.len() + window(&self.held).len();
        self.activity.pressure(ticks(), capacity, self.remaining())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pressure_tracks_idle_age_and_capacity_including_small_windows() {
        let mut age = Activity {
            oldest: None,
            last: 0,
        };
        let capacity = 1 << 30;
        let depth = |n| capacity - n;
        age.note(10);
        assert_eq!(age.pressure(109, capacity, depth(1)), Pressure::Normal);
        assert_eq!(age.pressure(110, capacity, depth(1)), Pressure::Background);
        age.note(509);
        assert_eq!(age.pressure(509, capacity, depth(1)), Pressure::Normal);
        assert_eq!(age.pressure(510, capacity, depth(1)), Pressure::Background);
        assert_eq!(age.pressure(510, capacity, capacity), Pressure::Normal);
        assert_eq!(
            age.pressure(509, capacity, depth(BACKLOG)),
            Pressure::Background
        );
        assert_eq!(age.pressure(509, capacity, capacity / 2), Pressure::Urgent);
        assert_eq!(
            age.pressure(509, capacity, capacity * 15 / 100),
            Pressure::Throttle
        );
        assert_eq!(age.pressure(509, 12 << 20, 7 << 20), Pressure::Throttle);
    }
}
