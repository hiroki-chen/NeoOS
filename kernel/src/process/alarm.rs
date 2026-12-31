//! Per-process ITIMER_REAL. A timer survives exec, starts disarmed in a
//! forked child and never keeps an exited process alive.
use super::Process;
use crate::{
    arch::interrupt::timer::tick_microsecond,
    signal::{send_signal_locked, SigInfo, Signal},
    sync::mutex::SpinLockNoInterrupt as Mutex,
};
use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};

#[derive(Clone, Copy)]
pub struct Timer {
    deadline: u64,
    interval: u64,
}

// One queue entry per armed process. The key is (monotonic microseconds, PID).
type Queue = BTreeMap<(u64, u64), Weak<Mutex<Process>>>;
static TIMERS: Mutex<Queue> = Mutex::new(BTreeMap::new());

fn now() -> u64 {
    tick_microsecond().as_micros() as u64
}

pub fn cancel(p: &mut Process) {
    if let Some(timer) = p.real_timer.take() {
        TIMERS.lock().remove(&(timer.deadline, p.process_id));
    }
}

/// Get the old (interval, remaining) and optionally replace the timer.
pub fn exchange(owner: &Arc<Mutex<Process>>, new: Option<(u64, u64)>) -> (u64, u64) {
    let mut p = owner.lock();
    let now = now();
    let old = p.real_timer.map_or((0, 0), |t| {
        (t.interval, t.deadline.saturating_sub(now).max(1))
    });
    if let Some((interval, value)) = new {
        cancel(&mut p);
        if value != 0 {
            let deadline = now.saturating_add(value);
            p.real_timer = Some(Timer { deadline, interval });
            TIMERS
                .lock()
                .insert((deadline, p.process_id), Arc::downgrade(owner));
        }
    }
    old
}

/// Run outside the IRQ handler so signal delivery can safely wake a
/// blocked syscall. Release the queue before taking any process lock.
pub fn service() {
    super::posix_timer::service();
    let now = now();
    loop {
        let ((deadline, pid), weak) = {
            let mut timers = TIMERS.lock();
            if timers
                .first_key_value()
                .is_none_or(|(&(end, _), _)| end > now)
            {
                break;
            }
            timers.pop_first().unwrap()
        };
        let Some(owner) = weak.upgrade() else {
            continue;
        };
        let mut p = owner.lock();
        let Some(timer) = p.real_timer.filter(|t| t.deadline == deadline) else {
            // Disarmed or replaced while waiting for the process lock.
            continue;
        };
        if timer.interval == 0 {
            p.real_timer = None;
        } else {
            // Skip missed intervals without drift or a burst of signals.
            let delay = timer.interval - (now - deadline) % timer.interval;
            let next = now.saturating_add(delay);
            p.real_timer = Some(Timer {
                deadline: next,
                ..timer
            });
            TIMERS.lock().insert((next, pid), weak);
        }
        const SI_KERNEL: i32 = 128;
        send_signal_locked(&mut p, -1, SigInfo::new(Signal::SIGALRM as i32, SI_KERNEL));
    }
}
