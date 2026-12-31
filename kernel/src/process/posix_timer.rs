//! POSIX timers belong to the process, but unlike ITIMER_REAL do not survive exec.
//! Queue keys use monotonic nanoseconds. Signed deadlines also represent absolute
//! realtime expirations before boot, without losing the phase of periodic timers.
use super::{thread::Thread, Process};
use crate::{
    arch::interrupt::timer::monotonic,
    error::{Errno, KResult},
    signal::{send_signal_locked, SigInfo, Signal, SI_TIMER},
    sync::mutex::SpinLockNoInterrupt as Mutex,
    syscall::{
        write_user_record, SYS_TIMER_CREATE, SYS_TIMER_DELETE, SYS_TIMER_GETOVERRUN,
        SYS_TIMER_GETTIME, SYS_TIMER_SETTIME,
    },
};
use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};

const NS: i128 = 1_000_000_000;
type Queue = BTreeMap<(i128, u64, i32), Weak<Mutex<Process>>>;
static QUEUE: Mutex<Queue> = Mutex::new(BTreeMap::new());

#[derive(Default)]
pub struct Timers {
    items: BTreeMap<i32, Timer>,
    next: i32,
}

struct Timer {
    realtime: bool,
    signo: i32,
    dest: i64,
    value: u64,
    deadline: Option<i128>,
    interval: i128,
    overrun: u32,
}

impl Timers {
    pub fn delivered(&mut self, id: i32, overrun: u32) {
        if let Some(t) = self.items.get_mut(&id) {
            t.overrun = overrun;
        }
    }
}

pub fn cancel_all(p: &mut Process) {
    let mut q = QUEUE.lock();
    for (&id, t) in &p.timers.items {
        if let Some(d) = t.deadline {
            q.remove(&(d, p.process_id, id));
        }
    }
    drop(q);
    p.timers = Timers::default();
    p.sig_queue.retain(|(s, _)| s.code != SI_TIMER);
}

fn now() -> i128 {
    monotonic().as_nanos() as i128
}

fn create(thread: &Thread, clock: i32, event: u64, out: u64) -> KResult<usize> {
    if !matches!(clock, 0 | 1 | 7) {
        return Err(Errno::EINVAL);
    }
    let (mut value, signo, dest) = if event == 0 {
        (0, Signal::SIGALRM as i32, -1)
    } else {
        // x86-64 sigevent: sigval, signo, notify, then the thread-id union.
        let bytes = thread.vm().lock().get_slice::<u8>(event, 20)?;
        let value = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
        let signo = i32::from_ne_bytes(bytes[8..12].try_into().unwrap());
        let notify = i32::from_ne_bytes(bytes[12..16].try_into().unwrap());
        let tid = i32::from_ne_bytes(bytes[16..20].try_into().unwrap());
        match notify {
            1 => (value, 0, -1), // SIGEV_NONE
            0 if (1..=64).contains(&signo) => (value, signo, -1),
            4 if (1..=64).contains(&signo) && tid > 0 => (value, signo, tid as i64),
            _ => return Err(Errno::EINVAL),
        }
    };
    let mut p = thread.parent.lock();
    if dest != -1 && !p.threads.contains(&(dest as u64)) {
        return Err(Errno::EINVAL);
    }
    let timers = &mut p.timers;
    if timers.items.len() >= 1024 {
        return Err(Errno::EAGAIN);
    }
    while timers.items.contains_key(&timers.next) {
        timers.next = timers.next.wrapping_add(1) & i32::MAX;
    }
    let id = timers.next;
    write_user_record(thread, out, id)?;
    timers.next = id.wrapping_add(1) & i32::MAX;
    if event == 0 {
        value = id as u64;
    }
    timers.items.insert(
        id,
        Timer {
            realtime: clock == 0,
            signo,
            dest,
            value,
            deadline: None,
            interval: 0,
            overrun: 0,
        },
    );
    Ok(0)
}

fn timespec(words: &[i64]) -> KResult<i128> {
    if words[0] < 0 || !(0..NS as i64).contains(&words[1]) {
        return Err(Errno::EINVAL);
    }
    Ok(words[0] as i128 * NS + words[1] as i128)
}

pub fn syscall(thread: &Thread, op: u64, r: [u64; 6]) -> KResult<usize> {
    let id = r[0] as i32;
    if op == SYS_TIMER_CREATE {
        return create(thread, id, r[1], r[2]);
    }
    let new = if op == SYS_TIMER_SETTIME {
        if r[1] as u32 & !1 != 0 {
            return Err(Errno::EINVAL);
        }
        let ts = thread.vm().lock().get_slice::<i64>(r[2], 4)?;
        Some((timespec(ts)?, timespec(&ts[2..])?))
    } else {
        None
    };
    let mut p = thread.parent.lock();
    let pid = p.process_id;
    let t = p.timers.items.get_mut(&id).ok_or(Errno::EINVAL)?;
    match op {
        SYS_TIMER_GETOVERRUN => return Ok(t.overrun as usize),
        SYS_TIMER_DELETE => {
            if let Some(d) = t.deadline {
                QUEUE.lock().remove(&(d, pid, id));
            }
            p.timers.items.remove(&id);
            p.sig_queue
                .retain(|(s, _)| s.code != SI_TIMER || s.sifields.pid != id);
            return Ok(0);
        }
        _ => {}
    }
    let now = now();
    if op == SYS_TIMER_GETTIME || r[3] != 0 {
        let addr = if op == SYS_TIMER_GETTIME { r[1] } else { r[3] };
        let left = t.deadline.map_or(0, |d| (d - now).max(1));
        write_user_record(
            thread,
            addr,
            [
                (t.interval / NS) as i64,
                (t.interval % NS) as i64,
                (left / NS) as i64,
                (left % NS) as i64,
            ],
        )?;
    }
    if let Some((interval, value)) = new {
        let deadline = if value == 0 {
            None
        } else if r[1] & 1 == 0 {
            Some(now + value)
        } else if t.realtime {
            Some(now + value - crate::time::realtime()?.as_nanos() as i128)
        } else {
            Some(value)
        };
        let mut q = QUEUE.lock();
        if let Some(d) = t.deadline {
            q.remove(&(d, pid, id));
        }
        t.deadline = deadline;
        t.interval = interval;
        if let Some(d) = deadline {
            q.insert((d, pid, id), Arc::downgrade(&thread.parent));
        }
    }
    Ok(0)
}

pub fn service() {
    let now = now();
    loop {
        // As in alarm::service, never wait for a process while holding the queue.
        let ((end, pid, id), weak) = {
            let mut q = QUEUE.lock();
            if q.first_key_value().is_none_or(|(&(d, _, _), _)| d > now) {
                break;
            }
            q.pop_first().unwrap()
        };
        let Some(owner) = weak.upgrade() else {
            continue;
        };
        let mut p = owner.lock();
        let Some(t) = p
            .timers
            .items
            .get_mut(&id)
            .filter(|t| t.deadline == Some(end))
        else {
            continue;
        };
        let missed = if t.interval == 0 {
            t.deadline = None;
            0
        } else {
            let skipped = (now - end) / t.interval;
            let next = end + (skipped + 1) * t.interval;
            t.deadline = Some(next);
            QUEUE.lock().insert((next, pid, id), weak);
            skipped.min(i32::MAX as i128) as u32
        };
        let (signo, dest, value) = (t.signo, t.dest, t.value);
        if signo == 0 || (dest != -1 && !p.threads.contains(&(dest as u64))) {
            continue;
        }
        // At most one queued notification per timer. si_overrun counts all
        // additional expirations while a signal is blocked.
        if let Some((s, _)) = p
            .sig_queue
            .iter_mut()
            .find(|(s, _)| s.code == SI_TIMER && s.sifields.pid == id)
        {
            s.sifields.uid = s
                .sifields
                .uid
                .saturating_add(missed + 1)
                .min(i32::MAX as u32);
        } else {
            send_signal_locked(&mut p, dest, SigInfo::timer(signo, id, value, missed));
        }
    }
}
