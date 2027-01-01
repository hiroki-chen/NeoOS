//! Linux x86-64 select/pselect6 and the signal mask shared with ppoll.
use alloc::vec;
use core::time::Duration;

use super::fs::{readiness, subscribe, write_user_record};
use crate::{
    arch::interrupt::{timer::monotonic, SYSCALL_REGS_NUM},
    error::{Errno, KResult},
    process::{poller::wait, thread::Thread},
    signal::SigSet,
    sys::PollEvents,
};

pub(super) fn read_timeout(thread: &Thread, addr: u64, nanos: bool) -> KResult<Option<Duration>> {
    if addr == 0 {
        return Ok(None);
    }
    let bytes = thread.vm().lock().get_slice::<u8>(addr, 16)?;
    let sec = i64::from_ne_bytes(bytes[..8].try_into().unwrap());
    let sub = i64::from_ne_bytes(bytes[8..].try_into().unwrap());
    let scale = if nanos { 1 } else { 1000 };
    if sec < 0 || !(0..1_000_000_000 / scale).contains(&sub) {
        return Err(Errno::EINVAL);
    }
    Ok(Some(Duration::new(sec as u64, (sub * scale) as u32)))
}

pub(super) fn timeout(thread: &Thread, addr: u64, nanos: bool) -> KResult<Option<Duration>> {
    Ok(read_timeout(thread, addr, nanos)?.map(|d| monotonic().saturating_add(d)))
}

pub(super) fn temporary_mask(thread: &Thread, addr: u64, size: u64) -> KResult<()> {
    if addr != 0 {
        if size != core::mem::size_of::<SigSet>() as u64 {
            return Err(Errno::EINVAL);
        }
        let mask = thread.vm().lock().get_slice::<SigSet>(addr, 1)?;
        let mask = mask[0].blockable();
        let mut inner = thread.inner.lock();
        inner.suspend_mask = Some(inner.sigmask);
        inner.sigmask = mask;
    }
    Ok(())
}

/// A task may be interrupted by the outer syscall future. In that case the
/// signal frame consumes suspend_mask just like rt_sigsuspend.
pub(super) fn restore_mask(thread: &Thread) {
    let mut inner = thread.inner.lock();
    if let Some(old) = inner.suspend_mask.take() {
        inner.sigmask = old;
    }
}

pub(super) async fn select(
    thread: &Thread,
    args: [u64; SYSCALL_REGS_NUM],
    pselect: bool,
) -> KResult<usize> {
    let nfds = args[0] as i32;
    if !(0..=65536).contains(&nfds) {
        return Err(Errno::EINVAL);
    }
    let words = (nfds as usize).div_ceil(64);
    let mut sets = vec![[0u64; 3]; words];
    for (column, &addr) in args[1..4].iter().enumerate() {
        if addr != 0 && words != 0 {
            let input = thread.vm().lock().get_mut_slice::<u64>(addr, words)?;
            for (row, &bits) in sets.iter_mut().zip(input.iter()) {
                row[column] = bits;
            }
        }
    }
    if nfds % 64 != 0 {
        for bits in sets.last_mut().unwrap() {
            *bits &= (1u64 << (nfds % 64)) - 1;
        }
    }
    let end = timeout(thread, args[4], pselect)?;
    if pselect && args[5] != 0 {
        let arg = thread.vm().lock().get_slice::<u64>(args[5], 2)?;
        temporary_mask(thread, arg[0], arg[1])?;
    }
    let mut result = vec![[0u64; 3]; words];
    let ready = wait(end, |poller| {
        let mut ready = 0;
        let process = thread.parent.lock();
        let files = thread.files.read();
        for (i, &[read, write, except]) in sets.iter().enumerate() {
            let mut active = read | write | except;
            while active != 0 {
                let bit = active.trailing_zeros();
                let mask = 1u64 << bit;
                active &= !mask;
                let Some(file) = files.get(&((i * 64 + bit as usize) as u64)) else {
                    return Some(Err(Errno::EBADF));
                };
                if let Some(poller) = poller {
                    let mut events = PollEvents::empty();
                    events.set(PollEvents::IN, read & mask != 0);
                    events.set(PollEvents::OUT, write & mask != 0);
                    events.set(PollEvents::PRI, except & mask != 0);
                    subscribe(&process, file, events.bits(), poller);
                }
                let events = PollEvents::from_bits_truncate(readiness(
                    &process,
                    file,
                    (PollEvents::IN | PollEvents::OUT | PollEvents::PRI).bits(),
                ));
                if read & mask != 0
                    && events.intersects(PollEvents::IN | PollEvents::ERR | PollEvents::HUP)
                {
                    result[i][0] |= mask;
                    ready += 1;
                }
                if write & mask != 0 && events.intersects(PollEvents::OUT | PollEvents::ERR) {
                    result[i][1] |= mask;
                    ready += 1;
                }
                if except & mask != 0 && events.contains(PollEvents::PRI) {
                    result[i][2] |= mask;
                    ready += 1;
                }
            }
        }
        (ready != 0).then_some(Ok(ready))
    })
    .await
    .unwrap_or(Ok(0))?;
    for (column, &addr) in args[1..4].iter().enumerate() {
        if addr != 0 && words != 0 {
            let output = thread.vm().lock().get_mut_slice::<u64>(addr, words)?;
            for (bits, row) in output.iter_mut().zip(&result) {
                *bits = row[column];
            }
        }
    }
    if let Some(deadline) = end {
        let left = deadline.saturating_sub(monotonic());
        let sub = if pselect {
            left.subsec_nanos()
        } else {
            left.subsec_micros()
        };
        // Linux still reports readiness when the timeout is read-only.
        let _ = write_user_record(thread, args[4], [left.as_secs(), sub as u64]);
    }
    Ok(ready)
}
