//! Process-local futex queues for threads sharing a VM. The process lock
//! serializes compare-and-enqueue with wake, including clear_child_tid.
use alloc::collections::{BTreeMap, VecDeque};
use core::{
    future::poll_fn,
    sync::atomic::{AtomicU32, Ordering},
    task::{Poll, Waker},
    time::Duration,
};

use crate::{
    arch::interrupt::timer::tick_microsecond,
    error::{Errno, KResult},
    process::{scheduler::wait_for_interrupt, thread::Thread},
};

#[derive(Default)]
pub struct Futexes {
    queues: BTreeMap<u64, VecDeque<(u64, Waker)>>,
}

impl Futexes {
    pub fn wake(&mut self, addr: u64, count: usize) -> usize {
        let Some(queue) = self.queues.get_mut(&addr) else {
            return 0;
        };
        let count = count.min(queue.len());
        for (_, waker) in queue.drain(..count) {
            waker.wake();
        }
        if queue.is_empty() {
            self.queues.remove(&addr);
        }
        count
    }
}

/// Cancellation by a signal or timeout must not consume a later wakeup.
struct Waiter<'a> {
    thread: &'a Thread,
    addr: u64,
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        let mut proc = self.thread.parent.lock();
        let queues = &mut proc.futexes.queues;
        if let Some(queue) = queues.get_mut(&self.addr) {
            queue.retain(|(tid, _)| *tid != self.thread.id());
            if queue.is_empty() {
                queues.remove(&self.addr);
            }
        }
    }
}

pub async fn wait(
    thread: &Thread,
    addr: u64,
    expected: u32,
    deadline: Option<Duration>,
) -> KResult<usize> {
    let _waiter = Waiter { thread, addr };
    let mut queued = false;
    loop {
        let ready = poll_fn(|cx| {
            let mut proc = thread.parent.lock();
            let queues = &mut proc.futexes.queues;
            if !queued {
                let word = thread.vm().lock().get_slice::<AtomicU32>(addr, 1)?;
                if word[0].load(Ordering::SeqCst) != expected {
                    return Poll::Ready(Err(Errno::EAGAIN));
                }
                queues
                    .entry(addr)
                    .or_default()
                    .push_back((thread.id(), cx.waker().clone()));
                queued = true;
            } else if !queues
                .get(&addr)
                .is_some_and(|q| q.iter().any(|(tid, _)| *tid == thread.id()))
            {
                return Poll::Ready(Ok(true));
            }
            match deadline {
                None => Poll::Pending,
                Some(end) if tick_microsecond() >= end => Poll::Ready(Err(Errno::ETIMEDOUT)),
                Some(_) => Poll::Ready(Ok(false)),
            }
        })
        .await?;
        if ready {
            return Ok(0);
        }
        wait_for_interrupt().await;
    }
}
