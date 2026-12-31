use crate::{
    arch::{
        cpu::{CPU, CPU_NUM},
        interrupt::{
            ipi::{KICKS, SLICES},
            ON_WAIT,
        },
    },
    scheduler::{Fifo, RoundRobin, Scheduler},
};
use std::{
    future::poll_fn,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::Poll,
};

fn init(quantum: usize) -> Arc<Scheduler> {
    CPU_NUM.call_once(|| 2);
    CPU.set(0);
    KICKS.set(0);
    SLICES.set(0);
    let sched = Arc::new(Scheduler::new(Box::new(RoundRobin::new(quantum))));
    sched.init();
    sched
}

#[test]
fn equal_slices_rotate_yielding_tasks_in_order() {
    let sched = init(2);
    sched.online(1);
    let turns = Arc::new(Mutex::new(Vec::new()));
    for id in 0..3 {
        let turns = turns.clone();
        let mut left = 4;
        sched.spawn(
            poll_fn(move |cx| {
                turns.lock().unwrap().push(id);
                left -= 1;
                if left == 0 {
                    Poll::Ready(())
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }),
            Arc::new(AtomicUsize::new(0)),
            None,
        );
    }
    for tick in 1..=24 {
        assert_eq!(sched.schedule_tick(tick), tick % 2 == 0);
        if tick % 2 == 0 {
            assert_eq!(SLICES.take(), 1 << 1);
            assert!(sched.start_schedule());
        } else {
            assert_eq!(SLICES.get(), 0);
        }
    }
    assert_eq!(*turns.lock().unwrap(), [0, 1, 2].repeat(4));
    assert!(!sched.start_schedule());
}

#[test]
fn only_an_overloaded_cpu_can_move_a_yielding_thread_to_an_idle_peer() {
    let sched = init(1);
    let target = Arc::new(AtomicUsize::new(0));
    let selected = target.clone();
    let balance = sched.clone();
    let mut first = true;
    sched.spawn(
        poll_fn(move |cx| {
            if first {
                first = false;
                assert_eq!(CPU.get(), 0);
                balance.balance(&selected);
                assert_eq!(selected.load(Ordering::Acquire), 1);
                cx.waker().wake_by_ref();
                // A new CPU must never see a poll that hasn't returned yet.
                assert_eq!(KICKS.get(), 0);
                Poll::Pending
            } else {
                assert_eq!(CPU.get(), 1);
                Poll::Ready(())
            }
        }),
        target,
        None,
    );
    let while_idle = sched.clone();
    ON_WAIT.set(Some(Box::new(move || {
        CPU.set(0);
        assert!(while_idle.schedule_tick(1));
        assert_eq!(SLICES.get(), 0);
        let solo = AtomicUsize::new(0);
        // A second scheduler with no queued peer cannot claim the idle AP.
        let other = init(1);
        other.balance(&solo);
        assert_eq!(solo.load(Ordering::Acquire), 0);
        while_idle.spawn(async {}, Arc::new(AtomicUsize::new(0)), None);
        // A thread whose CPU was selected during exec cannot be redirected.
        let rebound = AtomicUsize::new(1);
        while_idle.balance(&rebound);
        assert_eq!(rebound.load(Ordering::Acquire), 1);
        assert!(while_idle.start_schedule());
        assert_eq!(KICKS.get(), 1);
        assert!(while_idle.start_schedule());
        assert!(!while_idle.start_schedule());
        CPU.set(1);
    })));
    CPU.set(1);
    sched.online(1);
    sched.idle(false);
    assert!(sched.start_schedule());
    assert!(!sched.start_schedule());
    CPU.set(0);
    assert!(sched.schedule_tick(2));
    assert_eq!(SLICES.get(), 1 << 1);
}

#[test]
fn fallback_preserves_fifo_tick_cadence() {
    CPU_NUM.call_once(|| 2);
    let sched = Scheduler::new(Box::new(Fifo::new()));
    sched.init();
    sched.online(1);
    for tick in 1..=6 {
        assert!(sched.schedule_tick(tick));
        assert_eq!(SLICES.take(), if tick % 3 == 0 { 1 << 1 } else { 0 });
    }
}
