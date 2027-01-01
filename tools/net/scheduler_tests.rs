use crate::{
    arch::{
        cpu::{CPU, CPU_NUM},
        interrupt::ipi::KICKS,
    },
    scheduler::{Fifo, Scheduler, TaskInfo},
};
use std::{
    future::{pending, poll_fn},
    sync::{atomic::AtomicUsize, Arc, Mutex},
    task::Poll,
};

fn scheduler() -> Scheduler {
    CPU_NUM.call_once(|| 2);
    CPU.set(0);
    KICKS.set(0);
    let sched = Scheduler::new(Box::new(Fifo::new()));
    sched.init();
    sched
}

#[test]
fn remote_bursts_kick_once_per_dequeue_even_with_local_backlog() {
    let sched = scheduler();
    let order = Arc::new(Mutex::new(Vec::new()));
    let submit = |id, info| {
        let order = order.clone();
        sched.spawn(
            async move { order.lock().unwrap().push(id) },
            Arc::new(AtomicUsize::new(0)),
            info,
        );
    };
    submit(0, None);
    assert_eq!(KICKS.get(), 0);
    CPU.set(1);
    submit(1, None);
    submit(2, Some(TaskInfo::urgent()));
    assert_eq!(KICKS.get(), 1);
    CPU.set(0);
    assert!(sched.start_schedule());
    CPU.set(1);
    submit(3, None);
    assert_eq!(KICKS.get(), 2);
    CPU.set(0);
    for _ in 0..3 {
        assert!(sched.start_schedule());
    }
    assert!(!sched.start_schedule());
    assert_eq!(*order.lock().unwrap(), [2, 0, 1, 3]);
}

#[test]
fn concurrent_wakes_claim_one_slot_and_late_wakes_cannot_revive_it() {
    let sched = scheduler();
    let saved = Arc::new(Mutex::new(None));
    let out = saved.clone();
    let mut first = true;
    sched.spawn(
        poll_fn(move |cx| {
            if first {
                first = false;
                *out.lock().unwrap() = Some(cx.waker().clone());
                Poll::Pending
            } else {
                cx.waker().wake_by_ref();
                Poll::Ready(())
            }
        }),
        Arc::new(AtomicUsize::new(0)),
        None,
    );
    assert!(sched.start_schedule());
    assert!(!sched.start_schedule());
    let waker = saved.lock().unwrap().take().unwrap();
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for _ in 0..4 {
            workers.push(scope.spawn(|| {
                CPU.set(1);
                for _ in 0..128 {
                    waker.wake_by_ref();
                }
                KICKS.get()
            }));
        }
        assert_eq!(
            workers
                .into_iter()
                .map(|t| t.join().unwrap())
                .sum::<usize>(),
            1
        );
    });
    assert!(sched.start_schedule());
    assert!(!sched.start_schedule());
    // Reuse the sleeper slot, then fire a stale notification.
    let next = sched.spawn(pending(), Arc::new(AtomicUsize::new(0)), None);
    assert!(sched.start_schedule());
    waker.wake_by_ref();
    assert!(!sched.start_schedule());
    // This future saved no waker. The scheduler must still own it.
    CPU.set(1);
    next.upgrade().unwrap().cancel();
    next.upgrade().unwrap().cancel();
    assert_eq!(KICKS.get(), 1);
    CPU.set(0);
    assert!(sched.start_schedule());
    assert!(!sched.start_schedule());
    assert!(next.upgrade().is_none());
}

#[test]
fn remote_wakes_after_an_empty_poll_still_send_an_ipi() {
    let sched = scheduler();
    let (tx, rx) = std::sync::mpsc::channel();
    // Keep a runnable peer on CPU 0 while CPU 1 drains its queue.
    sched.spawn(async {}, Arc::new(AtomicUsize::new(0)), None);
    CPU.set(1);
    let mut remaining = 3;
    sched.spawn(
        poll_fn(move |cx| {
            if remaining == 0 {
                return Poll::Ready(());
            }
            remaining -= 1;
            tx.send(cx.waker().clone()).unwrap();
            Poll::Pending
        }),
        Arc::new(AtomicUsize::new(1)),
        None,
    );
    for expected in 1..=3 {
        assert!(sched.start_schedule());
        assert!(!sched.start_schedule());
        CPU.set(0);
        rx.try_recv().unwrap().wake();
        assert_eq!(KICKS.get(), expected);
        CPU.set(1);
    }
    assert!(sched.start_schedule());
    assert!(!sched.start_schedule());
    CPU.set(0);
    assert!(sched.start_schedule());
}

#[test]
fn wake_before_migration_is_published_only_on_the_final_cpu() {
    let sched = scheduler();
    let cpu = Arc::new(AtomicUsize::new(0));
    let target = cpu.clone();
    let mut first = true;
    sched.spawn(
        poll_fn(move |cx| {
            if first {
                first = false;
                cx.waker().wake_by_ref();
                target.store(1, std::sync::atomic::Ordering::Release);
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                assert_eq!(CPU.get(), 1);
                Poll::Ready(())
            }
        }),
        cpu,
        None,
    );
    assert!(sched.start_schedule());
    assert_eq!(KICKS.get(), 1);
    assert!(!sched.start_schedule());
    CPU.set(1);
    assert!(sched.start_schedule());
    assert!(!sched.start_schedule());
    CPU.set(0);
}

#[test]
fn a_vacated_cpu_hands_over_all_but_pinned_tasks_until_it_reopens() {
    let sched = scheduler();
    let ran = Arc::new(Mutex::new(Vec::new()));
    let wakers = Arc::new(Mutex::new(Vec::new()));
    let cpus: Vec<_> = (0..4).map(|_| Arc::new(AtomicUsize::new(1))).collect();
    let spawn = |id: usize, mut sleeps: usize| {
        let (ran, wakers) = (ran.clone(), wakers.clone());
        sched.spawn(
            poll_fn(move |cx| {
                ran.lock().unwrap().push((id, CPU.get()));
                if sleeps == 0 {
                    return Poll::Ready(());
                }
                sleeps -= 1;
                wakers.lock().unwrap().push(cx.waker().clone());
                Poll::Pending
            }),
            cpus[id].clone(),
            None,
        )
    };
    let wake = || wakers.lock().unwrap().pop().unwrap().wake();
    let run = |cpu, expected: &[(usize, usize)]| {
        CPU.set(cpu);
        while sched.start_schedule() {}
        assert_eq!(ran.lock().unwrap().split_off(0), expected);
    };
    // Task 0 sleeps on CPU 1. Tasks 1 and 2 are ready there.
    CPU.set(1);
    spawn(0, 2);
    run(1, &[(0, 1)]);
    spawn(1, 0);
    spawn(2, 0).upgrade().unwrap().pin(true);
    KICKS.set(0);
    let vacancy = sched.vacate();
    assert!(vacancy.is_some() && sched.vacate().is_none());
    assert_eq!(KICKS.get(), 1);
    // Wakeups and new tasks follow, from this CPU or another one.
    wake();
    CPU.set(0);
    spawn(3, 0);
    run(0, &[(1, 0), (0, 0), (3, 0)]);
    assert_eq!(cpus[0].load(std::sync::atomic::Ordering::Acquire), 0);
    run(1, &[(2, 1)]);
    // If all CPUs are busy, a task waits for its own.
    CPU.set(0);
    let other = sched.vacate();
    wake();
    assert_eq!(cpus[0].load(std::sync::atomic::Ordering::Acquire), 0);
    run(0, &[(0, 0)]);
    drop(other);
    CPU.set(1);
    drop(vacancy);
    cpus[1].store(1, std::sync::atomic::Ordering::Release);
    spawn(1, 0);
    run(0, &[]);
    run(1, &[(1, 1)]);
    CPU.set(0);
}
