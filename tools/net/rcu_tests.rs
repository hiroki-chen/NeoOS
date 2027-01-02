use crate::{arch::cpu::CPU, rcu::RcuLock};
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        mpsc, Arc, Barrier,
    },
    thread,
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(5);

struct Snapshot {
    version: usize,
    payload: Vec<usize>,
    drops: Arc<AtomicUsize>,
}

impl Snapshot {
    fn new(version: usize, drops: &Arc<AtomicUsize>) -> Self {
        Self {
            version,
            payload: vec![!version; 8],
            drops: drops.clone(),
        }
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        self.drops.fetch_add(1, SeqCst);
    }
}

#[test]
fn nested_readers_pin_old_batches_without_dropping_values_on_unlock() {
    let drops = Arc::new(AtomicUsize::new(0));
    let table = RcuLock::new(Snapshot::new(0, &drops));
    let first = table.read();
    table.replace(Snapshot::new(1, &drops));
    let second = table.read();
    table.replace(Snapshot::new(2, &drops));
    assert_eq!(table.read().version, 2);
    assert_eq!(first.version, 0);
    assert_eq!(second.version, 1);
    assert_eq!(table.try_collect(), 0);
    drop(first);
    assert_eq!(drops.load(SeqCst), 0);
    assert_eq!(table.try_collect(), 1);
    assert_eq!(drops.load(SeqCst), 1);
    assert_eq!(second.payload[0], !1);
    drop(second);
    assert_eq!(drops.load(SeqCst), 1);
    table.synchronize();
    assert_eq!(drops.load(SeqCst), 2);
    drop(table);
    assert_eq!(drops.load(SeqCst), 3);
}

#[test]
fn retired_destructor_runs_on_collector_and_can_reenter_the_same_table() {
    struct Probe {
        version: usize,
        owner: Option<(thread::ThreadId, std::sync::Weak<RcuLock<Self>>)>,
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            let Some((reader, owner)) = self.owner.take() else {
                return;
            };
            assert_ne!(thread::current().id(), reader);
            let table = owner.upgrade().unwrap();
            let pin = table.read();
            assert_eq!(pin.version, 1);
            // Both the writer lock and the collector lock must be free.
            table.replace(Probe {
                version: 2,
                owner: None,
            });
            drop(pin);
            assert_eq!(table.try_collect(), 1);
        }
    }

    let table = Arc::new_cyclic(|owner| {
        RcuLock::new(Probe {
            version: 0,
            owner: Some((thread::current().id(), owner.clone())),
        })
    });
    let pin = table.read();
    table.replace(Probe {
        version: 1,
        owner: None,
    });
    drop(pin);
    let (finished, done) = mpsc::channel();
    let collector = thread::spawn(move || {
        assert_eq!(table.try_collect(), 1);
        finished.send(table.read().version).unwrap();
    });
    assert_eq!(done.recv_timeout(TIMEOUT).unwrap(), 2);
    collector.join().unwrap();
}

#[test]
fn interrupt_read_can_finish_during_a_writer_callback() {
    let table = RcuLock::new(12);
    let (started, ready) = mpsc::channel();
    let (resume, wait) = mpsc::channel();
    thread::scope(|scope| {
        let table = &table;
        scope.spawn(move || {
            table.update(|old| {
                started.send(()).unwrap();
                wait.recv_timeout(TIMEOUT).unwrap();
                old + 1
            });
        });
        ready.recv_timeout(TIMEOUT).unwrap();
        let pin = table.read();
        assert_eq!(*pin, 12);
        assert_eq!(table.try_collect(), 0);
        resume.send(()).unwrap();
    });
    assert_eq!(*table.read(), 13);
}

#[test]
fn grace_period_progresses_with_overlapping_readers() {
    overlapping_readers(RcuLock::new(1), |_| ());
    // The readers move on to another CPU each time.
    overlapping_readers(RcuLock::<_, 3>::sharded(1), |round| CPU.set(round % 3));
}

fn overlapping_readers<const N: usize>(table: RcuLock<usize, N>, before: impl Fn(usize)) {
    let (started, ready) = mpsc::channel();
    let (finished, done) = mpsc::channel();
    thread::scope(|scope| {
        let mut pin = table.read();
        let mut round = 0;
        scope.spawn(|| {
            started.send(()).unwrap();
            table.synchronize();
            finished.send(()).unwrap();
        });
        ready.recv_timeout(TIMEOUT).unwrap();
        // Even with no queued values, a grace period waits for old readers.
        assert_eq!(
            done.recv_timeout(Duration::from_millis(25)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        let deadline = Instant::now() + TIMEOUT;
        while done.try_recv().is_err() {
            // Pin the next snapshot before releasing the previous one.
            round += 1;
            before(round);
            let next = table.read();
            drop(pin);
            pin = next;
            assert!(Instant::now() < deadline, "grace period stalled");
            thread::yield_now();
        }
        assert_eq!(*pin, 1);
    });
}

#[test]
fn concurrent_writers_publish_consistent_snapshots_without_lost_updates() {
    concurrent_writers(RcuLock::new);
    concurrent_writers(RcuLock::<_, 4>::sharded);
}

fn concurrent_writers<const N: usize>(new: impl Fn(Snapshot) -> RcuLock<Snapshot, N>) {
    const WRITERS: usize = 3;
    const READERS: usize = 5;
    const STEPS: usize = 3000;
    let drops = Arc::new(AtomicUsize::new(0));
    let table = new(Snapshot::new(0, &drops));
    let start = Barrier::new(WRITERS + READERS);
    thread::scope(|scope| {
        for _ in 0..WRITERS {
            scope.spawn(|| {
                start.wait();
                for i in 0..STEPS {
                    table.update(|old| Snapshot::new(old.version + 1, &drops));
                    if i % 127 == 0 {
                        table.synchronize();
                    }
                }
            });
        }
        for _ in 0..READERS {
            scope.spawn(|| {
                start.wait();
                let mut previous = 0;
                for step in 0..STEPS * 2 {
                    CPU.set((step / 16) % 5);
                    let snapshot = table.read();
                    assert!(snapshot.version >= previous);
                    previous = snapshot.version;
                    assert_eq!(snapshot.payload, [!previous; 8]);
                }
            });
        }
    });
    table.synchronize();
    assert_eq!(table.read().version, WRITERS * STEPS);
    assert_eq!(drops.load(SeqCst), WRITERS * STEPS);
    drop(table);
    assert_eq!(drops.load(SeqCst), WRITERS * STEPS + 1);
}

#[test]
fn unwinding_a_writer_preserves_the_previous_snapshot() {
    let table = RcuLock::new(41);
    let result = catch_unwind(AssertUnwindSafe(|| table.update(|_| panic!("cancel"))));
    assert!(result.is_err());
    table.update(|value| value + 1);
    assert_eq!(*table.read(), 42);
}
