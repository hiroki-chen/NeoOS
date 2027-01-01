//! One-time initialization with every host thread standing for one CPU.
#[path = "../../kernel/src/sync/once.rs"]
pub mod once;
use once::{LazyLock, OnceLock};
use std::{
    cell::Cell,
    panic::{catch_unwind, AssertUnwindSafe},
    rc::Rc,
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        mpsc, Arc, MutexGuard,
    },
    thread,
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(5);
const ROUNDS: usize = 300;

/// The simulated scheduler reuses two CPU numbers in many threads, which
/// would look like recursion. Initializers need a number of their own.
fn cpu_id() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local!(static ID: usize = NEXT.fetch_add(1, SeqCst));
    ID.with(|id| *id)
}

/// Spread over several cache lines, with one value in every word.
struct Value {
    words: Vec<usize>,
    drops: Arc<AtomicUsize>,
}

impl Value {
    fn new(word: usize, drops: &Arc<AtomicUsize>) -> Self {
        let mut words = Vec::new();
        for i in 0..64 {
            words.push(word);
            if i % 16 == 0 {
                thread::yield_now();
            }
        }
        Self {
            words,
            drops: drops.clone(),
        }
    }

    fn word(&self) -> usize {
        assert_eq!(self.words, [self.words[0]; 64]);
        self.words[0]
    }
}

impl Drop for Value {
    fn drop(&mut self) {
        self.drops.fetch_add(1, SeqCst);
    }
}

/// Run each round on all CPUs at once. Every CPU prepares a value first, so
/// that all of them reach the cell at nearly the same time. Returns the
/// number of CPUs.
fn race<T>(prepare: impl Fn(usize) -> T + Sync, run: impl Fn(usize, usize, T) + Sync) -> usize {
    let cpus = thread::available_parallelism().map_or(4, |n| n.get().clamp(4, 16));
    let ready = AtomicUsize::new(0);
    thread::scope(|scope| {
        for cpu in 0..cpus {
            let (ready, prepare, run) = (&ready, &prepare, &run);
            scope.spawn(move || {
                for round in 0..ROUNDS {
                    let value = prepare(cpu);
                    ready.fetch_add(1, SeqCst);
                    while ready.load(SeqCst) < cpus * (round + 1) {
                        thread::yield_now();
                    }
                    run(cpu, round, value);
                }
            });
        }
    });
    cpus
}

fn cells<T>() -> Vec<OnceLock<T>> {
    (0..ROUNDS).map(|_| OnceLock::new()).collect()
}

fn message(run: impl FnOnce()) -> String {
    let error = catch_unwind(AssertUnwindSafe(run)).unwrap_err();
    error.downcast_ref::<String>().unwrap().clone()
}

#[test]
fn concurrent_first_use_runs_one_initializer() {
    let drops = Arc::new(AtomicUsize::new(0));
    let runs = AtomicUsize::new(0);
    let sum = AtomicUsize::new(0);
    let cells = cells();
    let cpus = race(
        |_| (),
        |cpu, round, ()| {
            // A reader that does not wait gets nothing or everything.
            if let Some(value) = cells[round].get() {
                Value::word(value);
            }
            let value = cells[round].get_or_init(|| {
                runs.fetch_add(1, SeqCst);
                Value::new(cpu, &drops)
            });
            assert!(std::ptr::eq(value, cells[round].get().unwrap()));
            sum.fetch_add(value.word(), SeqCst);
        },
    );
    assert_eq!(runs.load(SeqCst), ROUNDS);
    let stored: usize = cells.iter().map(|cell| cell.get().unwrap().word()).sum();
    assert_eq!(sum.load(SeqCst), cpus * stored);
    assert_eq!(drops.load(SeqCst), 0);
    drop(cells);
    assert_eq!(drops.load(SeqCst), ROUNDS);
}

#[test]
fn concurrent_first_dereference_runs_the_initializer_once() {
    static RUNS: AtomicUsize = AtomicUsize::new(0);
    let values: Vec<LazyLock<Vec<usize>>> = (0..ROUNDS)
        .map(|_| {
            LazyLock::new(|| {
                thread::yield_now();
                vec![RUNS.fetch_add(1, SeqCst); 64]
            })
        })
        .collect();
    assert_eq!(RUNS.load(SeqCst), 0);
    // The rounds run in order, and so do their initializers.
    race(
        |_| (),
        |_, round, ()| assert_eq!(*values[round], [round; 64]),
    );
    assert_eq!(RUNS.load(SeqCst), ROUNDS);
}

#[test]
fn only_one_of_set_and_get_or_init_provides_the_value() {
    let drops = Arc::new(AtomicUsize::new(0));
    let (set, initialized) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let cells = cells();
    let cpus = race(
        |cpu| Value::new(cpu, &drops),
        |cpu, round, value| {
            let cell = &cells[round];
            if cpu % 2 == 0 {
                cell.get_or_init(|| {
                    initialized.fetch_add(1, SeqCst);
                    value
                });
                return;
            }
            let won = match cell.set(value) {
                Ok(()) => true,
                // The loser gets its own value back, not the stored one.
                Err(value) => {
                    assert_eq!(value.word(), cpu);
                    false
                }
            };
            assert_eq!(cell.get().unwrap().word() == cpu, won);
            set.fetch_add(won.into(), SeqCst);
        },
    );
    let (set, initialized) = (set.into_inner(), initialized.into_inner());
    println!("{cpus} CPUs: set provided {set} values and get_or_init {initialized}");
    assert_eq!(set + initialized, ROUNDS);
    assert_eq!(drops.load(SeqCst), (cpus - 1) * ROUNDS);
    drop(cells);
    assert_eq!(drops.load(SeqCst), cpus * ROUNDS);
}

#[test]
fn set_keeps_the_first_value() {
    let cell = OnceLock::new();
    assert_eq!(cell.get(), None);
    assert_eq!(cell.set(String::from("first")), Ok(()));
    assert_eq!(cell.set("second".into()), Err("second".into()));
    assert_eq!(cell.get_or_init(|| panic!("initialized twice")), "first");
}

#[test]
fn an_initializer_that_needs_its_own_value_panics() {
    let cell = OnceLock::<u8>::new();
    let text = message(|| {
        cell.get_or_init(|| *cell.get_or_init(|| 1) + 1);
    });
    assert_eq!(text, "u8 is needed on the CPU that is initializing it");
    let text = message(|| {
        cell.get_or_init(|| cell.set(1).map_or(2, |_| 3));
    });
    assert_eq!(text, "u8 is needed on the CPU that is initializing it");
    // Every level has unwound, so the cell is usable.
    assert_eq!(cell.get(), None);
    assert_eq!(*cell.get_or_init(|| 4), 4);

    static FIRST: LazyLock<usize> = LazyLock::new(|| *SECOND + 1);
    static SECOND: LazyLock<usize> = LazyLock::new(|| *FIRST + 1);
    let text = message(|| {
        let _ = *FIRST;
    });
    assert_eq!(text, "usize is needed on the CPU that is initializing it");
}

#[test]
fn an_interrupt_during_initialization_cannot_wait() {
    let cell = OnceLock::new();
    let (entered, interrupt) = mpsc::channel();
    let (finish, finished) = mpsc::channel();
    thread::scope(|scope| {
        let cell = &cell;
        scope.spawn(move || {
            cell.get_or_init(|| {
                // A handler that only looks sees no value, and one that
                // insists on it reports the bug.
                assert_eq!(cell.get(), None);
                let text = message(|| {
                    cell.get_or_init(|| unreachable!());
                });
                assert!(text.starts_with("usize is needed on the CPU"));
                entered.send(()).unwrap();
                finished.recv_timeout(TIMEOUT).unwrap();
                7usize
            });
        });
        interrupt.recv_timeout(TIMEOUT).unwrap();
        // The failed handler must not have released the claim. Another CPU
        // waits for the owner instead of panicking or initializing.
        assert_eq!(cell.get(), None);
        let waiter = scope.spawn(|| *cell.get_or_init(|| unreachable!()));
        thread::sleep(Duration::from_millis(20));
        assert!(!waiter.is_finished());
        finish.send(()).unwrap();
        assert_eq!(waiter.join().unwrap(), 7);
    });
}

#[test]
fn a_waiting_cpu_takes_over_after_an_error_or_panic() {
    for unwind in [false, true] {
        let cell = OnceLock::new();
        let (entered, waiting) = mpsc::channel();
        let (finish, finished) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let cell = &cell;
            let failing = scope.spawn(move || {
                catch_unwind(AssertUnwindSafe(|| {
                    cell.get_or_try_init(|| {
                        entered.send(()).unwrap();
                        finished.recv_timeout(TIMEOUT).unwrap();
                        assert!(!unwind, "cancel");
                        Err("no value")
                    })
                    .cloned()
                }))
            });
            waiting.recv_timeout(TIMEOUT).unwrap();
            let waiter = scope.spawn(|| cell.get_or_init(|| String::from("second")).clone());
            thread::sleep(Duration::from_millis(20));
            assert!(!waiter.is_finished());
            finish.send(()).unwrap();
            let result = failing.join().unwrap();
            assert_eq!(result.is_err(), unwind);
            assert!(result.is_err() || result.unwrap() == Err("no value"));
            assert_eq!(waiter.join().unwrap(), "second");
        });
        let later = cell.get_or_try_init(|| Err::<String, _>("ignored"));
        assert_eq!(later.unwrap(), "second");
    }
}

#[test]
fn only_an_initialized_value_is_dropped() {
    let drops = Arc::new(AtomicUsize::new(0));
    drop(OnceLock::<Value>::new());
    let cell = OnceLock::new();
    assert!(cell.get_or_try_init(|| Err::<Value, _>(())).is_err());
    let _ = catch_unwind(AssertUnwindSafe(|| {
        cell.get_or_init(|| panic!("cancel"));
    }));
    drop(cell);

    let cell = OnceLock::new();
    cell.get_or_init(|| Value::new(1, &drops));
    let moved = Box::new(cell);
    assert_eq!(moved.get().unwrap().word(), 1);
    assert_eq!(drops.load(SeqCst), 0);
    drop(moved);
    assert_eq!(drops.load(SeqCst), 1);

    drop(LazyLock::<Value>::new(|| panic!("never used")));
    static COUNT: LazyLock<Arc<AtomicUsize>> = LazyLock::new(Default::default);
    let lazy = LazyLock::new(|| Value::new(2, &COUNT));
    assert_eq!((lazy.word(), lazy.word()), (2, 2));
    drop(lazy);
    assert_eq!(COUNT.load(SeqCst), 1);
}

#[test]
fn values_need_not_be_sized_copy_or_word_aligned() {
    type Callback = Box<dyn Fn(usize) -> usize + Send + Sync>;
    static CALL: LazyLock<Callback> = LazyLock::new(|| {
        let offset = String::from("abc");
        Box::new(move |n| n + offset.len())
    });
    assert_eq!(CALL(4), 7);

    let slice = OnceLock::<Arc<[String]>>::new();
    slice.get_or_init(|| (0..3).map(|i| i.to_string()).collect());
    assert_eq!(slice.get().unwrap()[1..], ["1", "2"]);

    static UNIT: OnceLock<()> = OnceLock::new();
    assert_eq!((UNIT.get(), UNIT.set(())), (None, Ok(())));
    assert_eq!((UNIT.get(), UNIT.set(())), (Some(&()), Err(())));

    #[repr(align(256))]
    struct Aligned(u8);
    static ALIGNED: LazyLock<Aligned> = LazyLock::new(|| Aligned(9));
    assert_eq!(ALIGNED.0, 9);
    assert_eq!((&raw const *ALIGNED).addr() % 256, 0);
}

#[test]
fn sharing_requires_send_and_sync_values() {
    // The blanket call is ambiguous, and fails to compile, for a type that
    // also has the bound.
    macro_rules! without {
        ($bound:ident, $type:ty) => {{
            trait Ambiguous<A> {
                fn check() {}
            }
            impl<T> Ambiguous<()> for T {}
            impl<T: $bound> Ambiguous<u8> for T {}
            <$type as Ambiguous<_>>::check();
        }};
    }
    fn shared<T: Send + Sync>() {}
    shared::<OnceLock<String>>();
    shared::<LazyLock<String>>();
    fn moved<T: Send>() {}
    moved::<OnceLock<Cell<u8>>>();
    moved::<LazyLock<Cell<u8>>>();
    // &T would be shared between CPUs.
    without!(Sync, OnceLock<Cell<u8>>);
    without!(Sync, LazyLock<Cell<u8>>);
    // A value could be dropped on another CPU than the one that created it.
    without!(Sync, OnceLock<MutexGuard<'static, u8>>);
    without!(Sync, LazyLock<MutexGuard<'static, u8>>);
    without!(Send, OnceLock<Rc<u8>>);
    without!(Send, LazyLock<Rc<u8>>);
}
