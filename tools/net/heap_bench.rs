//! Standalone host benchmark. See heap_bench.sh for the archived baseline.
#![allow(dead_code)]
use buddy_system_allocator::LockedHeapWithRescue;
use heap_support::Arena;
use irq_alloc::{IrqSafeAllocator, Supply};
use runs::{Runs, PAGE};
use std::{
    alloc::{GlobalAlloc, Layout},
    hint::black_box,
    ptr,
    sync::{
        atomic::{
            AtomicBool, AtomicUsize,
            Ordering::{Acquire, Relaxed, Release},
        },
        Barrier,
    },
    time::{Duration, Instant},
};

mod base {
    include!(concat!(env!("CARGO_MANIFEST_DIR"), "/base.rs"));
}
mod heap_support;
#[path = "../../kernel/src/sync/irq_alloc.rs"]
mod irq_alloc;
#[path = "../../kernel/src/sync/mutex.rs"]
pub mod mutex;
mod sync {
    pub use crate::mutex;
}
#[path = "../../kernel/src/memory/runs.rs"]
mod runs;

mod arch {
    pub mod cpu {
        pub const MAX_CPU_NUM: usize = 32;
        thread_local! {pub static CPU: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};}
        pub fn local_cpu() -> Option<usize> {
            Some(CPU.get())
        }
    }
    pub mod interrupt {
        use std::cell::Cell;
        thread_local! {
            static IRQ: Cell<usize> = const { Cell::new(1) };
            pub static MASKS: Cell<usize> = const { Cell::new(0) };
        }
        pub unsafe fn disable_and_store() -> usize {
            MASKS.set(MASKS.get() + 1);
            IRQ.replace(0)
        }
        pub unsafe fn restore(flags: usize) {
            IRQ.set(flags);
        }
    }
}

// Direct run supply without the test harness's loan counter.
struct Pages<'a>(Runs<'a>);

// The benchmark owns a single indexed arena for the duration of a sample.
unsafe impl Supply for Pages<'_> {
    fn regions(&self) -> [&crate::runs::Slabs<'_>; 2] {
        static EMPTY: Runs<'static> = Runs::EMPTY;
        [&self.0.slabs, &EMPTY.slabs]
    }
}

// Supply layouts are whole power-of-two runs.
unsafe impl GlobalAlloc for Pages<'_> {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let order = (l.size().max(l.align()).max(PAGE).next_power_of_two() / PAGE).ilog2() as usize;
        self.0.take(order).map_or(ptr::null_mut(), |p| {
            ptr::with_exposed_provenance_mut(self.0.slabs.base + p * PAGE)
        })
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        self.0.put(
            (p.addr() - self.0.slabs.base) / PAGE,
            (l.size().max(l.align()).max(PAGE).next_power_of_two() / PAGE).ilog2() as usize,
        )
    }
}

fn workload(name: &str) -> Vec<Layout> {
    let sizes: &[(usize, usize)] = match name {
        "small" => &[(48, 8), (96, 8), (24, 8), (193, 8)],
        "page" | "burst" => &[(4096, 4096)],
        "stack" => &[(32768, 32768)],
        "mixed" => &[
            (16, 8),
            (81, 16),
            (513, 8),
            (1500, 8),
            (4096, 1),
            (7000, 8),
            (32768, 32768),
            (65000, 8),
        ],
        "remote" => &[(64, 8)],
        _ => unreachable!(),
    };
    let count = match name {
        "stack" => 2,
        "page" | "mixed" => 16,
        "remote" => 128,
        "burst" => 256,
        _ => 32,
    };
    sizes
        .iter()
        .cycle()
        .take(count)
        .map(|&(n, a)| Layout::from_size_align(n, a).unwrap())
        .collect()
}

const BYTES: usize = 64 << 20;

fn sample(heap: &(impl GlobalAlloc + Sync), n: usize, name: &str) -> (f64, f64) {
    let layouts = workload(name);
    let width = layouts.len();
    let remote = name == "remote";
    let rounds = if remote || width >= 128 { 1 } else { 32 };
    let barrier = Barrier::new(n);
    let ready = Barrier::new(n + 1);
    let mail: Vec<_> = (0..n * width).map(|_| AtomicUsize::new(0)).collect();
    let stop = AtomicBool::new(false);
    let finish = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for cpu in 0..n {
            let (layouts, mail, ready, barrier, stop, finish) =
                (&layouts, &mail, &ready, &barrier, &stop, &finish);
            workers.push(scope.spawn(move || {
                arch::cpu::CPU.set(cpu);
                let mut live = vec![0usize; width];
                let mut pairs = 0;
                ready.wait();
                loop {
                    for _ in 0..rounds {
                        for (i, &layout) in layouts.iter().enumerate() {
                            // Every nonzero allocation goes to exactly one
                            // consumer with its original layout.
                            let p = unsafe { heap.alloc(black_box(layout)) };
                            assert!(!p.is_null());
                            live[i] = black_box(p.expose_provenance());
                            if remote {
                                mail[cpu * width + i].store(live[i], Release);
                            }
                        }
                        if remote {
                            barrier.wait();
                        }
                        for i in 0..width {
                            let j = if name == "burst" {
                                (i * 137) % width
                            } else {
                                i
                            };
                            let addr = if remote {
                                mail[((cpu + 1) % n) * width + j].load(Acquire)
                            } else {
                                live[j]
                            };
                            // The barriers separate the producer and next
                            // reuse of the mailbox. Each consumer is unique.
                            unsafe {
                                heap.dealloc(ptr::with_exposed_provenance_mut(addr), layouts[j])
                            };
                        }
                        pairs += width;
                    }
                    if remote {
                        if cpu == 0 && stop.load(Relaxed) {
                            finish.store(true, Release);
                        }
                        barrier.wait();
                        let done = finish.load(Acquire);
                        barrier.wait();
                        if done {
                            break;
                        }
                    } else if stop.load(Relaxed) {
                        break;
                    }
                }
                (pairs, arch::interrupt::MASKS.get(), Instant::now())
            }));
        }
        let begin = Instant::now();
        ready.wait();
        std::thread::sleep(Duration::from_millis(100));
        stop.store(true, Relaxed);
        let (mut pairs, mut masks, mut end) = (0usize, 0usize, begin);
        for w in workers {
            let (p, m, t) = w.join().unwrap();
            pairs += p;
            masks += m;
            end = end.max(t);
        }
        assert!(pairs > 0 && masks <= 2 * pairs);
        (
            pairs as f64 / (end - begin).as_secs_f64() / 1e6,
            masks as f64 / pairs as f64,
        )
    })
}

fn main() {
    let mut arena = Arena::new(BYTES);
    let start = Instant::now();
    for name in ["small", "page", "stack", "mixed", "remote", "burst"] {
        for n in [1, 4, 16, 32] {
            for rep in 0..5 {
                for old in [rep % 2 == 0, rep % 2 != 0] {
                    let (speed, masks) = if old {
                        let heap =
                            base::IrqSafeAllocator::new(LockedHeapWithRescue::<32>::new(|_, _| {}));
                        // No other allocator or worker is live in this arena.
                        unsafe { heap.heap.lock().init(arena.base, BYTES) };
                        sample(&heap, n, name)
                    } else {
                        let heap = IrqSafeAllocator::<_, 32>::new(
                            Pages(arena.runs()),
                            arch::cpu::local_cpu,
                        );
                        sample(&heap, n, name)
                    };
                    if old {
                        assert_eq!(masks, 2.0);
                    }
                    println!(
                        "{name} {n} {rep} {} {speed:.5} {masks:.6}",
                        if old { "base" } else { "new" }
                    );
                }
            }
        }
    }
    eprintln!("elapsed {:?}", start.elapsed());
}
