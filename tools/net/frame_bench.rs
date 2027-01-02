//! Standalone comparison with the archived physical frame allocator.
#![allow(dead_code)]
use std::{
    hint::black_box,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Barrier,
    },
    time::{Duration, Instant},
};

mod base {
    include!(concat!(env!("CARGO_MANIFEST_DIR"), "/base.rs"));
}

#[path = "../../kernel/src/memory/frames.rs"]
mod frames;
#[path = "../../kernel/src/heap.rs"]
mod heap;
#[path = "../../kernel/src/sync/irq_alloc.rs"]
mod irq_alloc;
#[path = "../../kernel/src/memory/physical.rs"]
mod memory;
#[path = "../../kernel/src/sync/mutex.rs"]
pub mod mutex;
#[path = "../../kernel/src/memory/runs.rs"]
mod runs;
mod sync {
    pub use crate::mutex;
}
mod error {
    #[derive(Debug, Eq, PartialEq)]
    pub enum Errno {
        EINVAL,
        ENOMEM,
    }
    pub type KResult<T> = Result<T, Errno>;
}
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

static OLD: base::frames::FrameAllocator<base::Chunk256MiB> = base::frames::FrameAllocator::new();
use memory::FRAMES;

fn sample<const BASE: bool>(n: usize, width: usize, random: bool) -> (f64, f64) {
    let ready = Barrier::new(n + 1);
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for cpu in 0..n {
            let (stop, ready) = (&stop, &ready);
            workers.push(scope.spawn(move || {
                arch::cpu::CPU.set(cpu);
                let mut pairs = 0;
                let mut live = vec![0usize; width];
                let mut order: Vec<_> = (0..width).collect();
                if random {
                    let mut seed = cpu + 1;
                    for i in (1..width).rev() {
                        seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                        order.swap(i, (seed >> 32) % (i + 1));
                    }
                }
                ready.wait();
                loop {
                    for f in &mut live {
                        *f = black_box(if BASE { OLD.alloc() } else { FRAMES.alloc() }.unwrap());
                    }
                    for &i in &order {
                        let page = black_box(live[i]);
                        if BASE {
                            OLD.dealloc(page)
                        } else {
                            FRAMES.dealloc(page)
                        }
                        .unwrap();
                    }
                    pairs += width;
                    if stop.load(Relaxed) {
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
        let (mut pairs, mut masks, mut end) = (0, 0, begin);
        for w in workers {
            let (p, m, t) = w.join().unwrap();
            pairs += p;
            masks += m;
            end = end.max(t);
        }
        assert!(if BASE {
            masks >= 2 * pairs
        } else {
            masks > 0 && masks < pairs
        });
        (
            pairs as f64 / (end - begin).as_secs_f64() / 1e6,
            masks as f64 / pairs as f64,
        )
    })
}

fn main() {
    const PAGES: usize = 1 << 21;
    let storage = Box::leak(vec![0; runs::Runs::words(PAGES)].into_boxed_slice());
    // No references to the frame map exist until installation.
    unsafe { heap::PHYSICAL.install(runs::Runs::new(0, PAGES, storage)) };
    FRAMES.insert(0..PAGES).unwrap();
    OLD.insert(0..PAGES).unwrap();
    let start = Instant::now();
    for width in [256, 4096] {
        for random in [false, true] {
            for n in [1, 4, 16, 32] {
                for rep in 0..5 {
                    for old in [rep % 2 == 0, rep % 2 != 0] {
                        let (speed, masks) = if old {
                            sample::<true>(n, width, random)
                        } else {
                            sample::<false>(n, width, random)
                        };
                        let kind = if random { "random" } else { "ordered" };
                        println!(
                            "{kind}-{width} {n} {rep} {} {speed:.5} {masks:.3}",
                            if old { "base" } else { "new" }
                        );
                        assert_eq!(FRAMES.counts(), (PAGES, PAGES));
                        assert_eq!(OLD.counts(), (PAGES, PAGES));
                    }
                }
            }
        }
    }
    eprintln!("elapsed {:?}", start.elapsed());
}
