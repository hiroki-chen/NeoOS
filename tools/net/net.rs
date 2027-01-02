//! Host regression tests for the kernel code. Substitute an IRQ flag, local
//! clock and in-memory DMA pages for privileged hardware operations.
#![allow(dead_code, unused_variables, unused_imports, unexpected_cfgs)]
extern crate alloc;
macro_rules! kdebug {
    ($($arg:tt)*) => {};
}
#[path = "../../kernel/src/error.rs"]
mod error;
mod frame_tests;
#[path = "../../kernel/src/sync/irq_alloc.rs"]
mod irq_alloc;
mod irq_tests;
#[path = "../../kernel/src/sync/mutex.rs"]
pub mod mutex;
#[path = "../../kernel/src/fs/pipe.rs"]
mod pipe;
#[path = "../../kernel/src/vfs.rs"]
mod vfs;
use arch::cpu::cpu_id;
use fs::epoll;
#[path = "../../kernel/src/process/fd.rs"]
mod fd;
mod fs;
mod once_tests;
mod pipe_tests;
mod poll_tests;
#[path = "../../kernel/src/sync/rcu.rs"]
mod rcu;
mod rcu_tests;
#[path = "../../kernel/src/sys/mod.rs"]
mod sys;
#[path = "../../kernel/src/arch/x86_64/tsc_sync.rs"]
mod tsc_sync;
mod unix_tests;
mod sync {
    pub use crate::mutex;
    pub use crate::once_tests::once::{LazyLock, OnceLock};
    pub use crate::rcu::RcuLock;
}
#[path = "../../kernel/src/net/mod.rs"]
mod net;
mod process;
#[path = "../../kernel/src/drivers/isomorphic_drivers/provider.rs"]
pub mod provider;
mod rr_tests;
#[path = "../../kernel/src/process/scheduler.rs"]
pub mod scheduler;
mod scheduler_tests;
#[path = "../../kernel/src/drivers/isomorphic_drivers/net/ethernet/structs.rs"]
pub mod structs;
mod e1000 {
    include!("../../kernel/src/drivers/isomorphic_drivers/net/ethernet/intel/e1000.rs");

    struct Dma;
    impl Provider for Dma {
        const PAGE_SIZE: usize = 4096;
        fn alloc_dma(n: usize) -> (usize, usize) {
            let addr = Box::into_raw(vec![0u8; n].into_boxed_slice()) as *mut u8 as usize;
            (addr, addr)
        }
        fn dealloc_dma(addr: usize, n: usize) {
            unsafe {
                drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                    addr as *mut u8,
                    n,
                )));
            }
        }
    }

    fn receive_batch(nic: &mut E1000<Dma>, mut budget: usize, frames: &mut Vec<Vec<u8>>) -> bool {
        let tail = nic.registers[E1000_RDT].read();
        while let Some((frame, _)) = nic.receive(&mut budget) {
            frames.push(frame.to_vec());
        }
        assert_eq!(nic.registers[E1000_RDT].read(), tail);
        nic.finish_rx()
    }

    #[test]
    fn borrowed_rx_keeps_dma_until_poll_end_and_respects_tx_backpressure() {
        let mmio = vec![0u32; 0x20000 / 4].leak();
        let mut nic = E1000::<Dma>::new(
            mmio.as_mut_ptr() as usize,
            0x20000,
            EthernetAddress::default(),
        );
        let ptr = nic.recv_buffers[0] as *mut u8;
        unsafe {
            core::ptr::write_bytes(ptr, 0xab, 64);
        }
        nic.recv_queue[0].len = 64;
        nic.recv_queue[0].status = 3;
        let mut budget = 1;
        nic.send_queue[0].status = 0;
        assert!(nic.receive(&mut budget).is_none());
        assert_eq!(budget, 1);
        assert!(nic.finish_rx());
        assert_eq!(nic.recv_queue[0].status, 3);
        nic.send_queue[0].status = 1;
        let (page, mut tx) = nic.receive(&mut budget).unwrap();
        assert_eq!(page.as_mut_ptr(), ptr);
        assert!(tx.send(page));
        assert_eq!(page, &[0xab; 64]);
        assert_eq!(budget, 0);
        assert_eq!(
            nic.registers[E1000_RDT].read(),
            nic.recv_queue.len() as u32 - 1
        );
        assert_eq!(nic.recv_queue[0].status, 0);
        nic.recv_queue[1].status = 1;
        assert!(nic.receive(&mut budget).is_none());
        assert!(nic.finish_rx());
        assert_eq!(nic.registers[E1000_RDT].read(), 0);
        // The final fragment of a discarded packet can arrive in a later poll.
        assert!(nic.receive(&mut 1).is_none());
        assert!(!nic.finish_rx());
        nic.recv_queue[2].status = 3;
        nic.recv_queue[2].len = 64;
        unsafe {
            core::ptr::write_bytes(nic.recv_buffers[2] as *mut u8, 1, 64);
        }
        assert!(nic.receive(&mut 1).is_none());
        assert!(!nic.finish_rx());
        assert_eq!(nic.stats.rx_dropped, 1);
        assert_eq!(nic.stats.rx_packets, 1);
        assert_eq!(nic.registers[E1000_RDT].read(), 2);
    }

    #[test]
    fn frames_and_ring_wrap() {
        let mmio = vec![0u32; 0x20000 / 4].leak();
        let mut nic = E1000::<Dma>::new(
            mmio.as_mut_ptr() as usize,
            0x20000,
            EthernetAddress::default(),
        );
        for (idx, val) in [0, 1, 2, 3, 4, 5, 6].into_iter().enumerate() {
            unsafe {
                core::ptr::write_bytes(nic.recv_buffers[idx] as *mut u8, val, 64);
            }
            nic.recv_queue[idx].len = 64;
            nic.recv_queue[idx].status = 3;
        }
        nic.recv_queue[3].error = 1;
        nic.recv_queue[4].len = 4097;
        nic.recv_queue[5].status = 1; // incomplete frame
        let mut frames = Vec::new();
        assert!(receive_batch(&mut nic, 2, &mut frames));
        assert_eq!(nic.registers[E1000_RDT].read(), 1);
        assert!(!receive_batch(&mut nic, 64, &mut frames));
        assert_eq!(frames, [vec![1; 64], vec![2; 64]]);
        assert_eq!(nic.registers[E1000_RDT].read(), 6);
        nic.rx_next = nic.recv_queue.len() - 1;
        nic.recv_queue.last_mut().unwrap().status = 3;
        nic.recv_queue[0].status = 3;
        unsafe {
            *(nic.recv_buffers[0] as *mut u8) = 7;
        }
        assert!(!receive_batch(&mut nic, 64, &mut frames));
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[2][0], 7);
        assert_eq!(nic.registers[E1000_RDT].read(), 0);
        assert!(nic.send(&[1; 64]));
        assert_eq!(nic.send_queue[0].len, 64);
        nic.send_queue[2].status = 0;
        assert!(!nic.can_send());
        nic.send_queue[2].status = 1;
        nic.send_queue[1].status = 0;
        assert!(!nic.send(&[1; 64]));
        assert_eq!((nic.stats.rx_packets, nic.stats.rx_bytes), (3, 192));
        assert_eq!((nic.stats.rx_errors, nic.stats.rx_dropped), (1, 5));
        assert_eq!((nic.stats.tx_packets, nic.stats.tx_bytes), (1, 64));
        assert_eq!(nic.stats.tx_dropped, 1);
    }
}

mod arch {
    pub const PAGE_SIZE: usize = 4096;
    pub mod cpu {
        use crate::sync::OnceLock;
        pub const MAX_CPU_NUM: usize = 2;
        thread_local! {pub static CPU: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };}
        pub fn cpu_id() -> usize {
            CPU.get()
        }
        pub fn local_cpu() -> Option<usize> {
            Some(CPU.get())
        }
        pub fn tsc() -> u64 {
            0
        }
        pub fn tsc_duration(cycles: u64) -> std::time::Duration {
            std::time::Duration::from_nanos(cycles)
        }
        pub static BSP_ID: OnceLock<u32> = OnceLock::new();
        pub static CPU_NUM: OnceLock<usize> = OnceLock::new();
    }
    pub mod io {
        #[derive(Debug)]
        pub struct IoVec;
    }
    pub mod interrupt {
        use std::cell::Cell;
        thread_local! {pub static IRQ:Cell<usize>=const { Cell::new(1) };}
        pub unsafe fn disable_and_store() -> usize {
            IRQ.with(|i| i.replace(0))
        }
        pub unsafe fn restore(flags: usize) {
            IRQ.with(|i| i.set(flags))
        }
        thread_local! {
            pub static ON_WAIT: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
        }
        pub fn wait() {
            if let Some(run) = ON_WAIT.take() {
                run();
            }
        }
        pub mod ipi {
            thread_local! {
                pub static KICKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
                pub static SLICES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
            }
            pub fn preempt_cpus(active: &[std::sync::atomic::AtomicU64]) {
                SLICES.set(active[0].load(std::sync::atomic::Ordering::Relaxed));
            }
            pub fn wake_cpu(target: usize) {
                if target != super::super::cpu::cpu_id() {
                    KICKS.set(KICKS.get() + 1);
                }
            }
            pub enum IpiType {
                Sched,
            }
            pub fn send_ipi(_: impl Fn(), _: Option<u8>, _: bool, _: IpiType) {}
        }
        pub mod timer {
            pub fn tick_microsecond() -> std::time::Duration {
                std::time::Duration::ZERO
            }
            pub fn monotonic() -> std::time::Duration {
                static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
                START.get_or_init(std::time::Instant::now).elapsed()
            }
        }
    }
}

mod random {
    pub fn next_u64() -> u64 {
        12345
    }
}

mod drivers;

#[test]
fn heap_masks_irqs_for_both_operations_and_restores_the_caller() {
    use arch::interrupt::IRQ;
    use std::alloc::{GlobalAlloc, Layout, System};

    struct Checked;
    unsafe impl GlobalAlloc for Checked {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            assert_eq!(IRQ.get(), 0);
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            assert_eq!(IRQ.get(), 0);
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    let heap = irq_alloc::IrqSafeAllocator::new(Checked);
    let layout = Layout::new::<[u8; 16384]>();
    for enabled in [0, 1] {
        IRQ.set(enabled);
        let ptr = unsafe { heap.alloc(layout) };
        assert!(!ptr.is_null());
        assert_eq!(IRQ.get(), enabled);
        unsafe { heap.dealloc(ptr, layout) };
        assert_eq!(IRQ.get(), enabled);
    }
}

/// A backing heap of limited size that counts the blocks it has lent out.
/// Like the kernel's, it reclaims the caches before giving up.
struct Backing {
    limit: usize,
    blocks: std::sync::atomic::AtomicUsize,
    rescue: fn(&dyn Fn(std::ptr::NonNull<u8>, std::alloc::Layout)),
}

impl Backing {
    const fn new(
        limit: usize,
        rescue: fn(&dyn Fn(std::ptr::NonNull<u8>, std::alloc::Layout)),
    ) -> Self {
        let blocks = std::sync::atomic::AtomicUsize::new(0);
        Self {
            limit,
            blocks,
            rescue,
        }
    }

    fn blocks(&self) -> usize {
        self.blocks.load(std::sync::atomic::Ordering::SeqCst)
    }
}

unsafe impl std::alloc::GlobalAlloc for Backing {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        use std::sync::atomic::Ordering::SeqCst;
        if self.blocks() >= self.limit {
            (self.rescue)(&|ptr, layout| unsafe { self.dealloc(ptr.as_ptr(), layout) });
            if self.blocks() >= self.limit {
                return std::ptr::null_mut();
            }
        }
        self.blocks.fetch_add(1, SeqCst);
        unsafe { std::alloc::System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        let old = self
            .blocks
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        assert_ne!(old, 0);
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
}

#[test]
fn heap_shortage_recovers_blocks_cached_by_other_cpus() {
    use arch::cpu::CPU;
    use std::alloc::{GlobalAlloc, Layout};
    static HEAP: irq_alloc::IrqSafeAllocator<Backing> =
        irq_alloc::IrqSafeAllocator::new(Backing::new(2, |free| HEAP.reclaim(free)));
    // One slab has seven slots of this size, all cached by CPU 1.
    let slot = Layout::from_size_align(1024, 1024).unwrap();
    let page = Layout::from_size_align(4096, 4096).unwrap();
    CPU.set(1);
    let first = unsafe { HEAP.alloc(slot) };
    let other = unsafe { HEAP.alloc(page) };
    assert!(!first.is_null() && !other.is_null());
    assert_eq!(HEAP.heap.blocks(), 2);
    // The slab stays live, so only its slots can satisfy CPU 0.
    CPU.set(0);
    let mut live = Vec::new();
    for _ in 0..6 {
        let p = unsafe { HEAP.alloc(slot) };
        assert!(!p.is_null() && p != first && !live.contains(&p));
        live.push(p);
    }
    assert!(unsafe { HEAP.alloc(slot) }.is_null());
    // Once empty, the slab in CPU 1's magazines can become a page.
    CPU.set(1);
    live.push(first);
    for p in live {
        unsafe { HEAP.dealloc(p, slot) };
    }
    CPU.set(0);
    let reused = unsafe { HEAP.alloc(page) };
    assert!(!reused.is_null());
    unsafe {
        HEAP.dealloc(reused, page);
        HEAP.dealloc(other, page);
    }
    HEAP.reclaim(|p, layout| unsafe { HEAP.heap.dealloc(p.as_ptr(), layout) });
    assert_eq!(HEAP.heap.blocks(), 0);
}

#[test]
fn small_heap_blocks_preserve_alignment_and_can_be_reclaimed() {
    use std::alloc::{GlobalAlloc, Layout, System};
    let heap = irq_alloc::IrqSafeAllocator::new(System);
    let small = Layout::from_size_align(97, 1).unwrap();
    let aligned = Layout::from_size_align(8, 128).unwrap();
    let first = unsafe { heap.alloc(small) };
    assert!(!first.is_null());
    unsafe { heap.dealloc(first, small) };
    let reused = unsafe { heap.alloc(aligned) };
    assert_eq!(first, reused);
    assert_eq!(reused as usize % 128, 0);
    unsafe { heap.dealloc(reused, aligned) };
    let mut returned = 0;
    heap.reclaim(|ptr, layout| {
        // The backing allocator owns the entire slab, never a slot.
        assert_eq!(layout, Layout::from_size_align(8192, 8192).unwrap());
        unsafe { System.dealloc(ptr.as_ptr(), layout) };
        returned += 1;
    });
    assert_eq!(returned, 1);
    heap.reclaim(|_, _| panic!("double free"));
}

#[test]
fn page_bursts_reuse_aligned_blocks_and_reclaim_once() {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::collections::BTreeSet;
    // The shared cache holds 4096 pages and this CPU two chains of eight.
    const CACHED: usize = 4096 + 16;
    let heap = irq_alloc::IrqSafeAllocator::new(Backing::new(usize::MAX, |_| {}));
    let bytes = Layout::from_size_align(4096, 1).unwrap();
    let page = Layout::from_size_align(4096, 4096).unwrap();
    let mut live = BTreeSet::new();
    for _ in 0..CACHED {
        let p = unsafe { heap.alloc(bytes) };
        assert!(!p.is_null());
        assert_eq!(p.addr() % 4096, 0);
        assert!(live.insert(p));
    }
    for &p in &live {
        unsafe { heap.dealloc(p, bytes) };
    }
    assert_eq!(heap.heap.blocks(), CACHED);
    let mut reused = Vec::new();
    for _ in 0..CACHED {
        let p = unsafe { heap.alloc(page) };
        assert!(live.remove(&p));
        reused.push(p);
    }
    heap.reclaim(|_, _| panic!("reclaimed a live page"));
    // Overflow the cache once. Only the excess returns to the heap.
    reused.push(unsafe { heap.alloc(page) });
    for p in reused {
        unsafe { heap.dealloc(p, page) };
        live.insert(p);
    }
    assert!((4096..=CACHED).contains(&heap.heap.blocks()));
    heap.reclaim(|ptr, layout| {
        assert_eq!(layout, page);
        assert!(live.remove(&ptr.as_ptr()));
        unsafe { heap.heap.dealloc(ptr.as_ptr(), layout) };
    });
    assert_eq!(heap.heap.blocks(), 0);
    heap.reclaim(|_, _| panic!("double free"));
}

#[test]
fn fragmented_slabs_return_only_when_empty() {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::collections::HashSet;
    let heap = irq_alloc::IrqSafeAllocator::new(Backing::new(usize::MAX, |_| {}));
    for order in 3..=10 {
        let n = 1 << order;
        let layout = Layout::from_size_align(n, n).unwrap();
        let mut slabs = HashSet::new();
        let mut keep = Vec::new();
        let mut other = Vec::new();
        for i in 0..4096 {
            let ptr = unsafe { heap.alloc(layout) };
            assert!(!ptr.is_null());
            assert_eq!(ptr as usize % n, 0);
            unsafe { ptr.write_bytes(i as u8, n) };
            if slabs.insert(ptr as usize / 8192) {
                keep.push((ptr, i as u8));
            } else {
                other.push((ptr, i as u8));
            }
        }
        let release = |(ptr, byte): (*mut u8, u8)| unsafe {
            assert!(std::slice::from_raw_parts(ptr, n)
                .iter()
                .all(|&b| b == byte));
            heap.dealloc(ptr, layout);
        };
        other.into_iter().rev().for_each(release);
        heap.reclaim(|_, _| panic!("reclaimed a live slab"));
        while !keep.is_empty() {
            release(keep.swap_remove(keep.len() / 2));
        }
        // 64 empty slabs, and those of 64 slots in this CPU's magazines.
        assert!((64.min(slabs.len())..=128).contains(&heap.heap.blocks()));
        heap.reclaim(|ptr, layout| {
            assert!(slabs.remove(&(ptr.as_ptr() as usize / 8192)));
            unsafe { heap.heap.dealloc(ptr.as_ptr(), layout) };
        });
        assert_eq!(heap.heap.blocks(), 0);
    }
}

#[test]
fn slab_allocations_can_be_freed_by_other_cpus() {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::Barrier;
    let heap = irq_alloc::IrqSafeAllocator::new(Backing::new(usize::MAX, |_| {}));
    let barrier = Barrier::new(4);
    let layout = Layout::from_size_align(257, 8).unwrap();
    let queues = [const { std::sync::Mutex::new(Vec::<usize>::new()) }; 4];
    std::thread::scope(|scope| {
        for cpu in 0..4 {
            let (heap, queues, barrier) = (&heap, &queues, &barrier);
            scope.spawn(move || {
                // The stub has two CPUs. The others use the shared lists.
                arch::cpu::CPU.set(cpu);
                for round in 0..12 {
                    if cpu == 3 && round % 4 == 3 {
                        heap.reclaim(|p, layout| unsafe { heap.heap.dealloc(p.as_ptr(), layout) });
                    }
                    for _ in 0..512 {
                        let p = unsafe { heap.alloc(layout) };
                        assert!(!p.is_null());
                        unsafe { p.write_bytes(cpu as u8, layout.size()) };
                        queues[cpu].lock().unwrap().push(p.expose_provenance());
                    }
                    barrier.wait();
                    let from = (cpu + 1) % 4;
                    for addr in queues[from].lock().unwrap().drain(..) {
                        let p = std::ptr::with_exposed_provenance_mut::<u8>(addr);
                        unsafe {
                            assert_eq!(p.read(), from as u8);
                            heap.dealloc(p, layout);
                        }
                    }
                    barrier.wait();
                }
            });
        }
    });
    heap.reclaim(|p, layout| unsafe { heap.heap.dealloc(p.as_ptr(), layout) });
    assert_eq!(heap.heap.blocks(), 0);
}

#[test]
fn exclusion_and_nested_irq_restore() {
    use arch::interrupt::IRQ;
    let a = mutex::SpinLockNoInterrupt::new(());
    let b = mutex::SpinLockNoInterrupt::new(());
    let outer = a.lock();
    drop(b.lock());
    assert_eq!(IRQ.get(), 0);
    drop(outer);
    assert_eq!(IRQ.get(), 1);
    let lock = mutex::SpinLock::new(0);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..20000 {
                    *lock.lock() += 1;
                }
            });
        }
    });
    assert_eq!(*lock.lock(), 80000);
}

#[test]
fn scheduler_skips_sleepers_and_preserves_wake_during_poll() {
    use std::{
        future::poll_fn,
        sync::{
            atomic::{AtomicUsize, Ordering::SeqCst},
            Arc,
        },
        task::Poll,
    };
    arch::cpu::CPU_NUM.get_or_init(|| 2);
    let sched = scheduler::Scheduler::new(scheduler::Fifo::new());
    sched.init();
    let polls = Arc::new(AtomicUsize::new(0));
    let count = polls.clone();
    sched.spawn(
        poll_fn(move |cx| {
            if count.fetch_add(1, SeqCst) == 0 {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }),
        Arc::new(AtomicUsize::new(0)),
        None,
    );
    let other = Arc::new(AtomicUsize::new(0));
    let count = other.clone();
    sched.spawn(
        async move {
            for _ in 0..8 {
                count.fetch_add(1, SeqCst);
                scheduler::wait_for_interrupt().await;
            }
        },
        Arc::new(AtomicUsize::new(0)),
        None,
    );
    // A poll that wakes itself stays runnable without another interrupt.
    assert!(sched.start_schedule());
    assert!(sched.start_schedule());
    assert!(sched.start_schedule());
    assert!(!sched.start_schedule());
    assert_eq!(polls.load(SeqCst), 2);
    assert_eq!(other.load(SeqCst), 1);
    for _ in 0..16 {
        scheduler::notify_waiters();
        sched.start_schedule();
    }
    assert_eq!(polls.load(SeqCst), 2);
    assert_eq!(other.load(SeqCst), 8);
}

#[test]
fn scheduler_publishes_each_cpu_queue_once() {
    use arch::cpu::{CPU, CPU_NUM};
    use std::sync::{atomic::AtomicUsize, Arc};

    CPU_NUM.get_or_init(|| 2);
    let sched = scheduler::Scheduler::new(scheduler::Fifo::new());
    sched.init();
    std::thread::scope(|scope| {
        for cpu in 0..2 {
            let sched = &sched;
            scope.spawn(move || {
                CPU.set(cpu);
                for _ in 0..128 {
                    let target = 1 - cpu;
                    sched.spawn(
                        async move { assert_eq!(CPU.get(), target) },
                        Arc::new(AtomicUsize::new(target)),
                        None,
                    );
                }
            });
        }
    });
    // Repeating initialization must preserve work already queued remotely.
    sched.init();
    for cpu in 0..2 {
        CPU.set(cpu);
        for _ in 0..128 {
            assert!(sched.start_schedule());
        }
        assert!(!sched.start_schedule());
    }
    CPU.set(0);
}

#[test]
fn scheduler_moves_a_yielding_task_to_the_selected_cpu_once() {
    use arch::cpu::{CPU, CPU_NUM};
    use std::{
        future::poll_fn,
        sync::{
            atomic::{AtomicUsize, Ordering::SeqCst},
            Arc,
        },
        task::Poll,
    };
    CPU_NUM.get_or_init(|| 2);
    let sched = scheduler::Scheduler::new(scheduler::Fifo::new());
    sched.init();
    let target = Arc::new(AtomicUsize::new(0));
    let selected = target.clone();
    sched.spawn(
        poll_fn(move |cx| {
            if selected.load(SeqCst) == 0 {
                assert_eq!(CPU.get(), 0);
                selected.store(1, SeqCst);
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                assert_eq!(CPU.get(), 1);
                Poll::Ready(())
            }
        }),
        target,
        None,
    );
    assert!(sched.start_schedule());
    assert!(!sched.start_schedule());
    CPU.set(1);
    assert!(sched.start_schedule());
    assert!(!sched.start_schedule());
    CPU.set(0);
}

#[test]
fn cpus_agree_on_a_clock_unless_one_is_offset() {
    use std::time::Instant;
    let epoch = Instant::now();
    // A lagging CPU is noticed whichever one it is, as is a leading one.
    for (slow, skew) in [(0, 0), (0, 1), (3, 1), (2, 3)] {
        let agreement = tsc_sync::Agreement::new();
        std::thread::scope(|scope| {
            for cpu in 0..4 {
                let agreement = &agreement;
                scope.spawn(move || {
                    let ahead = if (cpu == slow) == (skew == 3) {
                        skew
                    } else {
                        0
                    };
                    let clock = || epoch.elapsed().as_nanos() as u64 + ahead * 5_000_000;
                    assert_eq!(agreement.check(4, clock), skew == 0);
                });
            }
        });
    }
}

#[test]
fn poll_layout_and_masks() {
    use crate::vfs::PollStatus;
    assert_eq!(size_of::<sys::Pollfd>(), 8);
    assert_eq!(std::mem::offset_of!(sys::Pollfd, revents), 6);
    assert_eq!(size_of::<sys::EpollEvent>(), 12);
    let mask = |req, read, write| {
        sys::poll_mask(
            req,
            PollStatus {
                read,
                write,
                error: false,
            },
            false,
        )
    };
    assert_eq!(mask(1, true, false), 1);
    assert_eq!(mask(1, false, true), 0);
    assert_eq!(mask(5, true, true), 5);
    assert_eq!(
        sys::poll_mask(
            0,
            PollStatus {
                read: false,
                write: false,
                error: true
            },
            true
        ),
        24
    );
}

// Tests sharing SOCKET_SET must not poll or close each other's sockets.
static NETWORK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn loopback() -> (smoltcp::phy::Loopback, std::sync::Arc<drivers::Ethernet>) {
    use smoltcp::{
        iface::{Config, Interface},
        phy::{Loopback, Medium},
        wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr},
    };
    let mut dev = Loopback::new(Medium::Ethernet);
    let mut config = Config::new();
    config.hardware_addr = Some(HardwareAddress::Ethernet(EthernetAddress([
        2, 0, 0, 0, 0, 1,
    ])));
    let mut interface = Interface::new(config, &mut dev);
    let ip = IpAddress::v4(192, 168, 179, 233);
    interface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(ip, 24)).unwrap());
    let driver = std::sync::Arc::new(drivers::Ethernet(std::sync::Mutex::new(interface)));
    drivers::NETWORK_DRIVERS.replace(vec![driver.clone()]);
    (dev, driver)
}

#[test]
fn network_table_removal_preserves_an_in_flight_snapshot() {
    use crate::{
        drivers::NETWORK_DRIVERS,
        net::{Socket, UdpStream},
    };
    use std::sync::Arc;

    let _guard = NETWORK.lock().unwrap();
    let (_, driver) = loopback();
    let weak = Arc::downgrade(&driver);
    drop(driver);
    let poll = NETWORK_DRIVERS.read();
    NETWORK_DRIVERS.replace(Vec::new());
    assert_eq!(poll[0].ipv4_addr().unwrap().0, [192, 168, 179, 233]);
    let client = UdpStream::new(Default::default());
    assert_eq!(
        client.write(b"query", Some(([192, 168, 179, 233], 53).into())),
        Err(error::Errno::ENETUNREACH)
    );
    drop(poll);
    NETWORK_DRIVERS.synchronize();
    assert!(weak.upgrade().is_none());
}

#[test]
fn cold_dns_and_gateway_do_not_serialize_arp_discovery() {
    use net::arp::companion_request;
    use smoltcp::{
        iface::SocketSet,
        phy::{Device, RxToken, TxToken},
        socket::udp::{PacketBuffer, PacketMetadata, Socket},
        time::Instant,
        wire::{ArpOperation, ArpPacket, EthernetAddress, EthernetFrame, Ipv4Address},
    };

    let _guard = NETWORK.lock().unwrap();
    let (mut dev, driver) = loopback();
    let mut iface = driver.0.lock().unwrap();
    let gateway = Ipv4Address::new(192, 168, 179, 1);
    let dns = Ipv4Address::new(192, 168, 179, 3);
    let resolver = Some("192.168.179.3");
    iface.routes_mut().add_default_ipv4_route(gateway).unwrap();
    let buffer = || PacketBuffer::new(vec![PacketMetadata::EMPTY], vec![0; 64]);
    let mut udp = Socket::new(buffer(), buffer());
    udp.bind(10000).unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(udp);

    // Cold boot, then repeat after the 60 s neighbor lifetime.
    for start in [0, 65_000] {
        let now = Instant::from_millis(start);
        let udp = sockets.get_mut::<Socket>(handle);
        udp.send_slice(b"query", (dns, 53).into()).unwrap();
        iface.poll(now, &mut dev, &mut sockets);
        let mut request = dev.receive(now).unwrap().0.consume(|bytes| bytes.to_vec());
        let mut probe = request.clone();
        assert!(companion_request(&mut probe, gateway, None).is_none());
        assert!(companion_request(&mut probe, gateway, Some("")).is_none());
        assert_eq!(probe, request);
        companion_request(&mut probe, gateway, resolver).unwrap();

        // The reverse order should prefetch DNS from the gateway probe.
        let mut reverse = probe.clone();
        assert_eq!(
            companion_request(&mut reverse, gateway, resolver).unwrap(),
            request
        );
        let mut unrelated = request.clone();
        let mut frame = EthernetFrame::new_checked(unrelated.as_mut_slice()).unwrap();
        ArpPacket::new_checked(frame.payload_mut())
            .unwrap()
            .set_target_protocol_addr(&[192, 168, 179, 42]);
        assert!(companion_request(&mut unrelated, gateway, resolver).is_none());

        // Simulate both Ethernet replies with distinct MACs.
        for (bytes, peer) in [(&mut request, dns), (&mut probe, gateway)] {
            let mut frame = EthernetFrame::new_checked(bytes.as_mut_slice()).unwrap();
            let local = frame.src_addr();
            let remote = EthernetAddress([2, 1, 2, 3, 4, peer.0[3]]);
            frame.set_dst_addr(local);
            frame.set_src_addr(remote);
            let mut arp = ArpPacket::new_checked(frame.payload_mut()).unwrap();
            assert_eq!(arp.operation(), ArpOperation::Request);
            assert_eq!(arp.target_protocol_addr(), peer.as_bytes());
            arp.set_operation(ArpOperation::Reply);
            arp.set_target_hardware_addr(local.as_bytes());
            arp.set_source_hardware_addr(remote.as_bytes());
            arp.set_target_protocol_addr(&[192, 168, 179, 233]);
            arp.set_source_protocol_addr(peer.as_bytes());
            assert!(companion_request(bytes, gateway, resolver).is_none());
            dev.transmit(now)
                .unwrap()
                .consume(bytes.len(), |buf| buf.copy_from_slice(bytes));
        }
        iface.poll(Instant::from_millis(start + 2), &mut dev, &mut sockets);
        // A one-packet TX queue must drain immediately for off-link traffic
        // even though the interface's one-second ARP timer is still active.
        let udp = sockets.get_mut::<Socket>(handle);
        udp.send_slice(b"first", (Ipv4Address::new(192, 0, 2, 1), 1234).into())
            .unwrap();
        iface.poll(Instant::from_millis(start + 5), &mut dev, &mut sockets);
        assert!(sockets.get::<Socket>(handle).can_send());
    }
    drivers::NETWORK_DRIVERS.replace(Vec::new());
}

#[test]
fn tcp_backlog_skips_closed_slots_and_preserves_accepted_streams() {
    use crate::net::{Shutdown, Socket, TcpStream, SOCKET_SET};
    use error::Errno;
    use smoltcp::{socket::tcp::Socket as Tcp, time::Instant};
    let _guard = NETWORK.lock().unwrap();
    let (mut dev, driver) = loopback();
    let mut server = TcpStream::new(Default::default());
    server.bind(([0, 0, 0, 0], 8080).into()).unwrap();
    server.listen(2).unwrap();
    assert!(matches!(server.accept(), Err(Errno::EAGAIN)));
    let mut clients = Vec::new();
    for port in [40001u16, 40002] {
        let mut client = TcpStream::new(Default::default());
        client.bind(([0, 0, 0, 0], port).into()).unwrap();
        assert_eq!(
            client.connect(([192, 168, 179, 233], 8080).into()),
            Err(Errno::EINPROGRESS)
        );
        assert_eq!(client.finish_connect(), Err(Errno::EAGAIN));
        clients.push(client);
    }
    let mut advance = |from| {
        let mut interface = driver.0.lock().unwrap();
        let mut sets = SOCKET_SET.lock();
        let set = sets.stack(net::Network::Ethernet);
        for n in from..from + 16 {
            interface.poll(Instant::from_millis(n), &mut dev, set);
        }
    };
    advance(0);
    for client in &clients {
        client.finish_connect().unwrap();
    }
    {
        let mut sets = SOCKET_SET.lock();
        let set = sets.stack(net::Network::Ethernet);
        // Other tests can leave sockets in TIME-WAIT in the shared set.
        let first = set
            .iter()
            .find_map(|(handle, socket)| {
                let smoltcp::socket::Socket::Tcp(tcp) = socket else {
                    return None;
                };
                (tcp.local_endpoint()?.port == 8080 && tcp.remote_endpoint()?.port == 40001)
                    .then_some(handle)
            })
            .unwrap();
        set.get_mut::<Tcp>(first).abort();
    }
    assert!(server.poll().unwrap().read);
    let mut child = server.accept().unwrap();
    let port = child.peer_addr().unwrap().port();
    assert_eq!(port, 40002);
    assert_eq!(child.addr().unwrap().port(), 8080);
    assert!(!server.poll().unwrap().read);
    let copy = server.clone();
    drop(server);
    let mut other = TcpStream::new(Default::default());
    assert_eq!(
        other.bind(([0, 0, 0, 0], 8080).into()),
        Err(Errno::EADDRINUSE)
    );
    drop(copy);
    other.bind(([0, 0, 0, 0], 8080).into()).unwrap();
    assert_eq!(child.read(&mut []).unwrap().0, 0);
    assert_eq!(child.read(&mut [0]), Err(Errno::EAGAIN));
    // Allow a full TLS record to arrive before the receiver is scheduled.
    let burst = vec![0x42; 16 * 1024];
    net::service_io();
    assert!(!net::poll_pending());
    assert_eq!(clients[1].write(&burst, None), Ok(burst.len()));
    assert!(net::poll_pending());
    net::service_io();
    advance(20);
    let mut received = vec![0; burst.len()];
    assert_eq!(child.read(&mut received).unwrap().0, burst.len());
    assert_eq!(received, burst);
    assert!(
        net::poll_pending(),
        "a reader can reopen the receive window"
    );
    assert_eq!(child.write(b"test", None), Ok(4));
    child.shutdown(Shutdown::Write).unwrap();
    assert_eq!(child.write(b"x", None), Err(Errno::EPIPE));
    advance(40);
    let mut data = [0; 4];
    assert_eq!(clients[1].read(&mut data).unwrap().0, 4);
    assert_eq!(&data, b"test");
    assert_eq!(clients[1].read(&mut data).unwrap().0, 0);
    child.shutdown(Shutdown::Read).unwrap();
    assert_eq!(child.read(&mut [0]).unwrap().0, 0);
    drivers::NETWORK_DRIVERS.replace(Vec::new());
}

#[test]
fn active_download_buffers_a_second_window_and_wraps_on_small_reads() {
    use crate::net::{Socket, TcpStream, SOCKET_SET};
    use error::Errno;
    use smoltcp::time::Instant;
    let _guard = NETWORK.lock().unwrap();
    let (mut dev, driver) = loopback();
    let mut server = TcpStream::new(Default::default());
    server.bind(([0, 0, 0, 0], 8099).into()).unwrap();
    server.listen(1).unwrap();
    let mut client = TcpStream::new(Default::default());
    assert_eq!(
        client.connect(([192, 168, 179, 233], 8099).into()),
        Err(Errno::EINPROGRESS)
    );
    let mut now = 0;
    let mut deliver = || {
        let mut iface = driver.0.lock().unwrap();
        let mut sets = SOCKET_SET.lock();
        let set = sets.stack(net::Network::Ethernet);
        for _ in 0..32 {
            iface.poll(Instant::from_millis(now), &mut dev, set);
            now += 1;
        }
    };
    deliver();
    client.finish_connect().unwrap();
    let mut sender = server.accept().unwrap();
    // Queue 96 KiB before reading, then repeat across the receive-ring end.
    for round in 0..3 {
        let mut expected = Vec::new();
        for i in 0..3 {
            let payload = vec![round * 3 + i + 1; 32768];
            assert_eq!(sender.write(&payload, None), Ok(payload.len()));
            expected.extend_from_slice(&payload);
            deliver();
        }
        let mut actual = vec![0u8; expected.len()];
        for part in actual.chunks_mut(4093) {
            assert_eq!(client.read(part).unwrap().0, part.len());
        }
        assert_eq!(actual, expected);
        assert_eq!(client.read(&mut [0]), Err(Errno::EAGAIN));
        deliver();
    }
    client.shutdown(net::Shutdown::Write).unwrap();
    deliver();
    sender.shutdown(net::Shutdown::Write).unwrap();
    deliver();
    drop((client, sender, server));
    drivers::NETWORK_DRIVERS.replace(Vec::new());
    net::service_io();
}

#[test]
fn udp_autobind_poll_and_connected_peer_filter() {
    use crate::net::{Socket, UdpStream, SOCKET_SET};
    use error::Errno;
    use smoltcp::time::Instant;
    let _guard = NETWORK.lock().unwrap();
    let mut client = UdpStream::new(Default::default());
    let server_addr = ([192, 168, 179, 233], 53).into();
    assert_eq!(
        client.write(b"query", Some(server_addr)),
        Err(Errno::ENETUNREACH)
    );
    let (mut dev, driver) = loopback();
    let mut advance = |start| {
        let mut interface = driver.0.lock().unwrap();
        let mut sets = SOCKET_SET.lock();
        let set = sets.stack(net::Network::Ethernet);
        for n in start..start + 8 {
            interface.poll(Instant::from_millis(n), &mut dev, set);
        }
    };
    let mut server = UdpStream::new(Default::default());
    server.bind(([0, 0, 0, 0], 53).into()).unwrap();
    let mut other = UdpStream::new(Default::default());
    assert_eq!(other.bind(server_addr), Err(Errno::EADDRINUSE));
    let mut buf = [0; 8];
    client.set_nonblocking(true).unwrap();
    client.set_cloexec(true);
    let mut copy = client.clone();
    assert!(copy.nonblocking());
    copy.set_cloexec(false);
    assert!(client.cloexec());
    assert_eq!(copy.read(&mut buf), Err(Errno::EAGAIN));
    assert!(!client.poll().unwrap().read);
    assert_eq!(copy.write(b"query", Some(server_addr)), Ok(5));
    let port = client.addr().unwrap().port();
    assert!(port >= 49152);
    advance(0);
    assert!(server.poll().unwrap().read);
    let (n, client_addr) = server.read(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"query");
    assert_eq!(client_addr.unwrap().port(), port);
    assert_eq!(server.read(&mut buf), Err(Errno::EAGAIN));
    client.connect(server_addr).unwrap();
    assert_eq!(other.write(b"noise", client_addr), Ok(5));
    advance(10);
    assert!(!copy.poll().unwrap().read);
    assert_eq!(server.write(b"response", client_addr), Ok(8));
    advance(20);
    assert!(client.poll().unwrap().read);
    assert_eq!(copy.read(&mut buf), Ok((8, Some(server_addr))));
    assert_eq!(&buf, b"response");
    assert_eq!(copy.write(&[], None), Ok(0));
    advance(30);
    assert_eq!(server.read(&mut buf), Ok((0, client_addr)));
    assert_eq!(copy.write(&[0; 1473], None), Err(Errno::EMSGSIZE));
    drop(server);
    UdpStream::new(Default::default())
        .bind(server_addr)
        .unwrap();
    drivers::NETWORK_DRIVERS.replace(Vec::new());
}

#[test]
fn echo_limits_transmit_and_isolates_sockets_with_the_same_user_id() {
    use crate::net::{RawSocket, Socket, SOCKET_SET};
    use error::Errno;
    use smoltcp::{
        time::Instant,
        wire::{Icmpv4Packet, Ipv4Packet},
    };
    let _guard = NETWORK.lock().unwrap();
    let (mut dev, driver) = loopback();
    let local = ([192, 168, 179, 233], 0).into();
    let mut first = RawSocket::echo(true, Default::default()).unwrap();
    let second = RawSocket::echo(true, Default::default()).unwrap();
    let dgram = RawSocket::echo(false, Default::default()).unwrap();
    let request = [8, 0, 0, 0, 0x12, 0x34, 0, 1, 0x55];
    assert_eq!(
        first.bind(([192, 168, 179, 1], 0).into()),
        Err(Errno::EADDRNOTAVAIL)
    );
    assert_eq!(
        first.setsockopt(sys::SocketOptions::IpHdrincl, vec![1, 0, 0, 0]),
        Err(Errno::EPERM)
    );
    assert_eq!(first.write(&[0; 8], Some(local)), Err(Errno::EPERM));
    assert_eq!(
        first.write(&[8, 1, 0, 0, 0, 0, 0, 1], Some(local)),
        Err(Errno::EPERM)
    );
    assert_eq!(first.write(&request[..4], Some(local)), Err(Errno::EINVAL));
    assert_eq!(
        first.write(&request, Some(([192, 168, 179, 255], 0).into())),
        Err(Errno::EACCES)
    );
    assert_eq!(first.write(&request, Some(local)), Ok(request.len()));
    assert_eq!(dgram.write(&request, Some(local)), Ok(request.len()));
    {
        let mut iface = driver.0.lock().unwrap();
        let mut sets = SOCKET_SET.lock();
        let sockets = sets.stack(net::Network::Ethernet);
        for n in 0..12 {
            iface.poll(Instant::from_millis(n), &mut dev, sockets);
        }
    }
    let mut buf = [0u8; 128];
    assert!(!second.poll().unwrap().read);
    assert_eq!(second.read(&mut buf), Err(Errno::EAGAIN));
    assert!(first.poll().unwrap().read);
    let (n, from) = first.clone().read(&mut buf).unwrap();
    assert_eq!(from, Some(local));
    let ip = Ipv4Packet::new_checked(&buf[..n]).unwrap();
    // smoltcp answers locally with a TTL of 64. Preserve the incoming
    // IPv4 header when restoring the application's ICMP identifier.
    assert_eq!(ip.hop_limit(), 64);
    assert!(ip.verify_checksum());
    let reply = Icmpv4Packet::new_checked(ip.payload()).unwrap();
    assert!(reply.verify_checksum());
    assert_eq!(reply.echo_ident(), 0x1234);
    assert_eq!(reply.data(), &[0x55]);
    assert!(!first.poll().unwrap().read);
    let (n, _) = dgram.read(&mut buf).unwrap();
    assert_eq!(n, request.len());
    let reply = Icmpv4Packet::new_checked(&buf[..n]).unwrap();
    assert_eq!(reply.echo_ident(), dgram.addr().unwrap().port());
    assert!(reply.verify_checksum());
    drivers::NETWORK_DRIVERS.replace(Vec::new());
}

#[test]
fn private_namespaces_have_separate_udp_ports_and_start_with_loopback_down() {
    use crate::net::{NetNamespace, Network, Socket, UdpStream};
    let a = NetNamespace::new(4, 1);
    let b = NetNamespace::new(5, 1);
    let devices = a.devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].network(), Network::Loopback);
    assert!(!devices[0].link_up());
    let addr = ([0, 0, 0, 0], 8192).into();
    let mut first = UdpStream::new(a.clone());
    first.bind(addr).unwrap();
    assert_eq!(UdpStream::new(a).bind(addr), Err(error::Errno::EADDRINUSE));
    UdpStream::new(b).bind(addr).unwrap();
}
