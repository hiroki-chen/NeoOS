//! Exercise the kernel routing path with a simulated IOAPIC.
use crate::error::Errno;
use std::{
    cell::RefCell,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

#[path = "../../kernel/src/irq/manager.rs"]
mod manager;
use manager::IrqManager;

trait Driver: Send + Sync {
    fn dispatch(&self, irq: Option<u64>) -> bool;
    fn uuid(&self) -> &'static str;
}

struct Handler(&'static str, Box<dyn Fn(u64) -> bool + Send + Sync>);

impl Driver for Handler {
    fn dispatch(&self, irq: Option<u64>) -> bool {
        (self.1)(irq.unwrap())
    }
    fn uuid(&self) -> &'static str {
        self.0
    }
}

thread_local! {
    static ROOT: RefCell<Option<Arc<IrqManager>>> = const { RefCell::new(None) };
}

// An IRQ can arrive on this very CPU as soon as the line is unmasked.
pub fn enable_irq(irq: u64) {
    ROOT.with(|root| root.borrow().as_ref().unwrap().dispatch_irq(irq).unwrap());
}

#[test]
fn interrupt_during_unmask_sees_the_new_route() {
    let manager = Arc::new(IrqManager::new(true));
    let called = Arc::new(AtomicUsize::new(0));
    let count = called.clone();
    let device = Handler(
        "serial",
        Box::new(move |irq| {
            assert_eq!(irq, 4);
            count.fetch_add(1, Ordering::Relaxed);
            true
        }),
    );
    ROOT.with(|root| root.replace(Some(manager.clone())));
    manager.register_irq(4, Arc::new(device), false);
    ROOT.with(|root| root.take());
    assert_eq!(called.load(Ordering::Relaxed), 1);
}

#[test]
fn shared_irq_tries_specific_handlers_before_fallback() {
    let manager = IrqManager::new(false);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let handler = |id, handles| {
        let log = calls.clone();
        Arc::new(Handler(
            id,
            Box::new(move |irq| {
                log.lock().unwrap().push((id, irq));
                handles
            }),
        ))
    };
    let fallback = handler("all", true);
    let second = handler("second", true);
    manager.register_irq(0, fallback.clone(), true);
    manager.register_irq(5, handler("first", false), false);
    manager.register_irq(5, second.clone(), false);
    manager.dispatch_irq(5).unwrap();
    manager.remove_irq(5, second, false);
    manager.dispatch_irq(5).unwrap();
    manager.remove_irq(0, fallback, true);
    assert_eq!(manager.dispatch_irq(6), Err(Errno::ENODEV));
    assert_eq!(
        *calls.lock().unwrap(),
        [("first", 5), ("second", 5), ("first", 5), ("all", 5)]
    );
}

#[test]
fn irq_removal_waits_for_old_handler_while_new_dispatch_skips_it() {
    const TIMEOUT: Duration = Duration::from_secs(5);
    let manager = Arc::new(IrqManager::new(false));
    let (entered_tx, entered) = mpsc::channel();
    let (resume, resume_rx) = mpsc::channel();
    let (done_tx, done) = mpsc::channel();
    let first = AtomicBool::new(true);
    let resume_rx = Mutex::new(resume_rx);
    let device = Arc::new(Handler(
        "slow",
        Box::new(move |_| {
            if first.swap(false, Ordering::Relaxed) {
                entered_tx.send(()).unwrap();
                resume_rx.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
            }
            true
        }),
    ));
    manager.register_irq(9, device.clone(), false);
    let reader = manager.clone();
    let active = thread::spawn(move || reader.dispatch_irq(9));
    entered.recv_timeout(TIMEOUT).unwrap();
    let writer = manager.clone();
    let removing = thread::spawn(move || {
        writer.remove_irq(9, device, false);
        done_tx.send(()).unwrap();
    });
    let deadline = Instant::now() + TIMEOUT;
    while manager.dispatch_irq(9).is_ok() {
        assert!(Instant::now() < deadline, "new route was never published");
        thread::yield_now();
    }
    assert_eq!(done.try_recv(), Err(mpsc::TryRecvError::Empty));
    resume.send(()).unwrap();
    active.join().unwrap().unwrap();
    done.recv_timeout(TIMEOUT).unwrap();
    removing.join().unwrap();
}
