//! Publish complete handler tables. An IRQ can interrupt a writer on the
//! same CPU, so dispatch must never acquire the registration lock.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};

use super::Driver;
use crate::{
    arch::interrupt::enable_irq,
    error::{Errno, KResult},
    sync::RcuLock,
};

#[derive(Clone, Default)]
struct Routes {
    devices: BTreeMap<u64, Vec<Arc<dyn Driver>>>,
    all: Vec<Arc<dyn Driver>>,
}

pub struct IrqManager {
    routes: RcuLock<Routes>,
    // The root controller programs a shared IOAPIC register selector.
    // Serialize registration through unmasking, outside the IRQ read path.
    controller: Option<spin::Mutex<()>>,
}

impl IrqManager {
    pub fn new(is_root: bool) -> Self {
        Self {
            routes: RcuLock::new(Routes::default()),
            controller: is_root.then(|| spin::Mutex::new(())),
        }
    }

    /// Task or boot context only. Publish before unmasking the IRQ so
    /// even an interrupt delivered by enable_irq can find its driver.
    pub fn register_irq(&self, irq: u64, driver: Arc<dyn Driver>, all: bool) {
        let controller = self.controller.as_ref().map(|lock| lock.lock());
        self.routes.update(|current| {
            let mut next = current.clone();
            if all {
                next.all.push(driver);
            } else {
                next.devices.entry(irq).or_default().push(driver);
            }
            next
        });
        if controller.is_some() {
            enable_irq(irq);
        }
    }

    /// Unpublish the route and wait for in-flight dispatches to finish.
    /// Call from task context, without holding locks needed by the handler.
    pub fn remove_irq(&self, irq: u64, driver: Arc<dyn Driver>, all: bool) {
        let id = driver.uuid();
        {
            let _controller = self.controller.as_ref().map(|lock| lock.lock());
            self.routes.update(|current| {
                let mut next = current.clone();
                if all {
                    next.all.retain(|d| d.uuid() != id);
                } else if let Some(devices) = next.devices.get_mut(&irq) {
                    devices.retain(|d| d.uuid() != id);
                    if devices.is_empty() {
                        next.devices.remove(&irq);
                    }
                }
                next
            });
        }
        self.routes.synchronize();
    }

    pub fn dispatch_irq(&self, irq: u64) -> KResult<()> {
        // Pin the same version for the specific and catch-all handlers.
        let routes = self.routes.read();
        let specific = routes.devices.get(&irq).into_iter().flatten();
        for driver in specific.chain(&routes.all) {
            if driver.dispatch(Some(irq)) {
                return Ok(());
            }
        }
        Err(Errno::ENODEV)
    }
}
