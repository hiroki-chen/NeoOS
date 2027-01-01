//! Interrupt dispatch, independent of the controller. A board installs one
//! with init().
use super::timer;
use crate::{drivers::IRQ_MANAGER, platform};
use alloc::boxed::Box;
use spin::Once;

/// An interrupt by meaning instead of by controller-specific number.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Source {
    Timer,
    Device(u32),
}

/// The exception line that signaled an interrupt. A GIC raises IRQs for all
/// sources. Apple cores deliver their timers as FIQs outside the AIC.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Line {
    Irq,
    Fiq,
}

pub trait Controller: Send + Sync {
    fn enable(&self, source: Source);
    /// Acknowledge the next pending interrupt on this line, if any.
    fn claim(&self, line: Line) -> Option<Source>;
    /// Called after the handler has quieted the source.
    fn complete(&self, source: Source);
}

/// DAIF bits of the lines in use. Without an AIC driver nothing can quiet an
/// Apple IRQ, so that line stays masked.
pub const LINES: u32 = if cfg!(feature = "apple") { 1 } else { 3 };

static CONTROLLER: Once<Box<dyn Controller>> = Once::new();

/// Install the controller of this board and start the periodic timer.
pub fn init(controller: Box<dyn Controller>) {
    let controller = CONTROLLER.call_once(|| controller);
    timer::start();
    controller.enable(Source::Timer);
}

/// Unmask the interrupt of a device that has a handler.
pub fn enable_irq(irq: u64) {
    if let Some(controller) = CONTROLLER.get() {
        controller.enable(Source::Device(irq as u32));
    }
}

/// Handle everything pending on this line. Returns true if the time slice of
/// the running thread is over.
pub(super) fn dispatch(line: Line) -> bool {
    let controller = CONTROLLER.get().expect("interrupt without a controller");
    let mut expired = false;
    while let Some(source) = controller.claim(line) {
        match source {
            Source::Timer => {
                expired |= timer::tick();
                platform::poll();
            }
            Source::Device(id) => {
                if let Err(errno) = IRQ_MANAGER.dispatch_irq(id as u64) {
                    kerror!("no handler for interrupt {id}: {errno:?}");
                }
            }
        }
        controller.complete(source);
    }
    expired
}
