//! Interrupt dispatch, independent of the controller. Syscalls and boot code
//! run with interrupts masked. They are taken at EL0 and in wait().
use super::timer;
use alloc::boxed::Box;
use core::arch::asm;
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

static CONTROLLER: Once<Box<dyn Controller>> = Once::new();

/// Install the controller of this board and start the periodic timer.
pub fn init(controller: Box<dyn Controller>) {
    let controller = CONTROLLER.call_once(|| controller);
    timer::start();
    controller.enable(Source::Timer);
}

pub fn dispatch(line: Line, from_user: bool) {
    let controller = CONTROLLER.get().expect("interrupt without a controller");
    while let Some(source) = controller.claim(line) {
        match source {
            Source::Timer => timer::tick(from_user),
            Source::Device(id) => panic!("unexpected device interrupt {id}"),
        }
        controller.complete(source);
    }
}

/// Sleep until an interrupt is pending and handle it. WFI also wakes up for
/// masked interrupts, so none can slip in before the core goes to sleep.
/// Apple cores from M4 on can lose register state in WFI and need another
/// way to idle on bare metal.
pub fn wait() {
    unsafe {
        asm!(
            "dsb sy",
            "wfi",
            "msr daifclr, #3",
            "isb",
            "msr daifset, #3",
            options(nostack)
        );
    }
}
