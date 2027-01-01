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
pub fn wait() {
    unsafe {
        // Apple cores from M4 on lose register state in WFI on bare metal.
        // Poll there until the power states are under control.
        #[cfg(not(feature = "apple"))]
        asm!("dsb sy", "wfi", options(nostack));
        asm!(
            "msr daifclr, #{lines}",
            "isb",
            "msr daifset, #{lines}",
            lines = const LINES,
            options(nostack)
        );
    }
}
