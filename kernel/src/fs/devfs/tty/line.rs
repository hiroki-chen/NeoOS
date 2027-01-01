//! The lock of a terminal line. Input, flow control, ioctls and closes all
//! change what poll reports for either side. Compare that on unlocking
//! instead of notifying the pollers from each of those places.
use super::Input;
use crate::{
    process::poller::{Poller, Pollers, Wakeups},
    sync::mutex::{MutexGuard, SpinLockNoInterrupt as Mutex, SpinNoInterrupt},
    sys::PollEvents,
};
use core::ops::{Deref, DerefMut};

#[derive(Default)]
struct State {
    input: Input,
    pollers: Pollers,
    // The console receives input in an interrupt handler, which must not
    // wake tasks. The service loop runs next and does it instead.
    console: bool,
    changed: bool,
}

pub(super) struct Line(Mutex<State>);

/// The results of poll for both sides, and the edges epoll reports.
type Readiness = ([bool; 6], [u64; 3]);

fn readiness(input: &Input) -> Readiness {
    let (slave, master) = (input.terminal_status(), input.master_status());
    let bits = [
        slave.read,
        slave.write,
        input.hung_up,
        master.read,
        master.write,
        input.slaves_closed(),
    ];
    let events = [input.input_events, input.space_events, input.output_events];
    (bits, events)
}

pub(super) struct Guard<'a> {
    // Fields drop in this order: unlock the line, then wake its pollers.
    state: MutexGuard<'a, State, SpinNoInterrupt>,
    woken: Wakeups,
    before: Option<Readiness>,
}

impl Line {
    pub fn new(input: Input) -> Self {
        Self(Mutex::new(State {
            input,
            ..State::default()
        }))
    }

    pub fn console() -> Self {
        Self(Mutex::new(State {
            console: true,
            ..State::default()
        }))
    }

    pub fn lock(&self) -> Guard<'_> {
        Guard {
            state: self.0.lock(),
            woken: Wakeups::default(),
            before: None,
        }
    }

    pub fn subscribe(&self, events: u16, poller: &Poller) {
        self.0.lock().pollers.add(poller, events);
    }

    /// Wake the pollers of a console that has changed.
    pub fn notify(&self) {
        let mut state = self.0.lock();
        if core::mem::take(&mut state.changed) {
            let woken = state.pollers.take(PollEvents::HUP);
            drop(state);
            drop(woken);
        }
    }
}

impl Deref for Guard<'_> {
    type Target = Input;
    fn deref(&self) -> &Input {
        &self.state.input
    }
}

impl DerefMut for Guard<'_> {
    fn deref_mut(&mut self) -> &mut Input {
        // Nobody can register while the line is locked.
        if self.before.is_none() && self.state.pollers.len() != 0 {
            self.before = Some(readiness(&self.state.input));
        }
        &mut self.state.input
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let Some(before) = self.before else {
            return;
        };
        if before == readiness(&self.state.input) {
            return;
        }
        if self.state.console {
            self.state.changed = true;
        } else {
            self.woken = self.state.pollers.take(PollEvents::HUP);
        }
    }
}
