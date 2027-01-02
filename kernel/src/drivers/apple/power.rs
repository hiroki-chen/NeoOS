//! Access to the SMC, and the power state of the whole machine.
use super::{
    asc::Asc,
    delay, now,
    shutdown::{self, Block, BLOCKS},
    smc::{self, Failure, Smc},
};
use crate::{
    arch::{mm, mmio},
    error::{Errno, KResult},
    function, kerror, kinfo, kwarn,
};
use core::{
    fmt::Arguments,
    ops::Range,
    sync::atomic::{AtomicBool, Ordering},
};
use spin::Once;

struct Registers {
    cpu: usize,
    mailbox: usize,
    /// The physical range of the memory in the SMC.
    memory: Range<usize>,
}

static SMC: Once<Registers> = Once::new();
/// There can only be one session at a time.
static IN_USE: AtomicBool = AtomicBool::new(false);
static MACHINE: Once<Machine> = Once::new();

pub struct Session {
    asc: Asc,
    memory: Range<usize>,
}

impl Drop for Session {
    fn drop(&mut self) {
        IN_USE.store(false, Ordering::Release);
    }
}

impl smc::Host for Session {
    type Mailbox = Asc;

    fn mailbox(&self) -> &Asc {
        &self.asc
    }

    fn now(&self) -> u64 {
        now()
    }

    fn delay(&self, microseconds: u64) {
        delay(microseconds);
    }

    fn memory(&self) -> Range<u64> {
        self.memory.start as u64..self.memory.end as u64
    }

    fn store(&self, address: u64, value: u32) {
        // SAFETY: init_smc() requires that the range above is mapped.
        unsafe { mmio::write(mm::phys_to_virt(address as usize), value) };
    }
}

pub fn open_smc() -> Result<Smc<Session>, Failure> {
    let registers = SMC.get().ok_or("no SMC in the device tree")?;
    if IN_USE.swap(true, Ordering::Acquire) {
        return Err("the SMC is in use".into());
    }
    Smc::open(Session {
        // SAFETY: init_smc() requires this, and the flag above makes this the
        // only user.
        asc: unsafe { Asc::new(registers.cpu, registers.mailbox) },
        memory: registers.memory.clone(),
    })
}

/// What shutdown.rs needs besides the SMC.
struct Machine([usize; BLOCKS]);

// SAFETY of all accesses: init() requires mapped registers.
impl shutdown::Host for Machine {
    fn read(&self, block: Block, offset: usize) -> u32 {
        unsafe { mmio::read(self.0[block as usize] + offset) }
    }

    fn write(&self, block: Block, offset: usize, value: u32) {
        unsafe { mmio::write(self.0[block as usize] + offset, value) }
    }

    fn delay(&self, microseconds: u64) {
        delay(microseconds);
    }

    fn log(&self, text: Arguments) {
        kinfo!("power: {text}");
    }
}

/// Restart the Mac or turn it off. Only returns if this fails.
pub fn control(restart: bool) -> KResult<()> {
    let failure = match MACHINE.get() {
        None => "no power control in the device tree".into(),
        Some(machine) => match open_smc() {
            smc if restart => shutdown::restart(machine, smc),
            Ok(smc) => shutdown::power_off(machine, smc),
            Err(failure) => failure,
        },
    };
    kerror!("power: {failure}, hold the power button to turn off");
    Err(Errno::EIO)
}

/// # Safety
/// `cpu` and `mailbox` must be the mapped registers of the SMC, and `memory`
/// the physical range of its memory, which is mapped as well.
pub unsafe fn init_smc(cpu: usize, mailbox: usize, memory: Range<usize>) {
    SMC.call_once(|| Registers {
        cpu,
        mailbox,
        memory,
    });
}

/// # Safety
/// The blocks must be mapped.
pub unsafe fn init(blocks: [usize; BLOCKS]) {
    let machine = MACHINE.call_once(|| Machine(blocks));
    if let Err(failure) = shutdown::reset_counters(machine) {
        kwarn!("power: {failure}");
    }
}
