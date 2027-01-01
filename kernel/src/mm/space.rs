//! Fresh private anonymous mappings have no PTEs. Keep a bounded set of
//! disjoint ranges outside the VMA tree so independent active CPUs can
//! release and reuse them without contending on the address-space lock.
//! Every ordinary observer goes through lock/try_lock, including faults,
//! user pointer validation, fork, fixed mappings and /proc.
use super::{
    callback::{Backing, UserArenaCallback},
    Arena, ArenaFlags, ArenaType, MemoryManager,
};
use crate::{
    arch::mm::paging::KernelPageTable,
    memory::KernelFrameAllocator,
    sync::mutex::{MutexGuard, SpinLockNoInterrupt as Mutex, SpinNoInterrupt},
};
use alloc::{sync::Arc, vec::Vec};
use core::{
    ops::{Deref, DerefMut, Range},
    sync::atomic::{AtomicU8, Ordering},
};

type Vm = MemoryManager<KernelPageTable>;

pub struct VmSpace(Mutex<State>);

struct State {
    vm: Vm,
    pending: Vec<Arc<Reservation>>,
}

pub struct VmGuard<'a>(MutexGuard<'a, State, SpinNoInterrupt>);

impl Deref for VmGuard<'_> {
    type Target = Vm;
    fn deref(&self) -> &Vm {
        &self.0.vm
    }
}

impl DerefMut for VmGuard<'_> {
    fn deref_mut(&mut self) -> &mut Vm {
        &mut self.0.vm
    }
}

const MAPPED: u8 = 1;
const VACANT: u8 = 2;
const REVOKED: u8 = 3;

// One Arc in the address space and one in the current active run.
// A revoked object is never recycled, even if the address is reused.
pub(crate) struct Reservation {
    range: Range<u64>,
    flags: ArenaFlags,
    state: AtomicU8,
}

impl Reservation {
    pub(crate) fn addr(&self) -> u64 {
        self.range.start
    }

    pub(crate) fn unmap(&self, range: Range<u64>) -> bool {
        self.range == range && self.transition(MAPPED, VACANT)
    }

    pub(crate) fn remap(&self, len: u64, flags: &ArenaFlags) -> Option<u64> {
        (self.range.end - self.range.start == len
            && self.flags == *flags
            && self.transition(VACANT, MAPPED))
        .then_some(self.range.start)
    }

    fn transition(&self, from: u8, to: u8) -> bool {
        self.state
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }
}

impl State {
    fn materialize(&mut self) {
        for slot in self.pending.drain(..) {
            // The swap orders each edit against revocation. A winning edit
            // is reflected in the tree. A losing edit must retry through
            // the VM lock. No validated pointer, cached fault or translation
            // can refer to an interval while its slot is still editable.
            if slot.state.swap(REVOKED, Ordering::AcqRel) == MAPPED {
                self.vm
                    .add(Arena::private_anon(slot.range.clone(), slot.flags.clone()));
            }
        }
    }
}

impl VmSpace {
    pub fn new(vm: Vm) -> Self {
        Self(Mutex::new(State {
            vm,
            pending: Vec::new(),
        }))
    }

    pub fn lock(&self) -> VmGuard<'_> {
        let mut guard = self.0.lock();
        guard.materialize();
        VmGuard(guard)
    }

    pub fn try_lock(&self) -> Option<VmGuard<'_>> {
        let mut guard = self.0.try_lock()?;
        guard.materialize();
        Some(VmGuard(guard))
    }

    /// Under the kernel turn, an interval wholly within a tree VMA
    /// cannot intersect a slot. Leave unrelated reservations intact.
    pub(crate) fn remove_untouched(&self, range: Range<u64>) -> bool {
        let mut state = self.0.lock();
        if state.vm.remove_untouched(range.clone()) {
            return true;
        }
        if state.pending.is_empty() {
            return false;
        }
        state.materialize();
        state.vm.remove_untouched(range)
    }

    /// Only for page-rounded, nonzero, unhinted private anonymous requests.
    pub(crate) fn try_map(&self, len: u64, flags: ArenaFlags) -> Option<Arc<Reservation>> {
        // Several CPUs may refill together after a VM observation. A
        // failed refill enters the normal path and revokes the others,
        // so retry short collisions. Never wait for a shootdown here.
        let mut guard = self.0.try_lock();
        for _ in 0..32 {
            if guard.is_some() {
                break;
            }
            for _ in 0..4 {
                core::hint::spin_loop();
            }
            guard = self.0.try_lock();
        }
        let mut state = guard?;
        // Keep slots ordered, disjoint from the tree and from one another
        // even when vacant. Bound the work on the next ordinary VM access.
        const MAX_PENDING: usize = 8;
        let end = state.pending.last().map_or(0, |s| s.range.end);
        let addr = if state.pending.len() < MAX_PENDING
            && crate::memory::check_within_user(end, len as usize)
            && state.vm.is_free(end, len as usize)
        {
            end
        } else {
            state.materialize();
            state.vm.mmap_address(0, len).ok()?
        };
        let slot = Arc::new(Reservation {
            range: addr..addr + len,
            flags,
            state: AtomicU8::new(MAPPED),
        });
        state.pending.push(slot.clone());
        Some(slot)
    }
}

impl Arena {
    pub(crate) fn private_anon(range: Range<u64>, flags: ArenaFlags) -> Self {
        Self {
            backing: Backing::Anonymous(UserArenaCallback::new(
                KernelFrameAllocator,
                range.clone(),
            )),
            range,
            flags,
            ty: ArenaType::Heap,
            name: "[heap]".into(),
        }
    }
}
