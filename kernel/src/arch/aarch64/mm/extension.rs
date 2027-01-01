//! Kernel extensions are x86-64 code so far. Without a slot none can load.
use crate::error::{Errno, KResult};

pub(crate) const SLOTS: usize = 0;

pub(crate) struct Image;

impl Image {
    pub(crate) fn slot_base(_slot: usize) -> u64 {
        0
    }

    pub(crate) fn install(_slot: usize, _bytes: &[u8]) -> KResult<Self> {
        Err(Errno::ENOSYS)
    }

    pub(crate) fn base(&self) -> usize {
        0
    }
}
