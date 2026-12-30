//! Linux resource numbers and x86-64 rlimit pairs (soft, hard).
use crate::{
    error::{Errno, KResult},
    memory::USER_STACK_SIZE,
};

const STACK: usize = 3;
const NOFILE: usize = 7;
const RESOURCE_COUNT: usize = 16; // RLIMIT_CPU through RLIMIT_RTTIME
const MAX_FDS: u64 = 4096;

#[derive(Clone, Copy)]
pub struct Limits([[u64; 2]; RESOURCE_COUNT]);

impl Default for Limits {
    fn default() -> Self {
        let mut limits = [[u64::MAX; 2]; RESOURCE_COUNT];
        limits[STACK] = [USER_STACK_SIZE as u64; 2];
        limits[NOFILE] = [1024, MAX_FDS];
        Self(limits)
    }
}

impl Limits {
    pub fn nofile(&self) -> u64 {
        self.0[NOFILE][0]
    }

    /// The process lock serializes the read and optional replacement.
    /// Only NOFILE is currently enforced on resource allocation.
    pub fn exchange(
        &mut self,
        resource: usize,
        new: Option<[u64; 2]>,
        privileged: bool,
    ) -> KResult<[u64; 2]> {
        let slot = self.0.get_mut(resource).ok_or(Errno::EINVAL)?;
        let old = *slot;
        if let Some([soft, hard]) = new {
            if soft > hard {
                return Err(Errno::EINVAL);
            }
            if (!privileged && hard > old[1]) || (resource == NOFILE && hard > MAX_FDS) {
                return Err(Errno::EPERM);
            }
            *slot = [soft, hard];
        }
        Ok(old)
    }
}
