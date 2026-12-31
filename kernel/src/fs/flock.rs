//! Whole-file advisory locks. Independent opens contend even in one
//! process. Duplicated and inherited descriptors share a single guard.
use super::file::FileOption;
use crate::sync::mutex::SpinLockNoInterrupt as Mutex;
use alloc::collections::BTreeMap;

// The device and inode numbers stay stable across renames.
type Key = (usize, usize);
static LOCKS: Mutex<BTreeMap<Key, Holders>> = Mutex::new(BTreeMap::new());

enum Holders {
    Shared(usize),
    Exclusive,
}

#[derive(Debug)]
pub(crate) struct Lock {
    key: Key,
    exclusive: bool,
}

impl FileOption {
    pub(crate) fn try_flock(&mut self, key: Key, exclusive: bool) -> bool {
        if self
            .flock
            .as_ref()
            .is_some_and(|l| l.exclusive == exclusive)
        {
            return true;
        }
        // Linux releases the old lock before attempting a conversion,
        // even when the new request is nonblocking and fails.
        self.flock = None;
        let mut locks = LOCKS.lock();
        match locks.get_mut(&key) {
            None => {
                locks.insert(
                    key,
                    if exclusive {
                        Holders::Exclusive
                    } else {
                        Holders::Shared(1)
                    },
                );
            }
            Some(Holders::Shared(count)) if !exclusive => *count += 1,
            Some(_) => return false,
        }
        self.flock = Some(Lock { key, exclusive });
        true
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let mut locks = LOCKS.lock();
        match locks.get_mut(&self.key) {
            Some(Holders::Shared(count)) if *count > 1 => *count -= 1,
            _ => {
                locks.remove(&self.key);
            }
        }
    }
}
