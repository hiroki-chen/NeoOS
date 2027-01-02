use crate::error::KResult;
use core::ops::{Deref, DerefMut};

/// Byte offsets allow SFS to update individual records inside a block.
pub trait Device: Send + Sync {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize>;
    fn write_at(&self, offset: usize, buf: &[u8]) -> KResult<usize>;
    fn sync(&self) -> KResult<()>;
}

#[derive(Debug)]
pub(super) struct Dirty<T> {
    value: T,
    changed: bool,
}

impl<T> Dirty<T> {
    pub fn new(value: T) -> Self {
        Self {
            value,
            changed: false,
        }
    }
    pub fn new_dirty(value: T) -> Self {
        Self {
            value,
            changed: true,
        }
    }
    pub fn dirty(&self) -> bool {
        self.changed
    }
    pub fn sync(&mut self) {
        self.changed = false;
    }
}

impl<T> Deref for Dirty<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> DerefMut for Dirty<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.changed = true;
        &mut self.value
    }
}
