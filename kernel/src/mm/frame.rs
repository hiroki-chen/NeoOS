//! A physical frame with an owner.
use crate::{
    arch::PAGE_SIZE,
    memory::{allocate_frame, deallocate_frame, phys_to_virt},
};
use core::ops::Range;
use x86_64::PhysAddr;

/// Dropping it frees the frame. Page tables own the frames they map, unless
/// a file or a fork snapshot shares its frames by Arc.
///
/// The methods below copy through the direct map. User mappings of a shared
/// frame can change it at any time, so none of them returns a reference.
pub(crate) struct Frame(pub(super) PhysAddr);

impl Frame {
    pub fn zeroed() -> Option<Self> {
        Self::filled(0, &[])
    }

    /// A frame with `data` at an offset and zeros around it. Copying from a
    /// user buffer can fault, so the caller must not hold any locks that a
    /// fault needs.
    pub fn filled(at: usize, data: &[u8]) -> Option<Self> {
        let frame = Self(allocate_frame().ok()?);
        frame.clear(0..at);
        frame.write(at, data);
        frame.clear(at + data.len()..PAGE_SIZE);
        Some(frame)
    }

    fn at(&self, range: &Range<usize>) -> *mut u8 {
        assert!(range.start <= range.end && range.end <= PAGE_SIZE);
        (phys_to_virt(self.0.as_u64()) as *mut u8).wrapping_add(range.start)
    }

    pub fn read(&self, at: usize, buf: &mut [u8]) {
        let src = self.at(&(at..at + buf.len()));
        // SAFETY: the range lies in this frame, which the handle keeps.
        unsafe { buf.as_mut_ptr().copy_from(src, buf.len()) };
    }

    pub fn write(&self, at: usize, data: &[u8]) {
        let dst = self.at(&(at..at + data.len()));
        // SAFETY: as above. A file can be written from its own mapping, so
        // the two ranges may overlap.
        unsafe { dst.copy_from(data.as_ptr(), data.len()) };
    }

    pub fn clear(&self, range: Range<usize>) {
        // SAFETY: as above.
        unsafe { self.at(&range).write_bytes(0, range.len()) };
    }

    /// The whole frame.
    ///
    /// # Safety
    ///
    /// Nobody else may access the frame for the lifetime of the slice.
    #[allow(clippy::mut_from_ref)]
    pub(super) unsafe fn bytes(&self) -> &mut [u8] {
        core::slice::from_raw_parts_mut(self.at(&(0..PAGE_SIZE)), PAGE_SIZE)
    }

    /// Hand the frame over to a page table.
    pub(super) fn publish(self) -> PhysAddr {
        let addr = self.0;
        core::mem::forget(self);
        addr
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        deallocate_frame(self.0.as_u64()).unwrap();
    }
}
