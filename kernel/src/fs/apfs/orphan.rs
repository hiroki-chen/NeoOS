//! The on-disk namespace drops a file on its final unlink. Its live
//! descriptors instead hold mount-local reservations. No persistent owner
//! or cleanup pass is required after a crash, when no handle survives.
use super::{scratch, write_blocks, Device, Errno, FileData, FreeSpace, KResult, Window, B};
use alloc::vec::Vec;
use core::ops::Range;

impl FreeSpace {
    /// Subtract the union of live orphan reservations from free runs.
    /// Overlap with a still-published extent is normal on the first cut.
    pub(super) fn exclude(&mut self, mut pins: Vec<Range<u64>>) {
        if pins.is_empty() {
            return;
        }
        pins.sort_unstable_by_key(|p| p.start);
        let mut pins = pins.into_iter().peekable();
        let mut free = Vec::new();
        for mut run in self.0.drain(..).rev() {
            while let Some(pin) = pins.peek() {
                if pin.start >= run.end {
                    break;
                }
                if pin.start > run.start {
                    free.push(run.start..pin.start);
                }
                run.start = run.start.max(pin.end);
                if pin.end > run.end {
                    break;
                }
                pins.next();
                if run.is_empty() {
                    break;
                }
            }
            if !run.is_empty() {
                free.push(run);
            }
        }
        free.reverse();
        self.0 = free;
    }

    /// Only this orphan's data lock is held. Pack disjoint byte ranges
    /// together so a one-byte patch doesn't cost an entire block per edit.
    /// Remap only after every transfer succeeds. A later failed publication
    /// still leaves this scratch space protected at the next allocation.
    pub(super) fn relocate(
        &mut self,
        dev: &dyn Device,
        data: &mut FileData,
        retiring: &[Range<usize>; 2],
    ) -> KResult<usize> {
        let mut remaining = data
            .retiring_patches(retiring)
            .map(|(_, _, len)| len)
            .sum::<usize>();
        if remaining == 0 {
            return Ok(0);
        }
        let capacity = dev.capacity().ok_or(Errno::EIO)?;
        let mut input = Window::default();
        let mut buf = scratch(dev)?;
        let mut dest = Vec::new();
        let mut written = 0;
        {
            let mut patches = data.retiring_patches(retiring).peekable();
            while remaining > 0 {
                let bytes = remaining.min(buf.len()).next_multiple_of(B);
                // Retry on a later tick. Final close can release an orphan
                // without any namespace write that would clear ENOSPC.
                let extent = self.take(0, bytes).map_err(|_| Errno::EBUSY)?;
                let mut copied = 0;
                while copied < extent.len && remaining > 0 {
                    let (logical, source, len) = patches.peek_mut().ok_or(Errno::EIO)?;
                    let n = (*len).min(extent.len - copied);
                    input
                        .read(dev, capacity, *source, &mut buf[copied..copied + n])
                        .map_err(|_| Errno::EIO)?;
                    dest.push((*logical, extent.physical_block as usize * B + copied, n));
                    *logical += n;
                    *source += n;
                    *len -= n;
                    copied += n;
                    remaining -= n;
                    if *len == 0 {
                        patches.next();
                    }
                }
                buf[copied..extent.len].fill(0);
                write_blocks(dev, extent.physical_block, &buf[..extent.len])?;
                written += extent.len / B;
            }
        }
        for (offset, physical, len) in dest {
            data.map_range(offset, physical, len)
                .map_err(|_| Errno::EIO)?;
        }
        Ok(written)
    }
}
