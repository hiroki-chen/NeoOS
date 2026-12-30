//! The port lock covers a whole request, including completion of both
//! queued tags or the last DMA EXT in the non-queued fallback.

/// The controller and drive report their maximum slot indices, not counts
/// (except for slots, already decoded by the caller). Use only two tags.
pub(super) fn queue_depth(
    sncq: bool,
    slots: usize,
    word75: u16,
    word76: u16,
    lba48: bool,
    spare: bool,
) -> usize {
    if sncq
        && slots >= 2
        && word75 != u16::MAX
        && word75 & 31 >= 1
        && word76 != u16::MAX
        && word76 & (1 << 8) != 0
        && lba48
        && spare
    {
        2
    } else {
        0
    }
}

pub(super) fn fields(queued: bool, slot: usize, sectors: u16) -> (u16, u16) {
    if queued {
        (sectors, (slot as u16) << 3)
    } else {
        (0, sectors)
    }
}

pub(super) fn pending(mask: u32, issued: u32, active: u32, status: u32) -> Option<bool> {
    // TFES, HBFS, HBDS, IFS, OFS. Sticky errors take priority even if
    // the controller has already cleared the last outstanding tag.
    (status & 0x7900_0000 == 0).then_some((issued | active) & mask != 0)
}

/// Keep short requests as a single DMA EXT. Divide large transfers evenly,
/// rounding the first half up to a whole sector. Both buffers have the same
/// sector-aligned capacity and the caller validates the total byte count.
pub(super) fn split(ncq: bool, len: usize, capacity: usize) -> Option<(usize, usize)> {
    if !ncq || len < 128 * 1024 || capacity < 64 * 1024 {
        return None;
    }
    let n = len.min(2 * capacity);
    let first = n.div_ceil(1024) * 512;
    Some((first, n - first))
}

/// A single logical checkpoint or block write can span multiple tags.
pub(crate) fn sequential(mut src: &[u8]) -> impl FnMut(&mut [u8]) + '_ {
    move |dst| {
        let (part, rest) = src.split_at(dst.len());
        dst.copy_from_slice(part);
        src = rest;
    }
}

pub(super) trait WritePort {
    fn buffer(&mut self, alternate: bool) -> &mut [u8];
    fn submit(&mut self, alternate: bool, lba: usize, bytes: usize) -> bool;
    fn complete(&mut self) -> bool;
}

/// The caller owns the port lock and validates the full LBA interval.
/// Drain the final command before returning to a reader or barrier.
pub(super) fn write(
    port: &mut impl WritePort,
    lba: usize,
    len: usize,
    double_buffered: bool,
    fill: &mut dyn FnMut(&mut [u8]),
) -> bool {
    let limit = port.buffer(false).len();
    for offset in (0..len).step_by(limit) {
        let n = limit.min(len - offset);
        let alternate = double_buffered && (offset / limit) % 2 != 0;
        if offset != 0 && !double_buffered && !port.complete() {
            return false;
        }
        fill(&mut port.buffer(alternate)[..n]);
        if offset != 0 && double_buffered && !port.complete() {
            return false;
        }
        if !port.submit(alternate, lba + offset / 512, n) {
            return false;
        }
    }
    port.complete()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ncq_requires_two_usable_tags_and_dma_buffers() {
        assert_eq!(queue_depth(true, 32, 31, 0x102, true, true), 2);
        for (controller, slots, depth, sata, lba, dma) in [
            (false, 32, 31, 256, true, true),
            (true, 1, 31, 256, true, true),
            (true, 32, 0, 256, true, true),
            (true, 32, 65535, 256, true, true),
            (true, 32, 31, 0, true, true),
            (true, 32, 31, 65535, true, true),
            (true, 32, 31, 256, false, true),
            (true, 32, 31, 256, true, false),
        ] {
            assert_eq!(queue_depth(controller, slots, depth, sata, lba, dma), 0);
        }
        assert_eq!(fields(true, 0, 1024), (1024, 0));
        assert_eq!(fields(true, 1, 1025), (1025, 8));
        assert_eq!(fields(false, 0, 1024), (0, 1024));
        assert_eq!(fields(false, 0, 0), (0, 0));
    }

    #[test]
    fn ncq_waits_for_both_tags_and_prioritizes_errors() {
        for ci in 0..4 {
            for sact in 0..4 {
                assert_eq!(pending(3, ci, sact, 8), Some(ci != 0 || sact != 0));
                for bit in [30, 29, 28, 27, 24] {
                    assert_eq!(pending(3, ci, sact, 1 << bit), None);
                }
            }
        }
    }

    #[test]
    fn ncq_splits_only_large_transfers_on_sector_boundaries() {
        for cap in [32768, 65536, 524288, 1048576] {
            for len in (512..=2097664).step_by(512) {
                assert_eq!(split(false, len, cap), None);
                match split(true, len, cap) {
                    None => assert!(len < 131072 || cap < 65536),
                    Some((a, b)) => {
                        assert_eq!(a + b, len.min(2 * cap));
                        assert_eq!((a % 512, b % 512), (0, 0));
                        assert!(b > 0 && b <= a && a <= cap && a - b <= 512);
                    }
                }
            }
        }
    }

    #[test]
    fn split_checkpoint_consumes_the_source_in_order() {
        let mut src = vec![0u8; 1015808];
        for (i, sector) in src.chunks_mut(512).enumerate() {
            sector[..8].copy_from_slice(&(i as u64).to_le_bytes());
        }
        let mut dst = vec![0u8; src.len()];
        for cap in [65536, 1048576] {
            let mut fill = sequential(&src);
            let mut rest = &mut dst[..];
            while let Some((a, b)) = split(true, rest.len(), cap) {
                let (first, tail) = rest.split_at_mut(a);
                let (second, tail) = tail.split_at_mut(b);
                fill(first);
                fill(second);
                rest = tail;
            }
            for tail in rest.chunks_mut(cap) {
                fill(tail);
            }
            assert_eq!(dst, src);
            dst.fill(0);
        }
    }

    struct Port {
        dma: [[u8; 1024]; 2],
        active: Option<bool>,
        overlapped: usize,
        writes: Vec<(usize, usize)>,
        fail: usize,
    }

    impl WritePort for Port {
        fn buffer(&mut self, alternate: bool) -> &mut [u8] {
            assert_ne!(self.active, Some(alternate), "reused active DMA");
            self.overlapped += self.active.is_some() as usize;
            &mut self.dma[alternate as usize]
        }

        fn submit(&mut self, alternate: bool, lba: usize, bytes: usize) -> bool {
            assert!(
                self.active.replace(alternate).is_none(),
                "reused active PRDT"
            );
            self.writes.push((lba, bytes));
            true
        }

        fn complete(&mut self) -> bool {
            let active = self.active.expect("wait without command");
            let n = self.writes.len();
            assert!(self.dma[active as usize][..self.writes[n - 1].1]
                .iter()
                .all(|&x| x == n as u8));
            if self.fail == n {
                return false; // Timeouts leave the slot quarantined.
            }
            self.active = None;
            true
        }
    }

    #[test]
    fn never_overwrites_or_submits_past_a_failed_slot() {
        for double in [false, true] {
            for fail in 0..=3 {
                let mut port = Port {
                    dma: [[0; 1024]; 2],
                    active: None,
                    overlapped: 0,
                    writes: Vec::new(),
                    fail,
                };
                let mut i = 0;
                assert_eq!(
                    write(&mut port, 42, 2560, double, &mut |dst| {
                        i += 1;
                        dst.fill(i);
                    }),
                    fail == 0
                );
                let count = if fail == 0 { 3 } else { fail };
                assert_eq!(port.writes, [(42, 1024), (44, 1024), (46, 512)][..count]);
                assert_eq!(port.active.is_some(), fail != 0);
                assert_eq!(port.overlapped, if double { count.min(2) } else { 0 });
            }
        }
    }
}
