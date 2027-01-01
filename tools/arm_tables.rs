//! Host tests for the AArch64 page table builder. Run with
//! rustc --edition=2021 --test tools/arm_tables.rs -o arm-tables && ./arm-tables

#[allow(dead_code)]
#[path = "../kernel/src/arch/aarch64/table.rs"]
mod table;

use std::alloc::{alloc, dealloc, Layout};
use table::*;

const GIB: usize = 1 << 30;
const TIB: usize = 1 << 40;
const HIGH: usize = 0xffff_8000_0000_0000;
const RAM: usize = AF | INNER | PXN | UXN;
const DEVICE: usize = AF | memory_type(1) | PXN | UXN;

/// Table memory is reached through a nonzero offset, as in the kernel.
struct Arena(*mut u8, Layout);

impl Arena {
    fn new(tables: usize) -> (Self, Pool, usize) {
        let layout = Layout::from_size_align(tables * PAGE, PAGE).unwrap();
        let ptr = unsafe { alloc(layout) };
        unsafe { ptr.write_bytes(0xff, layout.size()) };
        let phys = 256 * TIB / 8;
        let mut pool = Pool::new(
            phys,
            phys + layout.size(),
            (ptr as usize).wrapping_sub(phys),
        );
        let root = unsafe { pool.allocate() }.unwrap();
        (Self(ptr, layout), pool, root)
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        unsafe { dealloc(self.0, self.1) }
    }
}

fn map(
    p: &mut Pool,
    root: usize,
    pa: usize,
    len: usize,
    attr: usize,
    e: Existing,
) -> Result<(), Error> {
    unsafe { p.map(root, HIGH.wrapping_add(pa), pa, len, attr, e) }
}

#[test]
fn direct_map_reaches_ram_above_one_tebibyte() {
    let (_arena, mut pool, root) = Arena::new(4);
    let base = TIB + 3 * GIB;
    map(&mut pool, root, base, 48 * GIB, RAM, Existing::Reject).unwrap();
    for pa in [base, base + 12345, base + 48 * GIB - 1] {
        assert_eq!(unsafe { pool.translate(root, HIGH + pa) }, Some((pa, RAM)));
        // The same table also describes the identity map.
        assert_eq!(unsafe { pool.translate(root, pa) }, Some((pa, RAM)));
    }
    for pa in [base - 1, base + 48 * GIB, 3 * GIB] {
        assert_eq!(unsafe { pool.translate(root, HIGH + pa) }, None);
    }
}

#[test]
fn unaligned_edges_use_pages_and_the_middle_uses_blocks() {
    let (_arena, mut pool, root) = Arena::new(8);
    let (start, end) = (BLOCK - 2 * PAGE, 3 * BLOCK + PAGE);
    let before = pool.next();
    map(&mut pool, root, start, end - start, RAM, Existing::Reject).unwrap();
    // One level 2 table and a level 3 table for each edge.
    assert_eq!(pool.next() - before, 3 * PAGE);
    for pa in (start..end).step_by(PAGE) {
        assert_eq!(unsafe { pool.translate(root, pa + 7) }, Some((pa + 7, RAM)));
    }
    assert_eq!(unsafe { pool.translate(root, start - 1) }, None);
    assert_eq!(unsafe { pool.translate(root, end) }, None);
}

#[test]
fn ram_keeps_image_permissions() {
    let (_arena, mut pool, root) = Arena::new(8);
    let text = 5 * BLOCK + 32 * PAGE;
    map(
        &mut pool,
        root,
        text,
        4 * PAGE,
        AF | INNER | RO | UXN,
        Existing::Reject,
    )
    .unwrap();
    map(&mut pool, root, 4 * BLOCK, 4 * BLOCK, RAM, Existing::Keep).unwrap();
    let get = |pa| unsafe { pool.translate(root, HIGH + pa) }.unwrap();
    assert_eq!(get(text), (text, AF | INNER | RO | UXN));
    assert_eq!(get(text + 4 * PAGE - 1).1, AF | INNER | RO | UXN);
    for pa in [4 * BLOCK, text - 1, text + 4 * PAGE, 8 * BLOCK - 1] {
        assert_eq!(get(pa), (pa, RAM));
    }
}

#[test]
fn conflicts_are_reported_across_levels() {
    let (_arena, mut pool, root) = Arena::new(8);
    map(&mut pool, root, BLOCK, BLOCK, RAM, Existing::Reject).unwrap();
    let page = BLOCK + 3 * PAGE;
    for e in [Existing::Reject, Existing::Same] {
        assert_eq!(
            map(&mut pool, root, page, PAGE, DEVICE, e),
            Err(Error::Mapped)
        );
    }
    map(&mut pool, root, page, PAGE, RAM, Existing::Same).unwrap();
    // A request that starts inside a block continues after it.
    map(
        &mut pool,
        root,
        2 * BLOCK - PAGE,
        2 * PAGE,
        DEVICE,
        Existing::Keep,
    )
    .unwrap();
    assert_eq!(
        unsafe { pool.translate(root, 2 * BLOCK - 1) }.unwrap().1,
        RAM
    );
    assert_eq!(
        unsafe { pool.translate(root, 2 * BLOCK) },
        Some((2 * BLOCK, DEVICE))
    );
    // The same page at another physical address is a conflict.
    let other = unsafe { pool.map(root, page, 0, PAGE, RAM, Existing::Same) };
    assert_eq!(other, Err(Error::Mapped));
}

#[test]
fn bad_ranges_and_exhaustion_fail() {
    let (_arena, mut pool, root) = Arena::new(2);
    for (pa, len) in [
        (1, PAGE),
        (0, 1),
        (0, 0),
        (LIMIT - PAGE, 2 * PAGE),
        (usize::MAX - PAGE + 1, PAGE),
    ] {
        assert_eq!(
            map(&mut pool, root, pa, len, RAM, Existing::Keep),
            Err(Error::Range)
        );
    }
    map(&mut pool, root, 0, BLOCK, RAM, Existing::Reject).unwrap();
    assert_eq!(
        map(&mut pool, root, BLOCK, PAGE, RAM, Existing::Reject),
        Err(Error::Full)
    );
}
