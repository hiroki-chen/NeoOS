//! Writeback of file-backed MAP_SHARED pages.
use alloc::{vec, vec::Vec};
use core::ops::Range;
use x86_64::VirtAddr;

use super::{
    callback::{FileArenaCallback, FileMapMode},
    shared, ArenaType, PageTableBehaviors,
};
use crate::{
    arch::{PAGE_SIZE, USER_MEM_TOP},
    error::{fserror_to_kerror, Errno, KResult},
    fs::InodeOpType,
    process::thread::{AddressSpace, Thread},
    utils::update_inode_time,
};

pub(crate) fn sync(space: &AddressSpace, range: Range<u64>, wait: bool) -> KResult<()> {
    // Check every page before writing anything. Private and anonymous areas
    // count towards coverage but have no file to update.
    let mut spans = Vec::new();
    {
        let vm = space.lock();
        let mut cursor = range.start;
        for area in vm.arena.overlapping(range.clone()) {
            if !area.range.contains(&cursor) || area.ty == ArenaType::Reserved {
                return Err(Errno::ENOMEM);
            }
            let end = area.range.end.min(range.end);
            if let Some(file) = area.backing.callback().shared_file() {
                spans.push((cursor..end, file.clone()));
            }
            cursor = end;
            if cursor == range.end {
                break;
            }
        }
        if cursor != range.end {
            return Err(Errno::ENOMEM);
        }
    }

    write_pages(space, spans, wait)
}

/// Unmapping is allowed to cross holes. Write dirty shared pages back to
/// the inode before dropping their only translation. No sync barrier.
pub(crate) fn before_unmap(space: &AddressSpace, range: Range<u64>) -> KResult<()> {
    let spans = {
        let vm = space.lock();
        vm.arena
            .overlapping(range.clone())
            .filter_map(|area| {
                let file = area.backing.callback().shared_file()?;
                if file.mode != FileMapMode::SharedWritable {
                    return None;
                }
                let start = area.range.start.max(range.start);
                let end = area.range.end.min(range.end);
                Some((start..end, file.clone()))
            })
            .collect()
    };
    write_pages(space, spans, false)
}

/// Keep the stores of a process that exits or replaces its image. The
/// caller has quiesced or canceled the other threads.
pub(crate) fn before_exit(thread: &Thread) {
    // A vfork child leaves the image to its parent.
    if !thread.borrows_vm() {
        if let Err(err) = before_unmap(&thread.vm(), 0..USER_MEM_TOP) {
            kwarn!("mapped file writeback failed on exit: {err:?}");
        }
    }
}

fn write_pages(
    space: &AddressSpace,
    spans: Vec<(Range<u64>, FileArenaCallback)>,
    wait: bool,
) -> KResult<()> {
    for (mut span, file) in spans {
        if file.mode != FileMapMode::SharedWritable {
            continue;
        }
        let mut modified = false;
        loop {
            // Databases map much more address space than they use.
            let leaf = space.lock().page_table().next_leaf_span(span.clone());
            let Some(leaf) = leaf else {
                break;
            };
            span.start = leaf.end;
            for addr in leaf.step_by(PAGE_SIZE) {
                let page = VirtAddr::new(addr);
                if is_dirty(space, page) {
                    modified |= shared::writeback(&*file.file, || write_page(space, &file, page))?;
                }
            }
        }
        if modified {
            update_inode_time(&file.file, InodeOpType::MODIFY);
        }
        // A preceding asynchronous call may have cleaned the PTEs
        // while the journal still has unpublished data.
        if wait {
            file.file.sync_data().map_err(fserror_to_kerror)?;
        }
    }
    Ok(())
}

fn is_dirty(space: &AddressSpace, page: VirtAddr) -> bool {
    let mut vm = space.lock();
    let entry = vm.page_table().get_entry(page);
    entry.is_ok_and(|entry| entry.present() && entry.dirty())
}

/// Returns whether any part of the page belongs to the file.
fn write_page(space: &AddressSpace, file: &FileArenaCallback, page: VirtAddr) -> KResult<bool> {
    // The caller has quiesced peers sharing the page table. This syscall never
    // yields. Only hold the VM lock to inspect a PTE or copy a resident page,
    // never across inode operations, which can block or trigger a checkpoint.
    let mut buffer = vec![0; PAGE_SIZE];
    buffer.copy_from_slice(space.lock().page_table().get_page_slice_mut(page)?);
    // Only the portion below EOF belongs to the file. The tail
    // of a partial last page may have been modified in memory.
    let offset = file.offset(page.as_u64()) as usize;
    let size = file.file.metadata().map_err(fserror_to_kerror)?.size;
    let len = size.saturating_sub(offset).min(PAGE_SIZE);
    let mut written = 0;
    while written < len {
        let n = file
            .file
            .write_at(offset + written, &buffer[written..len])
            .map_err(fserror_to_kerror)?;
        if n == 0 {
            return Err(Errno::EIO);
        }
        written += n;
    }
    // On a failed write the page stays dirty for a retry. Flush
    // the translation so a later store sets DIRTY again.
    let mut vm = space.lock();
    let entry = vm.page_table().get_entry(page)?;
    entry.clear_dirty();
    entry.update();
    Ok(len != 0)
}
