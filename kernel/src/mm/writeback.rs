//! Writeback of file-backed MAP_SHARED pages.
use alloc::{sync::Arc, vec, vec::Vec};
use core::ops::Range;
use x86_64::VirtAddr;

use super::{
    callback::{FileArenaCallback, FileMapMode},
    ArenaType, PageTableBehaviors,
};
use crate::{
    arch::PAGE_SIZE,
    error::{fserror_to_kerror, Errno, KResult},
    fs::InodeOpType,
    process::thread::AddressSpace,
    utils::update_inode_time,
};

pub(crate) fn sync(
    space: &AddressSpace,
    range: Range<u64>,
    wait: bool,
    invalidate: bool,
) -> KResult<()> {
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

    write_pages(space, spans, wait, invalidate)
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
    write_pages(space, spans, false, false)
}

fn write_pages(
    space: &AddressSpace,
    spans: Vec<(Range<u64>, FileArenaCallback)>,
    wait: bool,
    invalidate: bool,
) -> KResult<()> {
    // The caller has quiesced peers sharing the page table. This syscall never
    // yields. Only hold the VM lock to inspect a PTE or copy a resident page,
    // never across inode operations, which can block or trigger a checkpoint.
    let mut buffer = Vec::new();
    for (span, file) in spans {
        let mut modified = false;
        if file.mode == FileMapMode::SharedWritable {
            for addr in span.clone().step_by(PAGE_SIZE) {
                let page = VirtAddr::new(addr);
                let frame = {
                    let mut vm = space.lock();
                    let table = vm.page_table();
                    let Ok(entry) = table.get_entry(page) else {
                        // No PTE has been allocated for this part of the file.
                        continue;
                    };
                    if !entry.present() || !entry.dirty() {
                        continue;
                    }
                    let frame = entry.target();
                    if buffer.is_empty() {
                        buffer = vec![0; PAGE_SIZE];
                    }
                    buffer.copy_from_slice(table.get_page_slice_mut(page)?);
                    frame
                };
                // Only the portion below EOF belongs to the file. The tail
                // of a partial last page may have been modified in memory.
                let offset = file.offset(addr) as usize;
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
                modified |= len != 0;
                // On a failed write the page stays dirty for a retry. Flush
                // the translation so a later store sets DIRTY again.
                let mut vm = space.lock();
                let entry = vm.page_table().get_entry(page)?;
                if entry.present() && entry.target() == frame {
                    entry.clear_dirty();
                    entry.update();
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
        if invalidate {
            invalidate_aliases(space, &file, span)?;
        }
    }
    Ok(())
}

/// Separate opens can refer to the same inode. Match the filesystem and
/// inode number, then intersect file offsets, not virtual addresses.
fn invalidate_aliases(
    space: &AddressSpace,
    source: &FileArenaCallback,
    span: Range<u64>,
) -> KResult<()> {
    let offsets = source.offset(span.start)..source.offset(span.end);
    let candidates = {
        let vm = space.lock();
        vm.iter()
            .filter_map(|a| {
                let file = a.backing.callback().shared_file()?;
                let base = file.offset(a.range.start);
                let start = offsets.start.max(base);
                let end = offsets.end.min(file.offset(a.range.end));
                if start >= end {
                    return None;
                }
                let addr = a.range.start + (start - base);
                Some((addr..addr + (end - start), file.file.clone()))
            })
            .collect::<Vec<_>>()
    };
    let fs = source.file.fs();
    let id = source.file.metadata().map_err(fserror_to_kerror)?.inode;
    for (range, inode) in candidates {
        if !Arc::ptr_eq(&source.file, &inode)
            && (!Arc::ptr_eq(&fs, &inode.fs()) || inode.metadata().map(|m| m.inode) != Ok(id))
        {
            continue;
        }
        for addr in range.step_by(PAGE_SIZE) {
            let mut vm = space.lock();
            source.discard_page(vm.page_table(), VirtAddr::new(addr));
        }
    }
    Ok(())
}
