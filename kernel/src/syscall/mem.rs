//! Memory and paging related syscall interfaces.

use alloc::sync::Arc;

use crate::{
    arch::{interrupt::SYSCALL_REGS_NUM, PAGE_SIZE},
    error::{Errno, KResult},
    fs::file::FileObject,
    memory::{brk_hook, is_page_aligned, mmap_hook},
    mm::{
        callback::{Backing, UserArenaCallback},
        Arena, ArenaFlags, ArenaType,
    },
    process::thread::{Thread, ThreadContext},
    sys::{
        Prot, MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED,
        MAP_SHARED_VALIDATE, MAP_TYPE,
    },
};

/// Only the active owner can unmap an exact, still revocable reservation. All other unmaps
/// leave the active set and acquire the ordinary FIFO ticket.
pub(super) fn try_active_vm(
    thread: &Thread,
    reuse_anon: bool,
    cached: &mut Option<Arc<crate::mm::space::Reservation>>,
    nr: u64,
    args: [u64; SYSCALL_REGS_NUM],
) -> Option<u64> {
    let [hint, len, prot, flags, ..] = args;
    if nr == super::SYS_MUNMAP {
        return cached
            .as_ref()?
            .unmap(unmap_range(hint, len).ok()?)
            .then_some(0);
    }
    if flags != (MAP_PRIVATE | MAP_ANONYMOUS) || len == 0 {
        return None;
    }
    let length = len.checked_next_multiple_of(PAGE_SIZE as u64)?;
    let prot = Prot::from_bits_truncate(prot);
    let addr = if hint == 0 && reuse_anon {
        let flags = prot.into();
        if let Some(addr) = cached.as_ref().and_then(|slot| slot.remap(length, &flags)) {
            addr
        } else {
            let slot = thread.vm().try_map(length, flags)?;
            let addr = slot.addr();
            *cached = Some(slot);
            addr
        }
    } else {
        let space = thread.vm();
        let mut vm = space.try_lock()?;
        let addr = vm.mmap_address(hint, length).ok()?;
        vm.add(Arena::private_anon(addr..addr + length, prot.into()));
        addr
    };
    mmap_hook();
    Some(addr)
}

/// Only called with the kernel turn after the active CPU bit was cleared.
/// A miss leaves the request untouched for normal dispatch.
pub(super) fn try_vm(thread: &Thread, nr: u64, args: [u64; SYSCALL_REGS_NUM]) -> Option<u64> {
    match nr {
        super::SYS_MMAP if args[3] == (MAP_PRIVATE | MAP_ANONYMOUS) => {
            Some(match sys_mmap(thread, args) {
                Ok(addr) => addr as u64,
                Err(e) => -(e as i64) as u64,
            })
        }
        super::SYS_MUNMAP => {
            let range = unmap_range(args[0], args[1]).ok()?;
            thread.vm().remove_untouched(range).then_some(0)
        }
        _ => None,
    }
}

/// mmap() creates a new mapping in the virtual address space of the calling process. The starting address for the new
/// mapping is specified in `addr`. The length argument specifies the length of the mapping (which must be greater than 0).
///
/// If `addr` is `NULL`, then the kernel chooses the (page-aligned) address at which to create the mapping; this is the most
/// portable method of creating a new mapping.
pub fn sys_mmap(thread: &Thread, syscall_registers: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    mmap_hook();

    let mut addr = syscall_registers[0];
    // mmap covers the full last page. Fault lookup and VM validation must
    // agree even when the first touch falls past the requested byte count.
    let length = syscall_registers[1]
        .checked_next_multiple_of(PAGE_SIZE as u64)
        .ok_or(Errno::ENOMEM)?;
    let prot = syscall_registers[2];
    let flags = syscall_registers[3];
    let no_replace = flags & MAP_FIXED_NOREPLACE != 0;
    let fixed = no_replace || flags & MAP_FIXED != 0;
    if length == 0 || (fixed && !is_page_aligned(addr)) {
        return Err(Errno::EINVAL);
    }
    if flags & MAP_ANONYMOUS == 0 {
        let offset = syscall_registers[5];
        if !is_page_aligned(offset) {
            return Err(Errno::EINVAL);
        }
        if offset.checked_add(length).is_none() {
            return Err(Errno::EOVERFLOW);
        }
    }
    let kind = flags & MAP_TYPE;
    match kind {
        MAP_SHARED | MAP_PRIVATE => {}
        MAP_SHARED_VALIDATE if flags & MAP_ANONYMOUS == 0 => {}
        _ => return Err(Errno::EINVAL),
    }

    let prot = Prot::from_bits_truncate(prot);
    if fixed && !no_replace {
        thread.execution.quiesce();
    }
    let space = thread.vm();

    if fixed && !crate::memory::check_within_user(addr, length as usize) {
        return Err(Errno::ENOMEM);
    }

    let file_area = if flags & MAP_ANONYMOUS != 0 {
        None
    } else {
        let FileObject::File(file) = thread.files.pin(syscall_registers[4])? else {
            return Err(Errno::EINVAL);
        };
        Some(file.prepare_mmap(length, syscall_registers[5], prot, flags)?)
    };

    if fixed && !no_replace {
        crate::mm::writeback::before_unmap(&space, addr..addr + length)?;
    }
    let mut vm = space.lock();
    // An active sibling can insert an anonymous mapping during file
    // validation. Choose the address only after taking the final lock.
    if !fixed {
        addr = vm.mmap_address(addr, length)?;
    } else if no_replace {
        if !vm.is_free(addr, length as usize) {
            return Err(Errno::EEXIST);
        }
    } else {
        vm.remove_addr(addr, length as usize)?;
    }
    vm.add(match file_area {
        Some(place) => place(addr),
        None => anonymous_area(addr, length, kind, prot),
    });
    Ok(addr as usize)
}

fn anonymous_area(addr: u64, length: u64, kind: u64, prot: Prot) -> Arena {
    let range = addr..addr + length;
    if kind == MAP_PRIVATE {
        return Arena::private_anon(range, prot.into());
    }
    let callback = UserArenaCallback::shared(range.clone());
    Arena {
        range,
        flags: prot.into(),
        backing: Backing::Anonymous(callback),
        ty: ArenaType::Heap,
        name: "[anon_shmem]".into(),
    }
}

pub fn sys_msync(thread: &Thread, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    const MS_ASYNC: u32 = 1;
    const MS_INVALIDATE: u32 = 2;
    const MS_SYNC: u32 = 4;
    let [start, len, flags, ..] = args;
    let flags = flags as u32;
    let wait = flags & MS_SYNC != 0;
    if !is_page_aligned(start)
        || flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || (wait && flags & MS_ASYNC != 0)
    {
        return Err(Errno::EINVAL);
    }
    if len == 0 {
        return Ok(0);
    }
    let len = len
        .checked_next_multiple_of(PAGE_SIZE as u64)
        .ok_or(Errno::ENOMEM)?;
    if !crate::memory::check_within_user(start, len as usize) {
        return Err(Errno::ENOMEM);
    }
    thread.execution.quiesce();
    // File I/O and other mappings already see the same pages, so there are
    // no stale copies for MS_INVALIDATE to drop.
    crate::mm::writeback::sync(&thread.vm(), start..start + len, wait)?;
    Ok(0)
}

fn unmap_range(addr: u64, length: u64) -> KResult<core::ops::Range<u64>> {
    let length = length
        .checked_next_multiple_of(PAGE_SIZE as u64)
        .ok_or(Errno::EINVAL)?;
    if length == 0
        || !is_page_aligned(addr)
        || !crate::memory::check_within_user(addr, length as usize)
    {
        return Err(Errno::EINVAL);
    }
    Ok(addr..addr + length)
}

/// The reverse of `mmap` syscall.
pub fn sys_munmap(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let [addr, length, ..] = syscall_registers;
    let range = unmap_range(addr, length)?;
    let space = thread.vm();
    if space.remove_untouched(range.clone()) {
        return Ok(0);
    }
    // Release the VM lock before asking active faults to finish.
    thread.execution.quiesce();
    let length = range.end - range.start;
    crate::mm::writeback::before_unmap(&space, range)?;
    space.lock().remove_addr(addr, length as usize)?;
    Ok(0)
}

/// mprotect() changes the access protections for the calling process's memory pages containing any part of the address range
/// in the interval [`addr`, `addr+len-1`]. `addr` must be aligned to a page boundary.
pub fn sys_mprotect(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let addr = syscall_registers[0];
    let len = syscall_registers[1];
    let prot = syscall_registers[2];

    if !crate::memory::check_within_user(addr, len as usize) {
        return Err(Errno::ENOMEM);
    }
    if !is_page_aligned(addr) {
        // The pointer must be aligned.
        return Err(Errno::EINVAL);
    }

    let prot = Prot::from_bits_truncate(prot);
    if prot.intersects(Prot::PROT_GROWSDOWN | Prot::PROT_GROWSUP) {
        return Err(Errno::EINVAL);
    }

    thread.execution.quiesce();
    let end = (addr + len).next_multiple_of(PAGE_SIZE as u64);
    thread
        .vm()
        .lock()
        .protect(addr..end, ArenaFlags::from(prot))?;
    Ok(0)
}

/// brk() sets the end of the data segment to the value specified by `addr`, when that value is reasonable, the system has
/// enough memory, and the process does not exceed its maximum data size. On success, brk() returns zero.
pub fn sys_brk(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    brk_hook();
    let addr = syscall_registers[0];

    // Check if `addr` is within the valid range.
    let space = thread.vm();
    let vm = space.lock();
    let cur_end = vm.cur_heap_end();

    // Only handle `brk(NULL)` request.
    if addr == 0 {
        return Ok(cur_end as _);
    } else {
        Err(Errno::ENOMEM)
    }
}

pub fn sys_madvise(thread: &Thread, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    let [start, len, advice, ..] = args;
    if !is_page_aligned(start) {
        return Err(Errno::EINVAL);
    }
    let len = len
        .checked_next_multiple_of(PAGE_SIZE as u64)
        .ok_or(Errno::EINVAL)?;
    if len != 0 && !crate::memory::check_within_user(start, len as usize) {
        return Err(Errno::ENOMEM);
    }
    if len != 0 && matches!(advice as i32, 4 | 8) {
        thread.execution.quiesce();
    }
    thread
        .vm()
        .lock()
        .advise(start..start + len, advice as i32)?;
    Ok(0)
}
