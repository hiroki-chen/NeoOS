//! Memory and paging related syscall interfaces.

use alloc::sync::Arc;
use rcore_fs::vfs::MMapArea;

use crate::{
    arch::{interrupt::SYSCALL_REGS_NUM, PAGE_SIZE},
    error::{Errno, KResult},
    fs::file::FileObject,
    memory::{brk_hook, is_page_aligned, mmap_hook, KernelFrameAllocator},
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

/// mmap() creates a new mapping in the virtual address space of the calling process. The starting address for the new
/// mapping is specified in `addr`. The length argument specifies the length of the mapping (which must be greater than 0).
///
/// If `addr` is `NULL`, then the kernel chooses the (page-aligned) address at which to create the mapping; this is the most
/// portable method of creating a new mapping.
pub fn sys_mmap(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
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
    let proc = thread.parent.lock();
    let space = thread.vm();

    if fixed {
        if !crate::memory::check_within_user(addr, length as usize) {
            return Err(Errno::ENOMEM);
        }
    } else {
        addr = space.lock().mmap_address(addr, length)?;
    }

    let area = if flags & MAP_ANONYMOUS != 0 {
        let range = addr..addr + length;
        let (callback, name) = if kind == MAP_SHARED {
            (UserArenaCallback::shared(range.clone()), "[anon_shmem]")
        } else {
            (UserArenaCallback::new(KernelFrameAllocator), "[heap]")
        };

        Arena {
            range,
            flags: prot.into(),
            backing: Backing::Anonymous(callback),
            ty: ArenaType::Heap,
            name: name.into(),
        }
    } else {
        let FileObject::File(file) = proc.get_fd_ref(syscall_registers[4])? else {
            return Err(Errno::EINVAL);
        };
        file.mmap_area(&MMapArea {
            start_vaddr: addr as _,
            end_vaddr: (addr + length) as _,
            prot: prot.bits() as _,
            flags: flags as _,
            offset: syscall_registers[5] as _,
        })?
    };

    drop(proc);
    if fixed && !no_replace {
        crate::mm::writeback::before_unmap(&space, addr..addr + length)?;
    }
    let mut vm = space.lock();
    if no_replace {
        if !vm.is_free(addr, length as usize) {
            return Err(Errno::EEXIST);
        }
    } else if fixed {
        vm.remove_addr(addr, length as usize)?;
    }
    vm.add(area);
    Ok(addr as usize)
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
    crate::mm::writeback::sync(
        &thread.vm(),
        start..start + len,
        wait,
        flags & MS_INVALIDATE != 0,
    )?;
    Ok(0)
}

/// The reverse of `mmap` syscall.
pub fn sys_munmap(
    thread: &Arc<Thread>,
    ctx: &mut ThreadContext,
    syscall_registers: [u64; SYSCALL_REGS_NUM],
) -> KResult<usize> {
    let [addr, length, ..] = syscall_registers;
    let length = length
        .checked_next_multiple_of(PAGE_SIZE as u64)
        .ok_or(Errno::EINVAL)?;
    if length == 0
        || !is_page_aligned(addr)
        || !crate::memory::check_within_user(addr, length as usize)
    {
        return Err(Errno::EINVAL);
    }
    thread.execution.quiesce();
    let space = thread.vm();
    crate::mm::writeback::before_unmap(&space, addr..addr + length)?;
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
