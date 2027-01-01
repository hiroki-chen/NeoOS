//! Early single-process execution. Only a statically linked ELF and a small
//! subset of the AArch64 Linux syscall ABI are available at this stage.
use super::{irq, mm, print, timer, uptime};
use crate::{
    elf_headers::{read_exact, read_headers},
    error::{fserror_to_kerror, Errno, KResult},
    platform,
};
use alloc::sync::Arc;
use core::slice;
use goblin::elf::{
    header::ET_EXEC,
    program_header::{PT_INTERP, PT_LOAD},
};
use rcore_fs::vfs::INode;
use spin::{Mutex, Once};

static ROOT: Once<Arc<dyn INode>> = Once::new();
static FILE: Mutex<Option<(Arc<dyn INode>, usize)>> = Mutex::new(None);

unsafe fn load(inode: &dyn INode) -> KResult<usize> {
    let meta = inode.metadata().map_err(fserror_to_kerror)?;
    let size = meta.size as u64;
    let (header, headers, _) = read_headers(inode, size)?;
    if header.e_type != ET_EXEC
        || headers.iter().any(|ph| ph.p_type == PT_INTERP)
        || header.e_entry % 4 != 0
        || meta.mode & 0o111 == 0
    {
        return Err(Errno::ENOEXEC);
    }
    let mut executable = false;
    for ph in headers
        .iter()
        .filter(|p| p.p_type == PT_LOAD && p.p_memsz != 0)
    {
        let end = ph.p_vaddr.checked_add(ph.p_memsz).ok_or(Errno::ENOEXEC)?;
        if ph.p_filesz > ph.p_memsz || end > (mm::STACK - mm::PAGE) as u64 {
            return Err(Errno::ENOEXEC);
        }
        let ptr = mm::map(
            ph.p_vaddr as usize,
            ph.p_memsz as usize,
            ph.is_write(),
            ph.is_executable(),
        )?;
        read_exact(
            inode,
            size,
            ph.p_offset,
            slice::from_raw_parts_mut(ptr, ph.p_filesz as usize),
        )?;
        executable |= ph.is_executable() && (ph.p_vaddr..end).contains(&header.e_entry);
    }
    if !executable {
        return Err(Errno::ENOEXEC);
    }
    mm::map(mm::STACK, mm::USER_END - mm::STACK, true, false)?;
    Ok(header.e_entry as usize)
}

pub fn start(root: Arc<dyn INode>) -> ! {
    let inode = root.find("init").expect("missing /init");
    ROOT.call_once(|| root);
    // No other CPU or user thread is running during the initial mapping.
    unsafe {
        let entry = load(inode.as_ref()).expect("load AArch64 /init");
        print(format_args!("NeoOS: entering EL0 at {entry:#x}\n"));
        mm::enter(entry)
    }
}

fn open(path: usize) -> KResult<usize> {
    let mut name = [0; 256];
    for i in 0..name.len() {
        let byte = unsafe { *mm::buffer(path.checked_add(i).ok_or(Errno::EFAULT)?, 1, false)? };
        if byte == 0 {
            let name = core::str::from_utf8(&name[..i]).map_err(|_| Errno::EINVAL)?;
            let mut slot = FILE.lock();
            if slot.is_some() {
                return Err(Errno::EMFILE);
            }
            let inode = ROOT
                .get()
                .unwrap()
                .find(name.trim_start_matches('/'))
                .map_err(fserror_to_kerror)?;
            *slot = Some((inode, 0));
            return Ok(3);
        }
        name[i] = byte;
    }
    Err(Errno::ENAMETOOLONG)
}

pub fn syscall(regs: &[usize; 20]) -> KResult<usize> {
    let [a, b, c, ..] = *regs;
    match regs[8] {
        56 if a as isize == -100 && c == 0 => open(b), // openat(AT_FDCWD, ..., O_RDONLY)
        57 if a == 3 && FILE.lock().take().is_some() => Ok(0),
        57 => Err(Errno::EBADF),
        63 => {
            if c == 0 {
                return Ok(0);
            }
            let buf = unsafe { slice::from_raw_parts_mut(mm::buffer(b, c, true)?, c) };
            if a == 0 {
                // Without an input device this is the end of the file.
                return Ok(platform::get().map_or(0, |byte| {
                    buf[0] = byte;
                    1
                }));
            }
            let mut file = FILE.lock();
            let (inode, pos) = file.as_mut().filter(|_| a == 3).ok_or(Errno::EBADF)?;
            let n = inode.read_at(*pos, buf).map_err(fserror_to_kerror)?;
            *pos += n;
            Ok(n)
        }
        64 => {
            if !matches!(a, 1 | 2) {
                return Err(Errno::EBADF);
            }
            if c == 0 {
                return Ok(0);
            }
            let bytes = unsafe { slice::from_raw_parts(mm::buffer(b, c, false)?, c) };
            for &byte in bytes {
                if byte == b'\n' {
                    platform::put(b'\r');
                }
                platform::put(byte);
            }
            Ok(c)
        }
        93 | 94 => {
            let (all, user) = timer::ticks();
            print(format_args!(
                "init exited with status {a}\nNeoOS: {all} timer ticks, {user} from EL0\n"
            ));
            platform::poweroff()
        }
        101 => {
            // nanosleep(request, remaining). Nothing can interrupt it yet.
            let ptr = mm::buffer(a, 16, false)?;
            let [secs, nanos] = unsafe { ptr.cast::<[u64; 2]>().read_unaligned() };
            if secs > i64::MAX as u64 || nanos >= 1_000_000_000 {
                return Err(Errno::EINVAL);
            }
            let (now, hz) = (timer::counter(), timer::frequency());
            let end = (nanos * hz)
                .div_ceil(1_000_000_000)
                .saturating_add(secs.saturating_mul(hz))
                .saturating_add(now);
            while timer::counter() < end {
                irq::wait();
            }
            Ok(0)
        }
        113 if a == 1 => {
            let (secs, nanos) = uptime();
            let ptr = mm::buffer(b, 16, true)?;
            unsafe {
                ptr.cast::<[u64; 2]>().write_unaligned([secs, nanos]);
            }
            Ok(0)
        }
        172 => Ok(1),
        _ => Err(Errno::ENOSYS),
    }
}
