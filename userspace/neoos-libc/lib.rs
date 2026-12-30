//! Small x86-64 Linux ABI subset used by the embedded NeoOS programs.
#![no_std]

use core::{
    arch::asm,
    ffi::{c_char, CStr},
};

pub type Result<T> = core::result::Result<T, usize>;
pub const ENOENT: usize = 2;
pub const EINTR: usize = 4;
pub const EACCES: usize = 13;
pub const ENOTDIR: usize = 20;
const EIO: usize = 5;

/// # Safety
/// All pointers passed to the selected syscall must be valid for its entire duration.
pub unsafe fn syscall(n: usize, a: usize, b: usize, c: usize, d: usize) -> isize {
    let ret: isize;
    asm!("syscall", inlateout("rax") n => ret, in("rdi") a, in("rsi") b,
        in("rdx") c, in("r10") d, lateout("rcx") _, lateout("r11") _,
        options(nostack));
    ret
}

fn result(ret: isize) -> Result<usize> {
    if ret < 0 {
        Err(ret.unsigned_abs())
    } else {
        Ok(ret as usize)
    }
}

pub fn exit(code: usize) -> ! {
    unsafe {
        syscall(60, code, 0, 0, 0);
        asm!("ud2", options(noreturn));
    }
}

pub fn write_all(fd: usize, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        match result(unsafe { syscall(1, fd, bytes.as_ptr() as usize, bytes.len(), 0) }) {
            Ok(0) => return Err(EIO),
            Ok(n) => bytes = &bytes[n..],
            Err(EINTR) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

pub fn log(text: &str) {
    let _ = write_all(2, text.as_bytes());
}

/// # Safety
/// The initial stack contains argc, argv, a null pointer, envp and auxv.
/// It must still be intact when this function is called.
pub unsafe fn argv(stack: *const usize) -> &'static [*const c_char] {
    core::slice::from_raw_parts(stack.add(1).cast(), *stack)
}

/// # Safety
/// Both pointer lists must end in null and point to live C strings.
pub unsafe fn execve(path: &CStr, args: *const *const c_char, env: *const *const c_char) -> usize {
    syscall(59, path.as_ptr() as usize, args as usize, env as usize, 0).unsigned_abs()
}

pub mod tty;

// Linux x86-64 struct stat, with only the fields used by the account tools named.
#[derive(Default)]
#[repr(C)]
pub struct Stat {
    _identity: [u64; 3],
    pub mode: u32,
    pub uid: u32,
    _group_and_device: [u64; 2],
    pub size: u64,
    _blocks_and_times: [u64; 11],
}
const _: () = assert!(size_of::<Stat>() == 144);

pub fn lstat(path: &CStr) -> Result<Stat> {
    let mut stat = Stat::default();
    result(unsafe {
        syscall(
            6,
            path.as_ptr() as usize,
            &mut stat as *mut _ as usize,
            0,
            0,
        )
    })?;
    Ok(stat)
}

pub const RDWR: usize = 2;
pub const NOCTTY: usize = 0x100;
pub const NOFOLLOW: usize = 0x20000;
const CLOEXEC: usize = 0x80000;

pub struct File(usize);

impl File {
    pub fn open(path: &CStr, flags: usize) -> Result<Self> {
        result(unsafe { syscall(2, path.as_ptr() as usize, flags | CLOEXEC, 0o600, 0) }).map(Self)
    }

    pub fn create_new(path: &CStr) -> Result<Self> {
        const WRONLY_CREAT_EXCL: usize = 1 | 0x40 | 0x80;
        Self::open(path, WRONLY_CREAT_EXCL | NOFOLLOW)
    }

    pub fn stat(&self) -> Result<Stat> {
        let mut stat = Stat::default();
        result(unsafe { syscall(5, self.0, &mut stat as *mut _ as usize, 0, 0) })?;
        Ok(stat)
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize> {
        result(unsafe { syscall(0, self.0, buf.as_mut_ptr() as usize, buf.len(), 0) })
    }

    pub fn write_all(&self, bytes: &[u8]) -> Result<()> {
        write_all(self.0, bytes)
    }

    pub fn chmod(&self, mode: usize) -> Result<()> {
        result(unsafe { syscall(91, self.0, mode, 0, 0) }).map(drop)
    }

    pub fn sync(&self) -> Result<()> {
        result(unsafe { syscall(74, self.0, 0, 0, 0) }).map(drop)
    }
}

impl Drop for File {
    fn drop(&mut self) {
        unsafe {
            syscall(3, self.0, 0, 0, 0);
        }
    }
}

pub fn unlink(path: &CStr) -> Result<()> {
    result(unsafe { syscall(87, path.as_ptr() as usize, 0, 0, 0) }).map(drop)
}

pub fn rename(from: &CStr, to: &CStr) -> Result<()> {
    result(unsafe { syscall(82, from.as_ptr() as usize, to.as_ptr() as usize, 0, 0) }).map(drop)
}

pub fn sync() -> Result<()> {
    result(unsafe { syscall(162, 0, 0, 0, 0) }).map(drop)
}

pub fn chdir(path: &CStr) -> Result<()> {
    result(unsafe { syscall(80, path.as_ptr() as usize, 0, 0, 0) }).map(drop)
}

pub fn uid() -> usize {
    unsafe { syscall(102, 0, 0, 0, 0) as usize }
}
pub fn euid() -> usize {
    unsafe { syscall(107, 0, 0, 0, 0) as usize }
}
pub fn ppid() -> usize {
    unsafe { syscall(110, 0, 0, 0, 0) as usize }
}

pub fn set_credentials(uid: u32, gid: u32, groups: &[u32]) -> Result<()> {
    if uid == u32::MAX || gid == u32::MAX {
        return Err(22);
    }
    let (uid, gid) = (uid as usize, gid as usize);
    // Set groups before dropping the privileges needed to change them.
    unsafe {
        result(syscall(116, groups.len(), groups.as_ptr() as usize, 0, 0))?;
        result(syscall(119, gid, gid, gid, 0))?;
        result(syscall(117, uid, uid, uid, 0))?;
    }
    Ok(())
}

pub fn prepare_stdio() -> Result<()> {
    unsafe {
        result(syscall(95, 0o022, 0, 0, 0))?;
        for fd in 0..3 {
            if syscall(72, fd, 1, 0, 0) < 0
                && result(syscall(2, c"/dev/null".as_ptr() as usize, RDWR, 0, 0))? != fd
            {
                return Err(EIO);
            }
        }
    }
    Ok(())
}

pub fn random(bytes: &mut [u8]) -> Result<()> {
    let n = result(unsafe { syscall(318, bytes.as_mut_ptr() as usize, bytes.len(), 0, 0) })?;
    if n == bytes.len() {
        Ok(())
    } else {
        Err(EIO)
    }
}

pub fn delay() {
    let ts = [1u64, 0];
    unsafe {
        syscall(35, ts.as_ptr() as usize, 0, 0, 0);
    }
}

/// # Safety
/// Called only by the kernel's signal trampoline with a saved signal frame.
#[unsafe(naked)]
pub unsafe extern "C" fn sigreturn() -> ! {
    core::arch::naked_asm!("mov eax, 15", "syscall", "ud2");
}
