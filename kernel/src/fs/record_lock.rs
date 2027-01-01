//! POSIX fcntl locks are process-owned. Closing any descriptor for an
//! inode releases that process's ranges, even when a duplicate survives.
use super::file::{FileObject, FileOpenOption};
use crate::{
    arch::interrupt::SYSCALL_REGS_NUM,
    error::{fserror_to_kerror, Errno, KResult},
    process::{scheduler::wait_for_interrupt, thread::Thread},
    sync::mutex::SpinLockNoInterrupt as Mutex,
    syscall::write_user_record,
};
use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::ops::Range;

pub(crate) const F_GETLK: i32 = 5;
pub(crate) const F_SETLK: i32 = 6;
pub(crate) const F_SETLKW: i32 = 7;
const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const EOF: u64 = 1 << 63;

// x86-64 struct flock, with explicit padding on copyout.
#[repr(C)]
struct Flock {
    kind: i16,
    whence: i16,
    pad: u32,
    start: i64,
    len: i64,
    pid: i32,
    tail: u32,
}
const _: () = assert!(core::mem::size_of::<Flock>() == 32);

impl Flock {
    fn range(&self, offset: u64, size: usize) -> KResult<Range<u64>> {
        let base = match self.whence {
            0 => 0,
            1 => offset as i128,
            2 => size as i128,
            _ => return Err(Errno::EINVAL),
        };
        let start = base + self.start as i128;
        let end = start + self.len as i128;
        if start < 0 || end < 0 {
            return Err(Errno::EINVAL);
        }
        if start >= EOF as i128 || end > EOF as i128 {
            return Err(Errno::EOVERFLOW);
        }
        Ok(match self.len {
            0 => start as u64..EOF,
            ..0 => end as u64..start as u64,
            _ => start as u64..end as u64,
        })
    }
}

type Key = (usize, usize);
static LOCKS: Mutex<BTreeMap<Key, Vec<Record>>> = Mutex::new(BTreeMap::new());

#[derive(Clone)]
struct Record {
    owner: u64,
    kind: i16,
    span: Range<u64>,
}

impl Record {
    fn conflicts(&self, other: &Self) -> bool {
        self.owner != other.owner
            && (self.kind == F_WRLCK || other.kind == F_WRLCK)
            && self.span.start < other.span.end
            && other.span.start < self.span.end
    }

    fn export(&self) -> Flock {
        Flock {
            kind: self.kind,
            whence: 0,
            pad: 0,
            start: self.span.start as i64,
            len: if self.span.end == EOF {
                0
            } else {
                (self.span.end - self.span.start) as i64
            },
            pid: self.owner as i32,
            tail: 0,
        }
    }

    // Replace just the caller's overlapping bytes. At most one existing
    // range straddles both ends. Merge adjacent locks of the same kind.
    fn replace(mut self, records: &mut Vec<Self>) -> KResult<()> {
        records.try_reserve(2).map_err(|_| Errno::ENOLCK)?;
        let mut tail = None;
        records.retain_mut(|old| {
            if old.owner != self.owner
                || old.span.end < self.span.start
                || self.span.end < old.span.start
            {
                return true;
            }
            if old.kind == self.kind {
                self.span.start = self.span.start.min(old.span.start);
                self.span.end = self.span.end.max(old.span.end);
                return false;
            }
            if old.span.start < self.span.start {
                if old.span.end > self.span.end {
                    tail = Some(Self {
                        span: self.span.end..old.span.end,
                        ..old.clone()
                    });
                }
                old.span.end = self.span.start;
                return true;
            }
            old.span.start = self.span.end;
            !old.span.is_empty()
        });
        records.extend(tail);
        if self.kind != F_UNLCK {
            records.push(self);
        }
        Ok(())
    }
}

pub(crate) fn close(pid: u64, file: &FileObject) {
    let FileObject::File(file) = file else { return };
    if file.ty.is_stream() || LOCKS.lock().is_empty() {
        return;
    }
    let Ok(meta) = file.metadata() else { return };
    let key = (meta.dev, meta.inode);
    let mut table = LOCKS.lock();
    if let Some(records) = table.get_mut(&key) {
        records.retain(|r| r.owner != pid);
        if records.is_empty() {
            table.remove(&key);
        }
    }
}

pub(crate) fn exit(pid: u64) {
    LOCKS.lock().retain(|_, records| {
        records.retain(|r| r.owner != pid);
        !records.is_empty()
    });
}

pub(crate) async fn fcntl(thread: &Thread, args: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    let [fd, cmd, addr, ..] = args;
    let cmd = cmd as i32;
    let (owner, inode, options) = {
        let p = thread.parent.lock();
        let FileObject::File(f) = p.files.pin(fd)? else {
            return Err(Errno::EBADF);
        };
        (p.process_id, f.inode(), f.file_option.clone())
    };
    let bytes = thread
        .vm()
        .lock()
        .get_slice::<u8>(addr, core::mem::size_of::<Flock>())?;
    // The validated user buffer can be unaligned and can fault on access.
    let lock = unsafe { bytes.as_ptr().cast::<Flock>().read_unaligned() };
    let (mode, offset) = {
        let options = options.read();
        (options.open_option, options.offset)
    };
    match lock.kind {
        F_RDLCK | F_WRLCK if cmd == F_GETLK => {}
        F_RDLCK if !mode.contains(FileOpenOption::READ) => return Err(Errno::EBADF),
        F_WRLCK if !mode.contains(FileOpenOption::WRITE) => return Err(Errno::EBADF),
        F_RDLCK | F_WRLCK => {}
        F_UNLCK if cmd != F_GETLK => {}
        _ => return Err(Errno::EINVAL),
    }
    let meta = inode.metadata().map_err(fserror_to_kerror)?;
    if meta.type_ != rcore_fs::vfs::FileType::File {
        return Err(Errno::EBADF);
    }
    let key = (meta.dev, meta.inode);
    let request = Record {
        owner,
        kind: lock.kind,
        span: lock.range(offset, meta.size)?,
    };
    loop {
        // Serialize installation with close, including after a blocking wait.
        let conflict = {
            let p = thread.parent.lock();
            if !matches!(p.files.read().get(&fd).ok_or(Errno::EBADF)?, FileObject::File(f) if Arc::ptr_eq(&options, &f.file_option))
            {
                return Err(Errno::EBADF);
            }
            let mut table = LOCKS.lock();
            let conflict = table.get(&key).and_then(|records| {
                records
                    .iter()
                    .filter(|r| r.conflicts(&request))
                    .min_by_key(|r| r.span.start)
            });
            if cmd != F_GETLK && (request.kind == F_UNLCK || conflict.is_none()) {
                let records = table.entry(key).or_default();
                request.replace(records)?;
                if records.is_empty() {
                    table.remove(&key);
                }
                return Ok(0);
            }
            conflict.map(Record::export)
        };
        match cmd {
            F_GETLK => {
                return match conflict {
                    Some(held) => write_user_record(thread, addr, held),
                    None => write_user_record(thread, addr, F_UNLCK),
                }
            }
            F_SETLK => return Err(Errno::EAGAIN),
            _ => wait_for_interrupt().await,
        }
    }
}
