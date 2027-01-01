//! The part of bpf(2) that container runtimes need for device filters.
//! Other program types, maps and attach points do not exist.
use super::{fs::write_user_record, *};
use crate::{
    arch::PAGE_SIZE,
    fs::{
        cgroup,
        eventfd::anonymous_metadata,
        file::{File, FileObject, FileOpenOption, FileType},
    },
    process::{
        capabilities::SYS_ADMIN,
        cgroup::{
            device::{Program, MAX_INSTRUCTIONS},
            Cgroup,
        },
    },
};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rcore_fs::vfs::{self, FsError, INode, Metadata, PollStatus};

const PROG_LOAD: u64 = 5;
const PROG_ATTACH: u64 = 8;
const PROG_DETACH: u64 = 9;
const PROG_GET_FD_BY_ID: u64 = 13;
const OBJ_GET_INFO_BY_FD: u64 = 15;
const PROG_QUERY: u64 = 16;

const TYPE_CGROUP_DEVICE: u32 = 15;
const ATTACH_CGROUP_DEVICE: u32 = 6;
const ALLOW_MULTI: u32 = 2;
const REPLACE: u32 = 4;

/// union bpf_attr. The members of unknown extensions have to be zero.
struct Attr([u8; 144]);

impl Attr {
    fn read(thread: &Thread, addr: u64, size: usize) -> KResult<Self> {
        if size > PAGE_SIZE {
            return Err(Errno::E2BIG);
        }
        let space = thread.vm();
        let vm = space.lock();
        let bytes = vm.get_slice::<u8>(addr, size)?;
        let mut attr = Self([0; 144]);
        let known = size.min(attr.0.len());
        attr.0[..known].copy_from_slice(&bytes[..known]);
        if bytes[known..].iter().any(|&b| b != 0) {
            return Err(Errno::E2BIG);
        }
        Ok(attr)
    }

    fn word(&self, offset: usize) -> u32 {
        let bytes = self.0[offset..offset + 4].try_into();
        u32::from_ne_bytes(bytes.unwrap_or_default())
    }

    fn pointer(&self, offset: usize) -> u64 {
        let bytes = self.0[offset..offset + 8].try_into();
        u64::from_ne_bytes(bytes.unwrap_or_default())
    }
}

struct ProgramFd {
    program: Arc<Program>,
    inode: usize,
}

impl INode for ProgramFd {
    fn read_at(&self, _: usize, _: &mut [u8]) -> vfs::Result<usize> {
        Err(FsError::InvalidParam)
    }

    fn write_at(&self, _: usize, _: &[u8]) -> vfs::Result<usize> {
        Err(FsError::InvalidParam)
    }

    fn poll(&self) -> vfs::Result<PollStatus> {
        Ok(PollStatus {
            read: true,
            write: true,
            error: false,
        })
    }

    fn as_any_ref(&self) -> &dyn core::any::Any {
        self
    }

    fn metadata(&self) -> vfs::Result<Metadata> {
        Ok(anonymous_metadata(self.inode))
    }
}

fn install(thread: &Thread, program: Arc<Program>) -> KResult<usize> {
    let inode = crate::fs::INODE_COUNT.fetch_add(1, Ordering::Relaxed) as usize;
    let file = File::new(
        Arc::new(ProgramFd { program, inode }),
        "anon_inode:bpf-prog",
        true,
        FileOpenOption::READ | FileOpenOption::WRITE,
        FileType::CONVENTIONAL,
    );
    Ok(thread.parent.lock().add_file(FileObject::File(file))? as usize)
}

fn program(thread: &Thread, fd: u32) -> KResult<Arc<Program>> {
    let FileObject::File(file) = thread.files.pin(fd.into())? else {
        return Err(Errno::EINVAL);
    };
    let inode = file.inode();
    let node = inode.as_any_ref().downcast_ref::<ProgramFd>();
    node.map(|n| n.program.clone()).ok_or(Errno::EINVAL)
}

fn target(thread: &Thread, fd: u32) -> KResult<Arc<Cgroup>> {
    let FileObject::File(file) = thread.files.pin(fd.into())? else {
        return Err(Errno::EBADF);
    };
    let inode = file.inode();
    let group = cgroup::node(&*inode).and_then(|node| node.group());
    group.cloned().ok_or(Errno::EBADF)
}

pub(super) fn syscall(thread: &Thread, command: u64, addr: u64, size: u64) -> KResult<usize> {
    if !thread.capable(SYS_ADMIN) {
        return Err(Errno::EPERM);
    }
    let size = usize::try_from(size as u32).map_err(|_| Errno::EINVAL)?;
    let attr = Attr::read(thread, addr, size)?;
    match command {
        PROG_LOAD => {
            let (kind, count, flags) = (attr.word(0), attr.word(4) as usize, attr.word(44));
            if kind != TYPE_CGROUP_DEVICE || flags != 0 {
                return Err(Errno::EINVAL);
            }
            if count == 0 || count > MAX_INSTRUCTIONS {
                return Err(Errno::E2BIG);
            }
            let raw: Vec<u64> = {
                let space = thread.vm();
                let vm = space.lock();
                let bytes = vm.get_slice::<u8>(attr.pointer(8), count * 8)?;
                let words = bytes.chunks_exact(8);
                words
                    .map(|word| u64::from_le_bytes(word.try_into().unwrap_or_default()))
                    .collect()
            };
            install(thread, Program::load(&raw)?)
        }
        PROG_ATTACH | PROG_DETACH => {
            let flags = attr.word(12);
            if attr.word(8) != ATTACH_CGROUP_DEVICE {
                return Err(Errno::EINVAL);
            }
            let filter = program(thread, attr.word(4));
            if command == PROG_DETACH {
                target(thread, attr.word(0))?.detach_filter(&*filter?)?;
                return Ok(0);
            }
            // Without this flag Linux lets a group override its ancestors or
            // forbids filters below it.
            if flags & !REPLACE != ALLOW_MULTI {
                return Err(Errno::EINVAL);
            }
            let old = match flags & REPLACE {
                0 => None,
                _ => Some(program(thread, attr.word(16))?),
            };
            target(thread, attr.word(0))?.attach_filter(filter?, old.as_deref())?;
            Ok(0)
        }
        PROG_GET_FD_BY_ID => {
            if attr.word(8) != 0 {
                return Err(Errno::EINVAL);
            }
            install(thread, Program::find(attr.word(0)).ok_or(Errno::ENOENT)?)
        }
        PROG_QUERY => {
            if attr.word(4) != ATTACH_CGROUP_DEVICE || attr.word(8) != 0 {
                return Err(Errno::EINVAL);
            }
            let filters = target(thread, attr.word(0))?.filters();
            let (ids, room) = (attr.pointer(16), attr.word(24) as usize);
            let flags = if filters.is_empty() { 0 } else { ALLOW_MULTI };
            write_user_record(thread, addr + 12, flags)?;
            write_user_record(thread, addr + 24, filters.len() as u32)?;
            if ids == 0 || room == 0 {
                return Ok(0);
            }
            for (i, filter) in filters.iter().take(room).enumerate() {
                write_user_record(thread, ids + 4 * i as u64, filter.id)?;
            }
            if room < filters.len() {
                return Err(Errno::ENOSPC);
            }
            Ok(0)
        }
        OBJ_GET_INFO_BY_FD => {
            // struct bpf_prog_info up to the number of map IDs.
            let filter = program(thread, attr.word(0))?;
            let mut info = [0u32; 14];
            info[0] = TYPE_CGROUP_DEVICE;
            info[1] = filter.id;
            info[5] = filter.len() as u32 * 8;
            let size = (attr.word(4) as usize).min(size_of_val(&info));
            for (i, word) in info.iter().take(size / 4).enumerate() {
                write_user_record(thread, attr.pointer(8) + 4 * i as u64, *word)?;
            }
            write_user_record(thread, addr + 4, size as u32)
        }
        _ => Err(Errno::EINVAL),
    }
}
