//! NeXT v1. Modules are trusted native code with full kernel privileges.
//! Only the initial user namespace's CAP_SYS_MODULE can install an image.
pub(crate) mod trace;

use neoos_next::abi::{self as format, Entry, Request, MAX_TRANSFER, READ, START, WRITE};

use crate::{
    arch::{
        interrupt::{timer::monotonic, SYSCALL_REGS_NUM},
        mm::extension::{Image, SLOTS},
    },
    error::{fserror_to_kerror, Errno, KResult},
    fs::{devfs, file::FileObject, INODE_COUNT},
    process::{capabilities as cap, thread::Thread},
};
use alloc::{string::String, sync::Arc, vec::Vec};
use core::{fmt::Write, sync::atomic::Ordering};
use rcore_fs::vfs::{self, make_rdev, FileType, FsError, INode, Metadata, PollStatus, Timespec};
use spin::{Mutex, RwLock};

static LOADED: RwLock<Vec<Arc<Extension>>> = RwLock::new(Vec::new());

extern "C" fn monotonic_ns() -> u64 {
    monotonic().as_nanos() as u64
}

struct Extension {
    _image: Image,
    entry: Entry,
    name: String,
    character: bool,
    probe: Option<Arc<trace::Probe>>,
    size: usize,
    inode: usize,
    minor: usize,
    state: Mutex<Vec<core::mem::MaybeUninit<u64>>>,
}

impl Extension {
    fn call(&self, op: u16, offset: usize, data: &mut [u8]) -> vfs::Result<usize> {
        let mut state = self.state.lock();
        let req = Request {
            abi: format::ABI,
            op,
            state_capacity: (state.len() * 8) as u32,
            state: state.as_mut_ptr(),
            data: data.as_mut_ptr(),
            len: data.len(),
            offset: offset as u64,
            monotonic_ns,
        };
        // SAFETY: the trusted entry is in the immutable image retained by
        // self. No VFS or user pointers cross the ABI. Calls are serialized.
        let result = unsafe { (self.entry)(&req) };
        match result {
            n if n >= 0 && n as usize <= data.len() => Ok(n as usize),
            -22 => Err(FsError::InvalidParam),
            -28 => Err(FsError::NoDeviceSpace),
            -95 => Err(FsError::NotSupported),
            _ => Err(FsError::DeviceError),
        }
    }
}

fn install(bytes: &mut [u8]) -> KResult<usize> {
    let size = bytes.len();
    let mut loaded = LOADED.write();
    let spec = format::prepare(bytes, Image::slot_base(loaded.len())).ok_or(Errno::ENOEXEC)?;
    if loaded.iter().any(|m| m.name == spec.name) {
        return Err(Errno::EEXIST);
    }
    if loaded.len() == SLOTS {
        return Err(Errno::ENOSPC);
    }
    if (spec.character || spec.trace) && devfs::DEV_FS.has_device(spec.name) {
        return Err(Errno::EEXIST);
    }
    loaded.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
    let mut state = Vec::new();
    let words = spec.state_size.div_ceil(8).max(1);
    state.try_reserve_exact(words).map_err(|_| Errno::ENOMEM)?;
    state.resize(words, core::mem::MaybeUninit::zeroed());
    let image = Image::install(loaded.len(), spec.image)?;
    // SAFETY: prepare checked the ABI, architecture and entry offset. The
    // caller must trust the module to implement the declared native ABI.
    let entry = unsafe { core::mem::transmute::<usize, Entry>(image.base() + spec.entry) };
    let module = Arc::new(Extension {
        _image: image,
        entry,
        name: spec.name.into(),
        character: spec.character,
        probe: if spec.trace {
            Some(trace::Probe::new(entry, loaded.len())?)
        } else {
            None
        },
        size,
        inode: INODE_COUNT.fetch_add(1, Ordering::Relaxed) as usize,
        minor: loaded.len(),
        state: Mutex::new(state),
    });
    if !spec.trace {
        module.call(START, 0, &mut []).map_err(fserror_to_kerror)?;
    }
    if spec.character || spec.trace {
        devfs::DEV_FS.add_extension(module.name.clone(), module.clone())?;
    }
    if let Some(probe) = &module.probe {
        probe.publish();
    }
    loaded.push(module);
    Ok(0)
}

/// finit_module(fd, "", 0). Snapshot a regular file using positioned reads
/// before taking the registry lock. No loader lock is held over a wait.
pub(crate) async fn load(thread: &Thread, regs: [u64; SYSCALL_REGS_NUM]) -> KResult<usize> {
    if !thread.capable(cap::SYS_MODULE) {
        return Err(Errno::EPERM);
    }
    let [fd, params, flags, ..] = regs;
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    if params != 0 {
        // SAFETY: every bit pattern is a valid byte. Copy it before any
        // await and let the user-copy fault handler reject invalid memory.
        let arg = unsafe { crate::memory::copy_from_user(params as *const u8) }
            .map_err(|_| Errno::EFAULT)?;
        if arg != 0 {
            return Err(Errno::EINVAL);
        }
    }
    let FileObject::File(file) = thread.files.pin(fd)? else {
        return Err(Errno::EBADF);
    };
    if file.path_only() {
        return Err(Errno::EBADF);
    }
    let meta = file.metadata().map_err(fserror_to_kerror)?;
    if meta.type_ != FileType::File || meta.size <= format::HEADER {
        return Err(Errno::ENOEXEC);
    }
    if meta.size > format::MAX_IMAGE {
        return Err(Errno::EFBIG);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(meta.size)
        .map_err(|_| Errno::ENOMEM)?;
    bytes.resize(meta.size, 0);
    let mut pos = 0;
    while pos < bytes.len() {
        let n = file.read_at(pos, &mut bytes[pos..]).await?;
        if n == 0 {
            return Err(Errno::ENOEXEC);
        }
        pos += n;
    }
    install(&mut bytes)
}

pub(crate) fn list() -> String {
    let mut out = String::new();
    for module in LOADED.read().iter() {
        let kind = if module.probe.is_some() {
            "trace"
        } else if module.character {
            "char"
        } else {
            "extension"
        };
        let _ = writeln!(
            out,
            "{} {} {} {}",
            module.name,
            kind,
            format::ABI,
            module.size
        );
    }
    out
}

impl INode for Extension {
    fn read_at(&self, offset: usize, buf: &mut [u8]) -> vfs::Result<usize> {
        let mut data = alloc::vec![0; buf.len().min(MAX_TRANSFER)];
        let n = match &self.probe {
            Some(probe) => probe.read(offset, &mut data),
            None => self.call(READ, offset, &mut data)?,
        };
        buf[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }

    fn write_at(&self, offset: usize, buf: &[u8]) -> vfs::Result<usize> {
        let mut data = buf[..buf.len().min(MAX_TRANSFER)].to_vec();
        match &self.probe {
            Some(probe) => probe.write(&data),
            None => self.call(WRITE, offset, &mut data),
        }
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

    fn fs(&self) -> Arc<dyn vfs::FileSystem> {
        devfs::DEV_FS.clone()
    }

    fn metadata(&self) -> vfs::Result<Metadata> {
        Ok(Metadata {
            dev: devfs::DEVICE_ID,
            inode: self.inode,
            size: 0,
            blk_size: MAX_TRANSFER,
            blocks: 0,
            atime: Timespec { sec: 0, nsec: 0 },
            mtime: Timespec { sec: 0, nsec: 0 },
            ctime: Timespec { sec: 0, nsec: 0 },
            type_: FileType::CharDevice,
            mode: 0o600,
            nlinks: 1,
            uid: 0,
            gid: 0,
            rdev: make_rdev(240, self.minor),
        })
    }

    fn set_metadata(&self, _: &Metadata) -> vfs::Result<()> {
        Ok(())
    }
}
