//! Mount operations are confined to a private namespace owned by the
//! caller's user namespace. The boot mount tree is never mutated.
use super::{fs::read_path, SYS_MOUNT, SYS_PIVOT_ROOT, SYS_UMOUNT2};
use crate::{
    error::{fserror_to_kerror, Errno, KResult},
    fs::{
        cgroup,
        mount::{NODEV, NOEXEC, NOSUID, RDONLY},
        proc::PROC_FS,
        tmpfs, AT_FDCWD,
    },
    process::{capabilities::SYS_ADMIN, thread::Thread},
};
use rcore_fs::vfs::{FileSystem, FileType};

const REMOUNT: u64 = 32;
const BIND: u64 = 4096;
const REC: u64 = 16384;
const SILENT: u64 = 32768;
const PRIVATE: u64 = 1 << 18;
const SLAVE: u64 = 1 << 19;
const RELATIME: u64 = 1 << 21;
const ATTRS: u64 = RDONLY | NOSUID | NODEV;

pub fn syscall(thread: &Thread, op: u64, [a, b, c, d, e, _]: [u64; 6]) -> KResult<usize> {
    let ns = {
        let p = thread.parent.lock();
        let ns = p.creds.mount_ns.as_ref().ok_or(Errno::EPERM)?;
        if ns.owner != p.creds.user_namespace_id()
            || thread.inner.lock().caps.effective & SYS_ADMIN == 0
        {
            return Err(Errno::EPERM);
        }
        ns.clone()
    };
    let target = read_path(thread, if op == SYS_UMOUNT2 { a } else { b })?;
    let mut flags = d & !SILENT;
    if flags & 0xffff0000 == 0xc0ed0000 {
        flags &= 0xffff;
    }
    let source = if op == SYS_PIVOT_ROOT || (op == SYS_MOUNT && flags & (BIND | REMOUNT) == BIND) {
        Some(read_path(thread, a)?)
    } else {
        None
    };
    let fresh = op == SYS_MOUNT && flags & (REMOUNT | BIND | SLAVE | PRIVATE) == 0;
    let kind = if fresh {
        Some(read_path(thread, c)?)
    } else {
        None
    };
    let options = if fresh && e != 0 {
        Some(read_path(thread, e)?)
    } else {
        None
    };
    let mut p = thread.parent.lock();
    let (_, path, meta) = p.resolve_with_metadata(AT_FDCWD as _, &target, true)?;

    let dir = meta.type_ == FileType::Dir;
    if op == SYS_UMOUNT2 {
        if b & !2 != 0 {
            return Err(Errno::EINVAL);
        }
        ns.tree.write().detach(&path, b == 2)?;
    } else if let Some(source) = source {
        let (node, src, src_meta) = p.resolve_with_metadata(AT_FDCWD as _, &source, true)?;
        if dir != (src_meta.type_ == FileType::Dir) {
            return Err(Errno::ENOTDIR);
        }
        if op == SYS_PIVOT_ROOT {
            if !dir {
                return Err(Errno::ENOTDIR);
            }
            ns.tree.write().pivot(&src, &path, &mut p.cwd)?;
            PROC_FS.refresh(&p);
        } else {
            if flags & !(BIND | REC) != 0 {
                return Err(Errno::EINVAL);
            }
            ns.tree.write().bind(path, &src, node, flags & REC != 0)?;
        }
    } else if flags & !REC == PRIVATE || flags & !REC == SLAVE {
        // There are no shared peer groups. A private mount already has
        // neither a master nor any propagation to a parent namespace.
        if ns.tree.read().point(&path).is_none() {
            return Err(Errno::EINVAL);
        }
    } else if flags & !(ATTRS | NOEXEC) == (REMOUNT | BIND) {
        ns.tree.write().remount(&path, flags & (ATTRS | NOEXEC))?;
    } else if kind.as_deref() == Some("tmpfs") && flags & !ATTRS == 0 {
        if !dir {
            return Err(Errno::ENOTDIR);
        }
        let mut mode = 0o1777;
        for opt in options
            .as_deref()
            .unwrap_or("")
            .split(',')
            .filter(|s| !s.is_empty())
        {
            let value = opt.strip_prefix("mode=").ok_or(Errno::EINVAL)?;
            mode = u16::from_str_radix(value, 8).map_err(|_| Errno::EINVAL)?;
            if mode > 0o7777 {
                return Err(Errno::EINVAL);
            }
        }
        let node = tmpfs::root(p.creds.uid.effective as _, p.creds.gid.effective as _, mode)
            .map_err(fserror_to_kerror)?;
        ns.tree
            .write()
            .attach(path, node, "tmpfs", flags | NODEV, None)?;
    } else if kind.as_deref() == Some("proc") && flags & !(ATTRS | NOEXEC) == 0 {
        if !dir {
            return Err(Errno::ENOTDIR);
        }
        if !thread.pid_ns.isolated() || options.is_some() {
            return Err(Errno::EPERM);
        }
        ns.tree.write().attach(
            path,
            PROC_FS.root_inode(),
            "proc",
            flags | NODEV | NOEXEC | NOSUID,
            None,
        )?;
    } else if kind.as_deref() == Some("cgroup2") && flags & !(ATTRS | NOEXEC | RELATIME) == 0 {
        if !dir {
            return Err(Errno::ENOTDIR);
        }
        // The mount starts at the root of the caller's cgroup namespace,
        // which has to belong to the caller's user namespace.
        let owner = p.creds.cgroup_ns.as_ref().map_or(1, |ns| ns.owner);
        if owner != p.creds.user_namespace_id() {
            return Err(Errno::EPERM);
        }
        if options.is_some_and(|options| !options.is_empty()) {
            return Err(Errno::EINVAL);
        }
        ns.tree.write().attach(
            path,
            cgroup::directory(p.creds.cgroup_root()),
            "cgroup2",
            flags & !RELATIME,
            None,
        )?;
    } else if kind.as_deref() == Some("devpts") && flags & !(ATTRS | NOEXEC) == 0 {
        if !dir {
            return Err(Errno::ENOTDIR);
        }
        let mut private = false;
        for opt in options.as_deref().unwrap_or("").split(',') {
            match opt {
                "newinstance" => private = true,
                "ptmxmode=0666" | "mode=620" | "mode=0620" => (),
                _ => return Err(Errno::EINVAL),
            }
        }
        if !private {
            return Err(Errno::EOPNOTSUPP);
        }
        let fs = crate::fs::devfs::DeviceFilesystem::private_pts();
        ns.tree
            .write()
            .attach(path, fs.root_inode(), "devpts", flags, Some(fs))?;
    } else {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(0)
}
