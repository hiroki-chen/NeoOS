//! mount, umount2 and pivot_root. Changes need CAP_SYS_ADMIN in the user
//! namespace that owns the caller's mount namespace.
use super::{fs::read_path, SYS_MOUNT, SYS_PIVOT_ROOT, SYS_UMOUNT2};
use crate::{
    error::{Errno, KResult},
    fs::{
        cgroup,
        devfs::{pts::Devpts, DEV_FS, DEV_PTS},
        initial_mounts,
        mount::{MountNamespace, New, Place, ATTRS, NODEV, NOEXEC, NOSUID, RDONLY},
        proc::{NAMESPACE_ID, PROC_FS, SYS_FS},
        tmpfs::{self, Options},
        AT_FDCWD,
    },
    process::{capabilities::SYS_ADMIN, thread::Thread, Process},
    utils::split_path,
    vfs::{FileSystem, FileType, Inode},
};
use alloc::{string::String, sync::Arc};

const REMOUNT: u64 = 1 << 5;
const BIND: u64 = 1 << 12;
const REC: u64 = 1 << 14;
const SILENT: u64 = 1 << 15;
const PRIVATE: u64 = 1 << 18;
const SLAVE: u64 = 1 << 19;
// NOATIME, NODIRATIME, RELATIME, STRICTATIME and LAZYTIME. Every filesystem
// has a single policy for access times.
const TIMES: u64 = 1 << 10 | 1 << 11 | 1 << 21 | 1 << 24 | 1 << 25;

const MNT_FORCE: u64 = 1;
const MNT_DETACH: u64 = 2;
const UMOUNT_NOFOLLOW: u64 = 8;

pub fn syscall(thread: &Thread, op: u64, args: [u64; 6]) -> KResult<usize> {
    let private = {
        let p = thread.parent.lock();
        // Also a capability that only counts in the caller's user namespace.
        let caps = thread.inner.lock().caps.effective;
        if p.creds.mounts().owner != p.creds.user_namespace_id() || caps & SYS_ADMIN == 0 {
            return Err(Errno::EPERM);
        }
        p.creds.mount_ns.clone()
    };
    let ns = private.as_deref().unwrap_or_else(|| initial_mounts());
    match op {
        SYS_MOUNT => mount(thread, ns, args)?,
        SYS_UMOUNT2 => {
            umount(thread, ns, args[0], args[1])?;
            // The old tree still holds the filesystem. Free it now and not
            // with the next change.
            ns.tree.synchronize();
        }
        SYS_PIVOT_ROOT => pivot_root(thread, ns, args[0], args[1])?,
        _ => return Err(Errno::ENOSYS),
    }
    Ok(0)
}

fn umount(thread: &Thread, ns: &MountNamespace, target: u64, flags: u64) -> KResult<()> {
    if flags & !(MNT_FORCE | MNT_DETACH | UMOUNT_NOFOLLOW) != 0 {
        return Err(Errno::EINVAL);
    }
    let target = read_path(thread, target)?;
    let p = thread.parent.lock();
    let follow = flags & UMOUNT_NOFOLLOW == 0;
    let path = p.resolve_at(AT_FDCWD as _, &target, follow, &p.creds)?.path;
    ns.change(|tree| tree.detach(&path, flags & MNT_DETACH != 0))
}

fn pivot_root(thread: &Thread, ns: &MountNamespace, new: u64, old: u64) -> KResult<()> {
    let new = read_path(thread, new)?;
    let old = read_path(thread, old)?;
    let mut p = thread.parent.lock();
    let old = find(&p, &old)?;
    let new = find(&p, &new)?;
    if old.metadata()?.type_ != FileType::Dir || new.metadata()?.type_ != FileType::Dir {
        return Err(Errno::ENOTDIR);
    }
    let mut cwd = p.cwd.clone();
    ns.change(|tree| tree.pivot(&new.path, &old.path, &mut cwd))?;
    p.cwd = cwd;
    PROC_FS.refresh(&p);
    Ok(())
}

fn mount(thread: &Thread, ns: &MountNamespace, args: [u64; 6]) -> KResult<()> {
    let [source, target, kind, mut flags, data, _] = args;
    // Old programs put a magic number into the upper half.
    if flags & 0xffff_0000 == 0xc0ed_0000 {
        flags &= 0xffff;
    }
    flags &= !(SILENT | TIMES);
    let target = read_path(thread, target)?;
    let text = |address| match address {
        0 => Ok(String::new()),
        _ => read_path(thread, address),
    };

    if flags & REMOUNT != 0 {
        if flags & !(REMOUNT | BIND | ATTRS) != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        // With MS_BIND only this mount changes, not the filesystem.
        let data = text(if flags & BIND == 0 { data } else { 0 })?;
        let p = thread.parent.lock();
        let path = find(&p, &target)?.path;
        if !data.is_empty() {
            let root = ns.tree.read().owned(&path, ns.owner)?;
            configure(&p, &*root, &data)?;
        }
        return ns.change(|tree| tree.remount(&path, flags & ATTRS));
    }
    if flags & BIND != 0 {
        if flags & !(BIND | REC | ATTRS) != 0 {
            return Err(Errno::EINVAL);
        }
        // As in Linux, other attributes take a second call with MS_REMOUNT.
        let source = read_path(thread, source)?;
        let p = thread.parent.lock();
        let source = find(&p, &source)?;
        let meta = source.metadata()?;
        // Other objects without a mount, such as pipes, have no place here.
        if source.mount.is_none() && meta.dev != NAMESPACE_ID {
            return Err(Errno::EINVAL);
        }
        let (path, parent) = mount_point(&p, &target, meta.type_ == FileType::Dir)?;
        return ns.change(|tree| tree.bind(path, &parent, &source, flags & REC != 0));
    }
    if matches!(flags & !REC, PRIVATE | SLAVE) {
        // There are no shared peer groups. A private mount already has
        // neither a master nor any propagation to a parent namespace.
        let p = thread.parent.lock();
        let path = find(&p, &target)?.path;
        return match ns.tree.read().point(&path) {
            Some(_) => Ok(()),
            None => Err(Errno::EINVAL),
        };
    }
    if flags & !ATTRS != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let kind = read_path(thread, kind)?;
    let source = text(source)?;
    let data = text(data)?;
    let p = thread.parent.lock();
    let (path, parent) = mount_point(&p, &target, true)?;
    let (fs, node, mut required) = open(thread, &p, ns, &kind, &data)?;
    if ns.owner != 1 {
        required |= NODEV;
    }
    let source = if source.is_empty() { "none" } else { &source };
    ns.change(|tree| {
        let new = New {
            node,
            fs,
            source,
            flags,
            required,
            owner: ns.owner,
        };
        tree.attach(path, &parent, new)
    })
}

fn find(p: &Process, path: &str) -> KResult<Place> {
    p.resolve_at(AT_FDCWD as _, path, true, &p.creds)
}

/// The name of a mount point and the directory that it is in.
fn mount_point(p: &Process, target: &str, dir: bool) -> KResult<(String, Arc<dyn Inode>)> {
    let target = find(p, target)?;
    let meta = target.metadata()?;
    if dir != (meta.type_ == FileType::Dir) {
        return Err(Errno::ENOTDIR);
    }
    // Mounts go by name. An open file can have lost its own.
    let named = find(p, &target.path)?.metadata()?;
    if (named.dev, named.inode) != (meta.dev, meta.inode) {
        return Err(Errno::ENOENT);
    }
    let parent = find(p, split_path(&target.path)?.0)?.node;
    Ok((target.path, parent))
}

/// Translate an ID from the mount options.
fn owner(p: &Process, id: u32, group: bool) -> KResult<u32> {
    match &p.creds.user_ns {
        Some(ns) => ns.translate(id, group),
        None => Ok(id),
    }
}

/// Find or create a filesystem. Returns its type, its root directory and the
/// flags that its mounts always have.
fn open(
    thread: &Thread,
    p: &Process,
    ns: &MountNamespace,
    kind: &str,
    data: &str,
) -> KResult<(&'static str, Arc<dyn Inode>, u64)> {
    // The namespace of the boot process. Its administrator is the one of the
    // machine and may see every device and process.
    let initial = ns.owner == 1;
    let check = |allowed: bool| match allowed {
        true => Ok(()),
        false => Err(Errno::EPERM),
    };
    if matches!(kind, "proc" | "sysfs" | "cgroup2" | "devtmpfs" | "devfs") && !data.is_empty() {
        return Err(Errno::EINVAL);
    }
    Ok(match kind {
        "tmpfs" => {
            let (uid, gid) = (p.creds.uid.effective, p.creds.gid.effective);
            let mut options = Options::new(0o1777, uid, gid);
            options.parse(data, |id, group| owner(p, id, group))?;
            ("tmpfs", tmpfs::mount(&options)?, 0)
        }
        // There are no POSIX message queues. Runtimes still expect the place
        // where they would appear. It has no room for other inodes.
        "mqueue" => {
            let (uid, gid) = (p.creds.uid.effective, p.creds.gid.effective);
            let options = Options {
                inodes: Some(1),
                ..Options::new(0o1777, uid, gid)
            };
            ("mqueue", tmpfs::mount(&options)?, 0)
        }
        "devtmpfs" | "devfs" => {
            check(initial)?;
            ("devtmpfs", DEV_FS.clone(), 0)
        }
        "devpts" => {
            // Without this option the administrator gets the terminals that
            // belong to /dev/ptmx.
            let fs = if initial && !data.split(',').any(|option| option == "newinstance") {
                DEV_PTS.clone()
            } else {
                Devpts::private()
            };
            configure(p, &*fs, data)?;
            ("devpts", fs, 0)
        }
        "proc" => {
            check(initial || thread.pid_ns.isolated())?;
            ("proc", PROC_FS.root_inode(), NOSUID | NODEV | NOEXEC)
        }
        "sysfs" => {
            check(p.creds.net_ns.owner() == ns.owner)?;
            ("sysfs", SYS_FS.root_inode(), RDONLY)
        }
        // The mount starts at the root of the caller's cgroup namespace.
        "cgroup2" => {
            let owner = p.creds.cgroup_ns.as_ref().map_or(1, |ns| ns.owner);
            check(owner == ns.owner)?;
            ("cgroup2", cgroup::directory(p.creds.cgroup_root()), 0)
        }
        _ => return Err(Errno::ENODEV),
    })
}

/// Change the settings of a mounted filesystem.
fn configure(p: &Process, root: &dyn Inode, data: &str) -> KResult<()> {
    let id = |id, group| owner(p, id, group);
    if let Some(fs) = tmpfs::instance(root) {
        fs.configure(data, id)
    } else if let Some(fs) = root.downcast_ref::<Devpts>() {
        let mut settings = fs.settings();
        settings.parse(data, id)?;
        fs.configure(settings);
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}
