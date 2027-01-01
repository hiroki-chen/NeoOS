//! Implementes the filesystem. We will migrate to APFS (to appear) and SFS.
//!
//! Some useful links:
//! * <https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf>
//! * <https://developer.apple.com/documentation/foundation/file_system/about_apple_file_system>

use core::sync::atomic::AtomicU64;

use alloc::{string::String, sync::Arc};
use bitflags::bitflags;
use lazy_static::lazy_static;
use rcore_fs::vfs::{FileSystem, FileType, FsError, INode};
use rcore_fs_mountfs::MountFS;

use crate::drivers::{block::BlockDriverWrapper, BLOCK_DRIVERS};
#[cfg(feature = "apfs")]
use crate::error::KResult;

#[cfg(all(feature = "mount_apfs", feature = "apfs_write"))]
mod boot_archive;
pub(crate) mod cgroup;
pub mod devfs;
pub mod epoll;
pub mod eventfd;
pub mod file;
pub(crate) mod flock;
pub(crate) mod mount;
pub mod pipe;
pub mod proc;
pub(crate) mod record_lock;
pub(crate) mod signalfd;
pub(crate) mod tmpfs;

#[cfg(feature = "apfs")]
pub mod apfs;
#[cfg(feature = "sfs")]
pub mod sfs;

pub const AT_FDCWD: isize = -100;
/// Shared for pseudo filesystems.
// The root of each synthetic filesystem has number 1.
pub static INODE_COUNT: AtomicU64 = AtomicU64::new(2);

bitflags! {
    #[derive(Default)]
    pub struct InodeOpType: u8 {
        const ACCESS = 0x1;
        const MODIFY = 0x2;
        const CREATE = 0x4;
    }
}

#[cfg(not(any(feature = "sfs", feature = "apfs")))]
compile_error!("Must specify one filesystem type: apfs or sfs.");

#[cfg(all(feature = "mount_sfs", feature = "mount_apfs"))]
compile_error!("You cannot mount both filesystems!");

pub const MAXIMUM_FOLLOW: usize = 0x4;

/// Identify a regular file while any of its inode handles is alive. All
/// opens, hard links and read-only mounts of a file have the same identity.
pub(crate) fn identity(inode: &dyn INode) -> Option<usize> {
    let object = mount::underlying(inode).as_any_ref();
    #[cfg(feature = "apfs")]
    if let Some(inode) = object.downcast_ref::<apfs::AppleFileSystemInode>() {
        return inode.identity();
    }
    #[cfg(feature = "sfs")]
    if object.is::<sfs::INodeImpl>() {
        return Some(object as *const _ as *const () as usize);
    }
    tmpfs::is_node(object).then(|| object as *const _ as *const () as usize)
}

#[cfg(feature = "apfs")]
// A debugging implementation.
impl apfs::Device for alloc::vec::Vec<u8> {
    fn read_buf_at(&self, offset: usize, buf: &mut [u8]) -> KResult<usize> {
        buf.copy_from_slice(&self[offset..offset + buf.len()]);
        Ok(buf.len())
    }

    fn sync(&self) -> KResult<()> {
        Ok(())
    }

    fn write_buf_at(&self, _offset: usize, _buf: &[u8]) -> KResult<usize> {
        Ok(0)
    }
}

#[cfg(feature = "mount_sfs")]
lazy_static! {
    /// Mounts the simple filesystem and returns a root inode.
    pub static ref ROOT_INODE: Arc<dyn INode> = {
        let device = Arc::new(BlockDriverWrapper::new(
            BLOCK_DRIVERS.read().iter().next().unwrap().clone(),
        ));
        let sfs = sfs::SimpleFileSystem::open(device).expect("failed to open SFS");
        mount_root(sfs, "sfs", true)
    };
}

#[cfg(all(feature = "mount_apfs", feature = "apfs_write"))]
pub(crate) static WRITEBACK_FS: spin::Once<Arc<apfs::AppleFileSystem>> = spin::Once::new();

#[cfg(feature = "mount_apfs")]
lazy_static! {
    pub static ref ROOT_INODE: Arc<dyn INode> = {
        let device = Arc::new(BlockDriverWrapper::new(
            BLOCK_DRIVERS.read().iter().next().unwrap().clone(),
        ));
        let apfs = apfs::AppleFileSystem::mount_container(device.clone()).unwrap();
        apfs.load_nx_object_map().unwrap();
        apfs.mount_volumns_all().unwrap();

        #[cfg(feature = "apfs_write")]
        {
            let root = apfs.root_inode();
            let info = apfs.info();
            let offset = info.blocks.checked_mul(info.bsize).expect("APFS container size");
            // A published checkpoint owns the complete namespace. In
            // particular, deleting /busybox must not resurrect the archive.
            if !apfs.has_native_checkpoint() && matches!(root.find("busybox"), Err(FsError::EntryNotFound)) {
                boot_archive::import(&*device, offset, &root).expect("APFS boot archive");
            }
            apfs.recover(offset).expect("NeoOS journal recovery failed");
            WRITEBACK_FS.call_once(|| apfs.clone());
        }
        mount_root(apfs, "apfs", cfg!(feature = "apfs_write"))
    };
}

// The initial namespace is fixed at boot. Build /proc/mounts from the filesystems
// actually mounted, including older read-only images missing a mount point.
static MOUNTS: spin::Once<String> = spin::Once::new();

fn mount_root(fs: Arc<dyn FileSystem>, kind: &str, writable: bool) -> Arc<dyn INode> {
    use core::fmt::Write;
    let root = MountFS::new(fs).mountpoint_root_inode();
    let mode = if writable { "rw" } else { "ro" };
    let mut table = alloc::format!("/dev/sda / {kind} {mode} 0 0\n");
    let mut mount = |name: &str, kind: &str, mode: &str, fs: Arc<dyn FileSystem>| {
        let point = match root.find(true, name) {
            Ok(point) => point,
            Err(FsError::EntryNotFound) if !writable => return,
            Err(FsError::EntryNotFound) => root
                .create(name, FileType::Dir, 0o755)
                .expect("create mount point"),
            Err(e) => panic!("cannot find /{name}: {e:?}"),
        };
        point.mount(fs).expect("mount pseudo-filesystem");
        writeln!(table, "{kind} /{name} {kind} {mode} 0 0").unwrap();
    };
    mount("sys", "sysfs", "ro", proc::SYS_FS.clone());
    mount("dev", "devfs", "rw", devfs::DEV_FS.clone());
    mount("proc", "proc", "ro", proc::PROC_FS.clone());
    if let Ok(dev) = root.find(true, "dev") {
        dev.find(false, "pts")
            .expect("devpts mount point")
            .mount(devfs::DEV_PTS.clone())
            .expect("mount devpts");
        writeln!(table, "devpts /dev/pts devpts rw 0 0").unwrap();
    }
    if let Some(journal) = &*proc::JOURNAL_FS {
        root.find(true, "sys")
            .and_then(|sys| sys.find(false, "neoos"))
            .and_then(|neoos| neoos.find(false, "apfs-journal"))
            .expect("APFS journal mount point")
            .mount(journal.clone())
            .expect("mount APFS journal statistics");
        writeln!(
            table,
            "apfs-journal /sys/neoos/apfs-journal apfs-journal ro 0 0"
        )
        .unwrap();
    }
    if let Ok(sys) = root.find(true, "sys") {
        sys.find(false, "fs")
            .and_then(|fs| fs.find(false, "cgroup"))
            .expect("cgroup mount point")
            .mount(Arc::new(cgroup::CgroupFs))
            .expect("mount cgroup hierarchy");
        table.push_str("cgroup2 /sys/fs/cgroup cgroup2 rw 0 0\n");
    }
    MOUNTS.call_once(|| table);
    root
}
