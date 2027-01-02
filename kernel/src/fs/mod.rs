//! Filesystems and the boot mount tree.
//!
//! Some useful links:
//! * <https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf>
//! * <https://developer.apple.com/documentation/foundation/file_system/about_apple_file_system>

use core::sync::atomic::AtomicU64;

use crate::error::Errno;
use crate::vfs::{FileSystem, FileType, Inode};
use alloc::sync::Arc;

use crate::drivers::{block::BlockDriverWrapper, BLOCK_DRIVERS};
#[cfg(feature = "apfs")]
use crate::error::KResult;
use crate::sync::{LazyLock, OnceLock};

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

#[cfg(not(any(feature = "sfs", feature = "apfs")))]
compile_error!("Must specify one filesystem type: apfs or sfs.");

#[cfg(all(feature = "mount_sfs", feature = "mount_apfs"))]
compile_error!("You cannot mount both filesystems!");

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
/// Mounts the simple filesystem and returns a root inode.
pub static ROOT_INODE: LazyLock<Arc<dyn Inode>> = LazyLock::new(|| {
    let device = Arc::new(BlockDriverWrapper::new(
        BLOCK_DRIVERS.read().iter().next().unwrap().clone(),
    ));
    let sfs = sfs::SimpleFileSystem::open(device).expect("failed to open SFS");
    mount_root(sfs, "sfs", true)
});

#[cfg(all(feature = "mount_apfs", feature = "apfs_write"))]
pub(crate) static WRITEBACK_FS: OnceLock<Arc<apfs::AppleFileSystem>> = OnceLock::new();

#[cfg(feature = "mount_apfs")]
pub static ROOT_INODE: LazyLock<Arc<dyn Inode>> = LazyLock::new(|| {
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
        let offset = info
            .blocks
            .checked_mul(info.bsize)
            .expect("APFS container size");
        // A published checkpoint owns the complete namespace. In
        // particular, deleting /busybox must not resurrect the archive.
        if !apfs.has_native_checkpoint() && matches!(root.find("busybox"), Err(Errno::ENOENT)) {
            boot_archive::import(&*device, offset, &root).expect("APFS boot archive");
        }
        apfs.recover(offset).expect("NeoOS journal recovery failed");
        WRITEBACK_FS.get_or_init(|| apfs.clone());
    }
    mount_root(apfs, "apfs", cfg!(feature = "apfs_write"))
});

// The initial namespace is fixed at boot. Older read-only images can lack
// a mount point.
static MOUNTS: OnceLock<mount::Tree> = OnceLock::new();

pub(crate) fn boot_tree() -> &'static mount::Tree {
    let _ = &*ROOT_INODE;
    MOUNTS.get().expect("boot mounts initialized with root")
}

fn mount_root(fs: Arc<dyn FileSystem>, kind: &str, writable: bool) -> Arc<dyn Inode> {
    let mut tree = mount::Tree::new();
    let root = tree
        .mount_boot("/", kind, writable, fs, None)
        .expect("root mount");
    let mut mount = |name: &str, kind: &str, rw: bool, fs: Arc<dyn FileSystem>| {
        match root.find(name) {
            Ok(_) => (),
            Err(Errno::ENOENT) if !writable => return,
            Err(Errno::ENOENT) => {
                root.create(name, crate::vfs::Create::root(FileType::Dir, 0o755))
                    .expect("create mount point");
            }
            Err(e) => panic!("cannot find /{name}: {e:?}"),
        }
        tree.mount_boot(&alloc::format!("/{name}"), kind, rw, fs, Some(root.clone()))
            .expect("mount pseudo-filesystem");
    };
    mount("sys", "sysfs", false, proc::SYS_FS.clone());
    mount("dev", "devfs", true, devfs::DEV_FS.clone());
    mount("proc", "proc", false, proc::PROC_FS.clone());
    if let Some(dev) = tree.point("/dev") {
        dev.find("pts").expect("devpts mount point");
        tree.mount_boot(
            "/dev/pts",
            "devpts",
            true,
            devfs::DEV_PTS.clone(),
            Some(dev),
        )
        .expect("mount devpts");
    }
    if let Some(journal) = &*proc::JOURNAL_FS {
        let neoos = tree
            .point("/sys")
            .expect("sysfs")
            .find("neoos")
            .expect("neoos");
        neoos
            .find("apfs-journal")
            .expect("APFS journal mount point");
        tree.mount_boot(
            "/sys/neoos/apfs-journal",
            "apfs-journal",
            false,
            journal.clone(),
            Some(neoos),
        )
        .expect("mount APFS journal statistics");
    }
    if let Some(sys) = tree.point("/sys") {
        let parent = sys.find("fs").expect("/sys/fs");
        parent.find("cgroup").expect("cgroup mount point");
        tree.mount_boot(
            "/sys/fs/cgroup",
            "cgroup2",
            true,
            Arc::new(cgroup::CgroupFs),
            Some(parent),
        )
        .expect("mount cgroup hierarchy");
    }
    assert!(MOUNTS.set(tree).is_ok(), "mount tree published twice");
    root
}
