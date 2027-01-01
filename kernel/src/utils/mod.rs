//! Some utility functions and data structures that the kernel can take use of.

use alloc::sync::Arc;
use rcore_fs::vfs::{INode, Timespec};

use crate::{error::KResult, fs::InodeOpType, time::realtime};

pub mod ptr;

mod checksum;
pub use checksum::calc_fletcher64;

/// Get the path and filename from a fully qualified path.
///
/// We need to deal with some special cases:
/// - foo -> ./foo
/// - /bar -> force '/'.
/// - bar/ -> remove '/'.
pub fn split_path(path: &str) -> KResult<(&str, &str)> {
    // First remove trailing '/'. Then split into two parts.
    let mut idx = path.trim_end_matches('/').rsplitn(2, '/');
    let file_name = idx.next().unwrap();
    let mut dir_path = idx.next().unwrap_or(".");
    if dir_path.is_empty() {
        dir_path = "/";
    }

    Ok((dir_path, file_name))
}

// Serialize namespace changes and metadata read-modify-write sequences.
// A concurrent timestamp update must never restore a stale owner or mode.
pub static INODE_CHANGES: crate::sync::mutex::SpinLockNoInterrupt<()> =
    crate::sync::mutex::SpinLockNoInterrupt::new(());

/// Updates the time of the inode.
pub fn update_inode_time(inode: &Arc<dyn INode>, ty: InodeOpType) {
    if crate::fs::mount::writable(&**inode).is_err() {
        return;
    }
    #[cfg(all(feature = "mount_apfs", feature = "apfs_write"))]
    let apfs = inode
        .as_any_ref()
        .downcast_ref::<crate::fs::apfs::AppleFileSystemInode>();
    // Most reads leave the access time alone. Find out under this inode's
    // own lock, and decide again below if it has to change.
    #[cfg(all(feature = "mount_apfs", feature = "apfs_write"))]
    if ty == InodeOpType::ACCESS
        && apfs.is_some_and(|node| !realtime().is_ok_and(|now| node.access_due(now)))
    {
        return;
    }
    #[cfg(all(feature = "mount_apfs", feature = "apfs_write"))]
    if matches!(ty, InodeOpType::ACCESS | InodeOpType::MODIFY)
        && apfs
            .is_some_and(|node| node.touch_unlinked(ty == InodeOpType::MODIFY, || realtime().ok()))
    {
        return;
    }
    let _guard = INODE_CHANGES.lock();
    // Use the same clock as clock_gettime. Reading seven CMOS registers
    // on every read/write forces fourteen port accesses under KVM.
    let Ok(now) = realtime() else {
        return;
    };
    #[cfg(all(feature = "mount_apfs", feature = "apfs_write"))]
    if ty == InodeOpType::ACCESS {
        if let Some(node) = apfs {
            node.access_at(now);
            return;
        }
    }
    let Ok(mut metadata) = inode.metadata() else {
        return;
    };
    let ts = Timespec {
        sec: now.as_secs() as _,
        // Keep the existing whole-second filesystem timestamp resolution.
        nsec: 0,
    };
    if ty.contains(InodeOpType::ACCESS) {
        if ty == InodeOpType::ACCESS && metadata.atime.sec == ts.sec {
            return;
        }
        metadata.atime = ts;
    }
    if ty.contains(InodeOpType::MODIFY) {
        metadata.mtime = ts;
    }
    if ty.intersects(InodeOpType::CREATE | InodeOpType::MODIFY) {
        metadata.ctime = ts;
    }
    // Some device inodes have no timestamps. Data already transferred still counts.
    let _ = inode.set_metadata(&metadata);
}
