//! Some utility functions and data structures that the kernel can take use of.

use alloc::sync::Arc;
use rcore_fs::vfs::{INode, Timespec};

use crate::{
    error::KResult,
    fs::InodeOpType,
    time::{SystemTime, UNIX_EPOCH},
};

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
    let _guard = INODE_CHANGES.lock();
    let Ok(mut metadata) = inode.metadata() else {
        return;
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return;
    };
    let ts = Timespec {
        sec: now.as_secs() as _,
        nsec: now.subsec_nanos() as _,
    };
    if ty.contains(InodeOpType::ACCESS) {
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
