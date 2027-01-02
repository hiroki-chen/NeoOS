//! Some utility functions and data structures that the kernel can take use of.

use crate::vfs::{Change, Inode, Timestamp};

use crate::{error::KResult, time::realtime};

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

// Namespace edits that check more than one inode must be serialized.
pub static NAMESPACE_CHANGES: crate::sync::mutex::SpinLockNoInterrupt<()> =
    crate::sync::mutex::SpinLockNoInterrupt::new(());

// A failed timestamp update cannot undo a completed transfer.
pub fn modified(inode: &dyn Inode) {
    if let Ok(now) = realtime() {
        let _ = inode.update(Change::Modified(Timestamp::from(now).whole_seconds()));
    }
}

pub fn accessed(inode: &dyn Inode) {
    if let Ok(now) = realtime() {
        let _ = inode.update(Change::Accessed(now.into()));
    }
}
