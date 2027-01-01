#[cfg(feature = "apple")]
mod apple;
#[cfg(feature = "apple")]
mod ramdisk;
#[cfg(feature = "apple")]
pub(crate) use apple::*;

#[cfg(not(feature = "apple"))]
mod aarch64;
#[cfg(not(feature = "apple"))]
mod gic;
#[cfg(not(feature = "apple"))]
pub(crate) use aarch64::*;

use crate::{
    arch::{init, print},
    sfs::SimpleFileSystem,
};
use alloc::sync::Arc;
use rcore_fs::{dev::Device, vfs::FileSystem};

/// Run /init from the boot volume.
fn start(device: impl Device + 'static) -> ! {
    let fs = SimpleFileSystem::open(Arc::new(device)).expect("mount SFS");
    print(format_args!(
        "NeoOS: SFS mounted read-only, starting /init\n"
    ));
    init::start(fs.root_inode())
}
