//! Device nodes. /dev is an instance of tmpfs that the kernel fills with a
//! node for each device. All mounts of devtmpfs show the same instance. The
//! nodes of pseudo terminals are in a filesystem of their own.

pub mod null;
pub mod pts;
pub mod random;
pub mod serial;
pub mod tty;
pub mod zero;

use self::{null::NullINode, pts::Devpts, random::Random, serial::SerialINode, zero::ZeroINode};
use super::tmpfs::{self, Node, Options};
use crate::{
    error::KResult,
    function, kinfo,
    sync::LazyLock,
    vfs::{Create, FileType, Inode},
};
use alloc::{collections::BTreeMap, sync::Arc};
use spin::RwLock;

pub(crate) const DEVICE_ID: usize = 1;
pub(crate) const DEVPTS_ID: usize = 5;

/// Drivers by device number, for nodes that a program creates.
static DRIVERS: RwLock<BTreeMap<usize, Arc<dyn Inode>>> = RwLock::new(BTreeMap::new());

pub static DEV_PTS: LazyLock<Arc<Devpts>> = LazyLock::new(|| Devpts::new(DEVPTS_ID));

pub static DEV_FS: LazyLock<Arc<Node>> = LazyLock::new(|| {
    let root = tmpfs::mount_at(DEVICE_ID, &Options::new(0o755, 0, 0)).expect("devtmpfs");
    let add = |name: &str, driver: Arc<dyn Inode>| {
        kinfo!("adding device {name}");
        publish(&root, name, driver).expect("device node");
    };
    add("null", Arc::new(NullINode::new()));
    add("zero", Arc::new(ZeroINode::new(false)));
    add("full", Arc::new(ZeroINode::new(true)));
    add("random", Arc::new(Random::new(8)));
    add("urandom", Arc::new(Random::new(9)));
    // /dev/tty is an alias resolved in the opening process's session.
    // The boot descriptors have a concrete, reopenable console name.
    add("tty", Arc::new(tty::TerminalNode::Controlling));
    add("console", Arc::new(tty::TerminalNode::Console));
    add("ptmx", DEV_PTS.multiplexer());
    for (name, device) in SerialINode::get_all_device_inodes() {
        add(&name, device);
    }
    for name in ["pts", "shm"] {
        let attrs = Create::root(FileType::Dir, 0o755);
        root.create(name, attrs).expect("mount point");
    }
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let attrs = Create::symlink(target, 0, 0);
        root.create(name, attrs).expect("device link");
    }
    root
});

fn publish(root: &Node, name: &str, driver: Arc<dyn Inode>) -> KResult<()> {
    let number = driver.metadata()?.rdev;
    root.add_device(name, driver.clone())?;
    DRIVERS.write().insert(number, driver);
    Ok(())
}

/// Add a device after boot. This never replaces an existing node.
pub(crate) fn register(name: &str, driver: Arc<dyn Inode>) -> KResult<()> {
    publish(&DEV_FS, name, driver)
}

pub(crate) fn driver(number: usize) -> Option<Arc<dyn Inode>> {
    DRIVERS.read().get(&number).cloned()
}
